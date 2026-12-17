from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from container_identity import ContainerIdentity, NetworkIdentity
from quarantine_runtime_controller import (
    RuntimeQuarantineError,
    _publish_quarantine_verifier_inputs,
    reconcile_runtime_quarantine,
)


def identity(container_id="a" * 64, ipv4="192.0.2.10", ipv6="2001:db8::10", veth="vethabc123"):
    return ContainerIdentity(
        container_id=container_id,
        name="s5m-agent",
        running=True,
        privileged=False,
        network_mode="bridge",
        networks=(
            NetworkIdentity(
                name="s5m-net",
                network_id="b" * 64,
                driver="bridge",
                addresses=(ipv4, ipv6),
                host_veth=veth,
                host_veth_ifindex=123,
                host_veth_iflink=2,
                container_ifname="eth0",
                container_ifindex=2,
            ),
        ),
        netns_inode=777,
    )


class RuntimeQuarantineControllerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.config = self.root / "config.json"
        self.state = self.root / "state" / "state.json"
        self.lock = self.root / "run" / "controller.lock"
        self.proof = self.root / "run" / "proof.json"
        self.staging = self.proof.with_name("proof.json.pending")
        self.write_config(generation=7)
        self.applied = []
        self.deny_only = []
        self.readbacks = []
        self.proof_issues = 0

    def tearDown(self):
        self.temp.cleanup()

    def write_config(self, *, generation, endpoints=None):
        value = {
            "schema_version": 1,
            "container": "s5m-agent",
            "generation": generation,
            "controller_endpoints": endpoints or [
                {"address": "198.51.100.20", "protocol": "tcp", "port": 443},
            ],
            "bootstrap_dot_addresses": ["203.0.113.53"],
        }
        self.config.write_text(json.dumps(value), encoding="utf-8")
        self.config.chmod(0o600)

    def apply(self, policy):
        self.applied.append(policy)

    def deny(self, addresses, interfaces):
        self.deny_only.append((tuple(addresses), tuple(interfaces)))

    def readback(self, policy):
        if self.readbacks:
            return self.readbacks.pop(0)
        return json.dumps(policy, sort_keys=True, separators=(",", ":"))

    def publish_inputs(self, **kwargs):
        directory = Path(kwargs["output_dir"])
        (directory / "ed25519-public.pem").write_text(
            "-----BEGIN PUBLIC KEY-----\ntest\n-----END PUBLIC KEY-----\n", encoding="ascii"
        )
        (directory / "host-boot-id").write_text(
            "01234567-89ab-cdef-0123-456789abcdef\n", encoding="ascii"
        )
        return {"host_boot_id": "01234567-89ab-cdef-0123-456789abcdef"}

    def issue_proof(self, **kwargs):
        self.proof_issues += 1
        Path(kwargs["output_path"]).write_text("test-signed-quarantine-proof", encoding="ascii")
        return {"generation": kwargs["generation"], "expires_at": 1_800_000_060}

    def run_controller(self, inspector):
        return reconcile_runtime_quarantine(
            self.config,
            state_path=self.state,
            lock_path=self.lock,
            inspector=inspector,
            apply_policy=self.apply,
            apply_deny_only=self.deny,
            readback_policy=self.readback,
            publish_inputs=self.publish_inputs,
            issue_proof=self.issue_proof,
            proof_path=self.proof,
            private_key_path=self.root / "unused-private.pem",
            require_root=False,
        )

    def test_installs_and_persists_identity_bound_quarantine(self):
        result = self.run_controller(lambda _name: identity())
        self.assertEqual(result["status"], "quarantined")
        self.assertEqual(result["generation"], 7)
        self.assertEqual(result["proof_path"], str(self.proof))
        self.assertTrue(self.proof.is_file())
        self.assertTrue((self.proof.parent / "ed25519-public.pem").is_file())
        self.assertEqual(
            (self.proof.parent / "host-boot-id").read_text(encoding="ascii").strip(),
            "01234567-89ab-cdef-0123-456789abcdef",
        )
        self.assertFalse(self.staging.exists())
        self.assertEqual(len(self.applied), 1)
        self.assertEqual(self.proof_issues, 1)
        state = json.loads(self.state.read_text(encoding="utf-8"))
        self.assertEqual(state["status"], "quarantined")
        self.assertEqual(state["container_id"], "a" * 64)
        self.assertEqual(self.state.stat().st_mode & 0o777, 0o600)

    def test_rejects_generation_rollback_before_firewall_apply(self):
        self.run_controller(lambda _name: identity())
        self.applied.clear()
        self.write_config(generation=6)
        with self.assertRaisesRegex(RuntimeQuarantineError, "rollback/replay"):
            self.run_controller(lambda _name: identity())
        self.assertEqual(self.applied, [])

    def test_rejects_same_generation_policy_mutation(self):
        self.run_controller(lambda _name: identity())
        self.applied.clear()
        self.write_config(
            generation=7,
            endpoints=[{"address": "198.51.100.21", "protocol": "tcp", "port": 443}],
        )
        with self.assertRaisesRegex(RuntimeQuarantineError, "same-generation"):
            self.run_controller(lambda _name: identity())
        self.assertEqual(self.applied, [])

    def test_identity_change_after_commit_installs_deny_only_union(self):
        snapshots = iter([
            identity(),
            identity(),
            identity(container_id="c" * 64, ipv4="192.0.2.11", ipv6="2001:db8::11", veth="vethdef456"),
        ])
        with self.assertRaisesRegex(RuntimeQuarantineError, "during nft commit"):
            self.run_controller(lambda _name: next(snapshots))
        self.assertEqual(len(self.applied), 1)
        self.assertEqual(len(self.deny_only), 1)
        self.assertIn("192.0.2.10", self.deny_only[0][0])
        self.assertIn("192.0.2.11", self.deny_only[0][0])
        self.assertIn("2001:db8::10", self.deny_only[0][0])
        self.assertIn("2001:db8::11", self.deny_only[0][0])
        self.assertEqual(set(self.deny_only[0][1]), {"vethabc123", "vethdef456"})
        state = json.loads(self.state.read_text(encoding="utf-8"))
        self.assertEqual(state["status"], "identity_changed_deny_only")
        self.assertFalse(self.proof.exists())
        self.assertFalse(self.staging.exists())

    def test_apply_failure_is_persisted_and_readiness_remains_blocked(self):
        def fail(_policy):
            raise RuntimeError("nft apply failed")
        with self.assertRaisesRegex(RuntimeError, "nft apply failed"):
            reconcile_runtime_quarantine(
                self.config,
                state_path=self.state,
                lock_path=self.lock,
                inspector=lambda _name: identity(),
                apply_policy=fail,
                apply_deny_only=self.deny,
                readback_policy=self.readback,
                publish_inputs=self.publish_inputs,
                issue_proof=self.issue_proof,
                proof_path=self.proof,
                private_key_path=self.root / "unused-private.pem",
                require_root=False,
            )
        state = json.loads(self.state.read_text(encoding="utf-8"))
        self.assertEqual(state["status"], "apply_failed")

    def test_retries_same_generation_after_recorded_apply_failure(self):
        def fail(_policy):
            raise RuntimeError("transient apply failure")
        with self.assertRaisesRegex(RuntimeError, "transient"):
            reconcile_runtime_quarantine(
                self.config,
                state_path=self.state,
                lock_path=self.lock,
                inspector=lambda _name: identity(),
                apply_policy=fail,
                apply_deny_only=self.deny,
                readback_policy=self.readback,
                publish_inputs=self.publish_inputs,
                issue_proof=self.issue_proof,
                proof_path=self.proof,
                private_key_path=self.root / "unused-private.pem",
                require_root=False,
            )
        result = self.run_controller(lambda _name: identity())
        self.assertEqual(result["status"], "quarantined")


    def test_publishes_read_only_public_key_and_live_procfs_boot_id(self):
        self.proof.parent.mkdir(parents=True, exist_ok=True)
        public_key = self.root / "public.pem"
        public_key.write_text(
            "-----BEGIN PUBLIC KEY-----\ntest\n-----END PUBLIC KEY-----\n",
            encoding="ascii",
        )
        result = _publish_quarantine_verifier_inputs(
            public_key_path=public_key,
            boot_id_path=Path("/proc/sys/kernel/random/boot_id"),
            output_dir=self.proof.parent,
            require_root=False,
        )
        self.assertEqual(result["host_boot_id"], (self.proof.parent / "host-boot-id").read_text().strip())
        self.assertEqual(
            (self.proof.parent / "ed25519-public.pem").read_text(encoding="ascii"),
            public_key.read_text(encoding="ascii"),
        )
        self.assertEqual((self.proof.parent / "ed25519-public.pem").stat().st_mode & 0o777, 0o644)
        self.assertEqual((self.proof.parent / "host-boot-id").stat().st_mode & 0o777, 0o444)

    def test_invalidates_stale_proof_before_firewall_apply(self):
        self.proof.parent.mkdir(parents=True, exist_ok=True)
        self.proof.write_text("stale-proof", encoding="ascii")
        observed = []
        def apply_and_observe(policy):
            observed.append(not self.proof.exists())
            self.applied.append(policy)
        reconcile_runtime_quarantine(
            self.config,
            state_path=self.state,
            lock_path=self.lock,
            proof_path=self.proof,
            private_key_path=self.root / "unused-private.pem",
            inspector=lambda _name: identity(),
            apply_policy=apply_and_observe,
            apply_deny_only=self.deny,
            readback_policy=self.readback,
            publish_inputs=self.publish_inputs,
            issue_proof=self.issue_proof,
            require_root=False,
        )
        self.assertEqual(observed, [True])

    def test_proof_issuer_failure_leaves_no_public_proof_and_can_retry_same_generation(self):
        def fail_proof(**_kwargs):
            raise RuntimeError("signer unavailable")
        with self.assertRaisesRegex(RuntimeQuarantineError, "proof issuance failed"):
            reconcile_runtime_quarantine(
                self.config,
                state_path=self.state,
                lock_path=self.lock,
                proof_path=self.proof,
                private_key_path=self.root / "unused-private.pem",
                inspector=lambda _name: identity(),
                apply_policy=self.apply,
                apply_deny_only=self.deny,
                readback_policy=self.readback,
                publish_inputs=self.publish_inputs,
                issue_proof=fail_proof,
                require_root=False,
            )
        self.assertFalse(self.proof.exists())
        state = json.loads(self.state.read_text(encoding="utf-8"))
        self.assertEqual(state["status"], "proof_issue_failed")
        result = self.run_controller(lambda _name: identity())
        self.assertEqual(result["status"], "quarantined")
        self.assertTrue(self.proof.exists())

    def test_kernel_readback_change_during_proof_staging_installs_deny_only(self):
        self.readbacks = ["candidate-table", "changed-table"]
        with self.assertRaisesRegex(RuntimeQuarantineError, "final verification failed"):
            self.run_controller(lambda _name: identity())
        self.assertFalse(self.proof.exists())
        self.assertFalse(self.staging.exists())
        self.assertEqual(len(self.deny_only), 1)
        state = json.loads(self.state.read_text(encoding="utf-8"))
        self.assertEqual(state["status"], "apply_failed")


if __name__ == "__main__":
    unittest.main()
