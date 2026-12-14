import importlib.util
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).parent
for name, filename in (
    ("active_runtime_config", "active_runtime_config.py"),
    ("active_runtime_lifecycle", "active_runtime_lifecycle.py"),
    ("container_identity", "container_identity.py"),
    ("nft_transaction", "nft_transaction.py"),
    ("attestation", "attestation.py"),
    ("host_attestation_pipeline", "host_attestation_pipeline.py"),
):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    import sys
    sys.modules[name] = module
    spec.loader.exec_module(module)

config_mod = sys.modules["active_runtime_config"]
lifecycle_mod = sys.modules["active_runtime_lifecycle"]
identity_mod = sys.modules["container_identity"]
pipeline = sys.modules["host_attestation_pipeline"]

TABLE = "s5m_agent_dns_egress"
RULES = 'table inet s5m_agent_dns_egress {\n comment "managed-by:s5m-agent-dns-egress-v1"\n chain output {\n }\n}\n'


class HostAttestationPipelineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        os.chmod(self.root, 0o700)
        self.keys = self.root / "keys"
        self.keys.mkdir(mode=0o700)
        self.private = self.keys / "private.pem"
        self.public = self.keys / "public.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", str(self.private)], check=True, capture_output=True)
        os.chmod(self.private, 0o600)
        subprocess.run(["openssl", "pkey", "-in", str(self.private), "-pubout", "-out", str(self.public)], check=True, capture_output=True)
        os.chmod(self.public, 0o644)
        self.home = self.root / "agent"
        self.home.mkdir(mode=0o700)
        self.config_file = self.home / "config.yaml"
        self.config_file.write_text("mixed-port: 7890\n")
        os.chmod(self.config_file, 0o600)
        self.identity = identity_mod.ContainerIdentity(
            container_id="c" * 64, name="s5m-agent", running=True,
            privileged=False, network_mode="bridge",
            networks=(identity_mod.NetworkIdentity("agent-net", "d" * 64, "bridge", ("172.18.0.2",)),),
        )
        self.active = config_mod.ActiveRuntimeConfig(
            container_id="c" * 64, container_name="s5m-agent",
            container_path="/data/config.yaml", host_path=str(self.config_file),
            mount_type="bind", size_bytes=self.config_file.stat().st_size, sha256="a" * 64,
        )
        self.lifecycle = lifecycle_mod.ActiveRuntimeLifecycle(
            container_id="c" * 64, request_id="cfg-123456", generation=7,
            runtime_config_sha256="a" * 64, state_path=str(self.home / ".s5m-runtime-state.json"),
        )
        self.generation = self.root / "state" / "generation"
        (self.root / "state").mkdir(mode=0o700)
        self.output_dir = self.root / "published"
        self.output_dir.mkdir(mode=0o700)
        self.output = self.output_dir / "current-attestation.json"
        self.identity_output = self.output_dir / "current-identity.json"

    def tearDown(self):
        self.temp.cleanup()

    def issue(self, **changes):
        values = {
            "before_identity": self.identity, "after_identity": self.identity,
            "active_config": self.active, "lifecycle": self.lifecycle,
            "table": TABLE, "expected_nft_listing": RULES,
            "readback_nft_listing": RULES, "private_key_path": self.private,
            "generation_path": self.generation, "output_path": self.output,
            "identity_output_path": self.identity_output,
            "transaction_state": "applied", "now": 1_800_000_000,
            "require_root": False,
        }
        values.update(changes)
        return pipeline.issue_after_verified_apply(**values)

    def test_issues_signed_evidence_only_for_fully_bound_applied_transaction(self):
        result = self.issue()
        self.assertEqual(result["host_egress_generation"], 1)
        self.assertEqual(result["config_request_id"], "cfg-123456")
        self.assertTrue(self.output.exists())
        self.assertTrue(self.identity_output.exists())
        expected_identity = __import__("json").dumps(
            self.identity.as_dict(), sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        self.assertEqual(self.identity_output.read_bytes(), expected_identity)
        self.assertEqual((self.output.stat().st_mode & 0o777), 0o644)
        self.assertEqual((self.identity_output.stat().st_mode & 0o777), 0o644)

    def test_generation_is_monotonic_across_repeated_issues(self):
        self.assertEqual(self.issue()["host_egress_generation"], 1)
        self.assertEqual(self.issue()["host_egress_generation"], 2)

    def test_reuses_valid_attestation_without_advancing_generation(self):
        self.assertEqual(self.issue()["host_egress_generation"], 1)
        reused = pipeline.reuse_current_attestation(
            before_identity=self.identity, after_identity=self.identity,
            active_config=self.active, lifecycle=self.lifecycle,
            table=TABLE, expected_nft_listing=RULES, readback_nft_listing=RULES,
            public_key_path=self.public, output_path=self.output,
            identity_output_path=self.identity_output, now=1_800_000_050, require_root=False,
        )
        self.assertIsNotNone(reused)
        self.assertTrue(reused["reused"])
        self.assertEqual(reused["host_egress_generation"], 1)
        self.assertEqual(self.generation.read_text().strip(), "1")

    def test_does_not_reuse_expired_or_changed_evidence(self):
        self.issue()
        expired = pipeline.reuse_current_attestation(
            before_identity=self.identity, after_identity=self.identity,
            active_config=self.active, lifecycle=self.lifecycle,
            table=TABLE, expected_nft_listing=RULES, readback_nft_listing=RULES,
            public_key_path=self.public, output_path=self.output,
            identity_output_path=self.identity_output, now=1_800_000_301, require_root=False,
        )
        self.assertIsNone(expired)
        changed = pipeline.reuse_current_attestation(
            before_identity=self.identity, after_identity=self.identity,
            active_config=self.active, lifecycle=self.lifecycle,
            table=TABLE, expected_nft_listing=RULES,
            readback_nft_listing=RULES.replace("chain output", "chain input"),
            public_key_path=self.public, output_path=self.output,
            identity_output_path=self.identity_output, now=1_800_000_050, require_root=False,
        )
        self.assertIsNone(changed)

    def test_rejects_unapplied_transaction_and_nft_mismatch(self):
        with self.assertRaises(pipeline.HostAttestationPipelineError):
            self.issue(transaction_state="recovery_required")
        with self.assertRaises(pipeline.HostAttestationPipelineError):
            self.issue(readback_nft_listing=RULES.replace("chain output", "chain input"))

    def test_rejects_container_or_active_generation_mismatch(self):
        changed = identity_mod.ContainerIdentity(
            container_id="e" * 64, name="s5m-agent", running=True,
            privileged=False, network_mode="bridge", networks=self.identity.networks,
        )
        with self.assertRaises(pipeline.HostAttestationPipelineError):
            self.issue(after_identity=changed)
        wrong = lifecycle_mod.ActiveRuntimeLifecycle(
            container_id="c" * 64, request_id="cfg-123456", generation=7,
            runtime_config_sha256="b" * 64, state_path=self.lifecycle.state_path,
        )
        with self.assertRaises(pipeline.HostAttestationPipelineError):
            self.issue(lifecycle=wrong)

    def test_does_not_reuse_when_identity_snapshot_is_missing_or_changed(self):
        self.issue()
        original = self.identity_output.read_bytes()
        self.identity_output.unlink()
        missing = pipeline.reuse_current_attestation(
            before_identity=self.identity, after_identity=self.identity,
            active_config=self.active, lifecycle=self.lifecycle,
            table=TABLE, expected_nft_listing=RULES, readback_nft_listing=RULES,
            public_key_path=self.public, output_path=self.output,
            identity_output_path=self.identity_output,
            now=1_800_000_050, require_root=False,
        )
        self.assertIsNone(missing)
        self.identity_output.write_bytes(original + b" ")
        os.chmod(self.identity_output, 0o644)
        changed = pipeline.reuse_current_attestation(
            before_identity=self.identity, after_identity=self.identity,
            active_config=self.active, lifecycle=self.lifecycle,
            table=TABLE, expected_nft_listing=RULES, readback_nft_listing=RULES,
            public_key_path=self.public, output_path=self.output,
            identity_output_path=self.identity_output,
            now=1_800_000_050, require_root=False,
        )
        self.assertIsNone(changed)

    def test_rejects_unsafe_generation_file(self):
        self.generation.write_text("bad\n")
        os.chmod(self.generation, 0o600)
        with self.assertRaises(pipeline.HostAttestationPipelineError):
            self.issue()


if __name__ == "__main__":
    unittest.main()
