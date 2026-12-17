import base64
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT))
for name, filename in (
    ("container_identity", "container_identity.py"),
    ("active_runtime_config", "active_runtime_config.py"),
    ("active_runtime_lifecycle", "active_runtime_lifecycle.py"),
    ("nft_transaction", "nft_transaction.py"),
    ("attestation", "attestation.py"),
    ("host_attestation_pipeline", "host_attestation_pipeline.py"),
    ("plan_v2_attestation", "plan_v2_attestation.py"),
):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)

identity_mod = sys.modules["container_identity"]
config_mod = sys.modules["active_runtime_config"]
lifecycle_mod = sys.modules["active_runtime_lifecycle"]
signer = sys.modules["plan_v2_attestation"]

TABLE = "s5m_agent_dns_egress"
RULES = ('table inet s5m_agent_dns_egress {\n'
         ' comment "managed-by:s5m-agent-dns-egress-v1"\n'
         ' chain input_guard {\n }\n}\n')


class PlanV2AttestationTests(unittest.TestCase):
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
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)
        self.published = self.root / "published"
        self.published.mkdir(mode=0o700)
        self.output = self.published / "current-attestation.json"
        self.identity_output = self.published / "current-identity.json"
        self.identity = identity_mod.ContainerIdentity(
            container_id="c" * 64, name="s5m-agent", running=True,
            privileged=False, network_mode="bridge",
            networks=(identity_mod.NetworkIdentity("agent-net", "d" * 64, "bridge", ("172.18.0.2",)),),
        )
        self.active = config_mod.ActiveRuntimeConfig(
            container_id="c" * 64, container_name="s5m-agent",
            container_path="/data/config.yaml", host_path="/tmp/config.yaml",
            mount_type="bind", size_bytes=10, sha256="a" * 64,
        )
        self.lifecycle = lifecycle_mod.ActiveRuntimeLifecycle(
            container_id="c" * 64, request_id="cfg-123456", generation=8,
            runtime_config_sha256="a" * 64, state_path="/tmp/runtime-state.json",
        )
        self.plan_bytes = b'{"schema_version":2,"generation":12}\n'
        self.plan_sha = hashlib.sha256(self.plan_bytes).hexdigest()
        self.policy_sha = hashlib.sha256(b"canonical-compiled-policy").hexdigest()

    def tearDown(self):
        self.temp.cleanup()

    def issue(self, **changes):
        args = {
            "before_identity": self.identity, "after_identity": self.identity,
            "active_config": self.active, "lifecycle": self.lifecycle,
            "plan_generation": 12, "plan_sha256": self.plan_sha,
            "policy_sha256": self.policy_sha, "table": TABLE,
            "expected_nft_listing": RULES, "readback_nft_listing": RULES,
            "private_key_path": self.private, "generation_path": self.state / "generation",
            "output_path": self.output, "identity_output_path": self.identity_output,
            "transaction_state": "applied", "now": 1_800_000_000, "require_root": False,
        }
        args.update(changes)
        return signer.issue_plan_v2_attestation(**args)

    def test_issues_distinct_v2_proof_bound_to_plan_and_policy(self):
        result = self.issue()
        self.assertEqual(result["plan_generation"], 12)
        self.assertEqual(result["plan_sha256"], self.plan_sha)
        self.assertEqual(result["policy_sha256"], self.policy_sha)
        envelope = json.loads(self.output.read_text())
        self.assertEqual(envelope["schema"], signer.SCHEMA)
        payload = envelope["payload"]
        self.assertEqual(tuple(payload), signer.PAYLOAD_KEYS)
        self.assertEqual(payload["schema"], signer.PAYLOAD_SCHEMA)
        self.assertEqual(payload["plan_generation"], 12)
        self.assertEqual(payload["plan_sha256"], self.plan_sha)
        self.assertEqual(payload["policy_sha256"], self.policy_sha)
        signature = base64.b64decode(envelope["signature_ed25519"], validate=True)
        signed = self.root / "signed"
        sig = self.root / "sig"
        signed.write_bytes(signer.SIGNING_PREFIX + signer._canonical_payload(payload))
        sig.write_bytes(signature)
        check = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(self.public),
             "-rawin", "-in", str(signed), "-sigfile", str(sig)],
            capture_output=True, check=False,
        )
        self.assertEqual(check.returncode, 0)

    def test_rejects_readback_or_transaction_mismatch(self):
        with self.assertRaises(signer.PlanV2AttestationError):
            self.issue(transaction_state="recovery_required")
        with self.assertRaises(signer.PlanV2AttestationError):
            self.issue(readback_nft_listing=RULES.replace("input_guard", "forward_guard"))

    def test_rejects_invalid_plan_and_policy_digests(self):
        with self.assertRaises(signer.PlanV2AttestationError):
            self.issue(plan_sha256="not-a-digest")
        with self.assertRaises(signer.PlanV2AttestationError):
            self.issue(policy_sha256="F" * 64)

    def test_generation_is_monotonic(self):
        first = self.issue()
        second = self.issue()
        self.assertEqual(first["host_egress_generation"], 1)
        self.assertEqual(second["host_egress_generation"], 2)

    def test_verifies_current_proof_against_live_identity_config_and_kernel_policy(self):
        self.issue()
        verified = signer.verify_plan_v2_attestation(
            identity=self.identity,
            active_config=self.active,
            lifecycle=self.lifecycle,
            plan_generation=12,
            plan_sha256=self.plan_sha,
            policy_sha256=self.policy_sha,
            table=TABLE,
            expected_nft_listing=RULES,
            readback_nft_listing=RULES,
            public_key_path=self.public,
            output_path=self.output,
            identity_output_path=self.identity_output,
            now=1_800_000_001,
            require_root=False,
        )
        self.assertEqual(verified["plan_generation"], 12)
        self.assertEqual(verified["config_generation"], 8)
        with self.assertRaisesRegex(signer.PlanV2AttestationError, "expired or stale"):
            signer.verify_plan_v2_attestation(
                identity=self.identity,
                active_config=self.active,
                lifecycle=self.lifecycle,
                plan_generation=12,
                plan_sha256=self.plan_sha,
                policy_sha256=self.policy_sha,
                table=TABLE,
                expected_nft_listing=RULES,
                readback_nft_listing=RULES,
                public_key_path=self.public,
                output_path=self.output,
                identity_output_path=self.identity_output,
                now=1_800_000_301,
                require_root=False,
            )


if __name__ == "__main__":
    unittest.main()
