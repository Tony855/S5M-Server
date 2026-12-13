import importlib.util
import sys
import unittest
from datetime import datetime, timezone, timedelta
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).parent
for module_name, filename in (
    ("container_identity", "container_identity.py"),
    ("active_runtime_config", "active_runtime_config.py"),
):
    spec = importlib.util.spec_from_file_location(module_name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)

spec = importlib.util.spec_from_file_location("readiness", ROOT / "readiness.py")
readiness = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = readiness
spec.loader.exec_module(readiness)

identity_mod = sys.modules["container_identity"]
config_mod = sys.modules["active_runtime_config"]
NOW = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)
SHA_A = "a" * 64
SHA_B = "b" * 64
CONTAINER_ID = "c" * 64


def evidence():
    network = identity_mod.NetworkIdentity(
        name="agent-net", network_id="d" * 64, driver="bridge",
        addresses=("172.18.0.2", "2001:db8::2"),
    )
    identity = identity_mod.ContainerIdentity(
        container_id=CONTAINER_ID, name="s5m-agent", running=True,
        privileged=False, network_mode="bridge", networks=(network,),
    )
    active = config_mod.ActiveRuntimeConfig(
        container_id=CONTAINER_ID, container_name="s5m-agent",
        container_path="/data/config.yaml", host_path="/srv/agent/config.yaml",
        mount_type="volume", size_bytes=128, sha256=SHA_A,
    )
    agent = {
        "mihomo_runtime_rules_verified": True,
        "runtime_config_sha256": SHA_A,
        "runtime_config_generation": 9,
    }
    nft = {
        "expected_sha256": SHA_B, "readback_sha256": SHA_B,
        "transaction_state": "applied",
    }
    return identity, active, agent, nft


class ReadinessTests(unittest.TestCase):
    def evaluate(self, **changes):
        identity, active, agent, nft = evidence()
        values = {
            "identity": identity, "active_config": active,
            "agent_runtime": agent, "nft_readback": nft,
            "observed_at": "2026-12-13T11:59:00Z",
            "expires_at": "2026-12-13T12:01:00Z", "now": NOW,
        }
        values.update(changes)
        return readiness.evaluate_readiness(**values)

    def test_accepts_fully_bound_current_evidence(self):
        result = self.evaluate()
        self.assertTrue(result["host_egress_ready"])
        self.assertTrue(result["identity_verified"])
        self.assertTrue(result["active_config_provenance_verified"])
        self.assertTrue(result["agent_runtime_verified"])
        self.assertTrue(result["nft_readback_verified"])
        self.assertEqual(result["runtime_config_generation"], 9)
        self.assertEqual(len(result["attestation_sha256"]), 64)

    def test_rejects_container_identity_mismatch(self):
        identity, active, agent, nft = evidence()
        wrong = config_mod.ActiveRuntimeConfig(
            container_id="e" * 64, container_name="s5m-agent",
            container_path="/data/config.yaml", host_path="/srv/config.yaml",
            mount_type="volume", size_bytes=128, sha256=SHA_A,
        )
        with self.assertRaisesRegex(readiness.ReadinessError, "different Agent"):
            self.evaluate(active_config=wrong)

    def test_rejects_agent_config_digest_mismatch(self):
        _, _, agent, _ = evidence()
        agent["runtime_config_sha256"] = SHA_B
        with self.assertRaisesRegex(readiness.ReadinessError, "does not match"):
            self.evaluate(agent_runtime=agent)

    def test_rejects_unverified_agent_runtime(self):
        _, _, agent, _ = evidence()
        agent["mihomo_runtime_rules_verified"] = False
        with self.assertRaises(readiness.ReadinessError):
            self.evaluate(agent_runtime=agent)

    def test_rejects_missing_zero_fractional_and_boolean_generation(self):
        for generation in (None, 0, 1.5, True):
            _, _, agent, _ = evidence()
            agent["runtime_config_generation"] = generation
            with self.subTest(generation=generation), self.assertRaises(readiness.ReadinessError):
                self.evaluate(agent_runtime=agent)

    def test_rejects_nft_readback_mismatch_or_unapplied_transaction(self):
        _, _, _, nft = evidence()
        nft["readback_sha256"] = SHA_A
        with self.assertRaisesRegex(readiness.ReadinessError, "does not match"):
            self.evaluate(nft_readback=nft)
        _, _, _, nft = evidence()
        nft["transaction_state"] = "recovery_required"
        with self.assertRaisesRegex(readiness.ReadinessError, "not in the applied"):
            self.evaluate(nft_readback=nft)

    def test_rejects_expired_future_or_invalid_evidence_window(self):
        for observed, expires in (
            ("2026-12-13T11:00:00Z", "2026-12-13T11:59:59Z"),
            ("2026-12-13T12:00:01Z", "2026-12-13T12:01:00Z"),
            ("2026-12-13T12:00:00Z", "2026-12-13T12:00:00Z"),
        ):
            with self.subTest(observed=observed, expires=expires), self.assertRaises(readiness.ReadinessError):
                self.evaluate(observed_at=observed, expires_at=expires)

    def test_rejects_naive_or_non_utc_now(self):
        with self.assertRaises(readiness.ReadinessError):
            self.evaluate(now=datetime(2026, 12, 13, 12, 0))
        with self.assertRaises(readiness.ReadinessError):
            self.evaluate(now=datetime(2026, 12, 13, 19, 0, tzinfo=timezone(timedelta(hours=7))))

    def test_rejects_non_bridge_network_identity(self):
        identity, _, _, _ = evidence()
        bad_network = identity_mod.NetworkIdentity(
            name="other", network_id="f" * 64, driver="macvlan",
            addresses=("172.18.0.2",),
        )
        bad = identity_mod.ContainerIdentity(
            container_id=CONTAINER_ID, name="s5m-agent", running=True,
            privileged=False, network_mode="bridge", networks=(bad_network,),
        )
        with self.assertRaisesRegex(readiness.ReadinessError, "bridge"):
            self.evaluate(identity=bad)


if __name__ == "__main__":
    unittest.main()
