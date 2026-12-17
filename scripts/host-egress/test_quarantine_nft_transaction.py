import unittest
from types import SimpleNamespace

from quarantine_nft_transaction import (
    OWNER,
    QuarantineTransactionError,
    apply_quarantine_policy,
    readback_quarantine_policy,
)

POLICY = {
    "schema_version": 2,
    "generation": 11,
    "container_id": "a" * 64,
    "container_addresses": ["172.20.0.2", "fd00:1234::2"],
    "host_veth_interfaces": ["vethabc123"],
    "controller_endpoints": [
        {"address": "203.0.113.10", "protocol": "tcp", "port": 443},
        {"address": "2001:db8::10", "protocol": "tcp", "port": 443},
    ],
    "bootstrap_dot_addresses": ["198.51.100.53", "2001:db8::53"],
}


class FakeNft:
    def __init__(self, *, owned=False, fail_candidate_readback=False, fail_fallback=False):
        self.table = None
        self.calls = []
        self.fail_candidate_readback = fail_candidate_readback
        self.fail_fallback = fail_fallback
        if owned:
            self.table = self.rendered_deny_all()

    def rendered_deny_all(self):
        return (
            "table inet s5m_agent_quarantine {\n"
            f"  {OWNER};\n"
            "  chain input_quarantine {\n"
            "    type filter hook input priority -5; policy accept;\n"
            "    ip saddr 172.20.0.2 drop\n"
            "    ip6 saddr fd00:1234::2 drop\n"
            "  }\n"
            "  chain forward_quarantine {\n"
            "    type filter hook forward priority -5; policy accept;\n"
            "    ip saddr 172.20.0.2 drop\n"
            "    ip6 saddr fd00:1234::2 drop\n"
            "  }\n"
            "}\n"
        )

    def __call__(self, args, *, input=None, text=None, capture_output=None):
        self.calls.append((args, input))
        if args == ["nft", "list", "tables"]:
            output = "table inet s5m_agent_quarantine\n" if self.table else ""
            return SimpleNamespace(returncode=0, stdout=output, stderr="")
        if args == ["nft", "list", "table", "inet", "s5m_agent_quarantine"]:
            if self.fail_candidate_readback and self.table and "tcp dport 443 accept" in self.table:
                return SimpleNamespace(returncode=0, stdout="table inet s5m_agent_quarantine {\n", stderr="")
            return SimpleNamespace(returncode=0, stdout=self.table or "", stderr="")
        if args in (["nft", "-c", "-f", "-"], ["nft", "-f", "-"]):
            if args[1] == "-f" and input:
                if self.fail_fallback and " dport " not in input:
                    return SimpleNamespace(returncode=1, stdout="", stderr="simulated fallback failure")
                if input.startswith("delete table "):
                    input = input.split("\n", 1)[1]
                self.table = input
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        raise AssertionError(args)


class QuarantineNftTransactionTests(unittest.TestCase):
    def test_new_table_is_syntax_checked_applied_and_read_back(self):
        fake = FakeNft()
        apply_quarantine_policy(POLICY, runner=fake)
        commands = [args for args, _ in fake.calls]
        self.assertIn(["nft", "-c", "-f", "-"], commands)
        self.assertIn(["nft", "-f", "-"], commands)
        self.assertIn("tcp dport 853 accept", fake.table)
        self.assertNotIn("udp dport 853 accept", fake.table)
        self.assertIn('iifname "vethabc123" drop', fake.table)

    def test_owned_table_is_replaced_in_one_scoped_batch(self):
        fake = FakeNft(owned=True)
        apply_quarantine_policy(POLICY, runner=fake)
        apply_calls = [script for args, script in fake.calls if args == ["nft", "-f", "-"]]
        self.assertEqual(len(apply_calls), 1)
        self.assertTrue(apply_calls[0].startswith("delete table inet s5m_agent_quarantine\n"))

    def test_unowned_table_is_never_replaced(self):
        fake = FakeNft()
        fake.table = 'table inet s5m_agent_quarantine {\n comment "other";\n}'
        with self.assertRaisesRegex(QuarantineTransactionError, "not owned"):
            apply_quarantine_policy(POLICY, runner=fake)
        self.assertFalse(any(args == ["nft", "-f", "-"] for args, _ in fake.calls))

    def test_readback_failure_installs_and_verifies_deny_only_policy(self):
        fake = FakeNft(fail_candidate_readback=True)
        with self.assertRaisesRegex(QuarantineTransactionError, "deny-only quarantine was installed and verified"):
            apply_quarantine_policy(POLICY, runner=fake)
        self.assertNotIn("tcp dport 443 accept", fake.table)
        self.assertNotIn("tcp dport 853 accept", fake.table)
        self.assertIn("ip saddr 172.20.0.2 drop", fake.table)
        self.assertIn("ip6 saddr fd00:1234::2 drop", fake.table)

    def test_failed_deny_only_fallback_is_critical_and_never_claimed_successful(self):
        fake = FakeNft(fail_candidate_readback=True, fail_fallback=True)
        with self.assertRaisesRegex(QuarantineTransactionError, "CRITICAL"):
            apply_quarantine_policy(POLICY, runner=fake)

    def test_explicit_readback_helper_returns_only_verified_kernel_snapshot(self):
        fake = FakeNft()
        apply_quarantine_policy(POLICY, runner=fake)
        snapshot = readback_quarantine_policy(POLICY, runner=fake)
        self.assertEqual(snapshot, fake.table)

    def test_explicit_readback_helper_rejects_drifted_kernel_snapshot(self):
        fake = FakeNft()
        apply_quarantine_policy(POLICY, runner=fake)
        fake.table = "table inet s5m_agent_quarantine {\\n  " + OWNER + ";\\n}\\n"
        with self.assertRaisesRegex(QuarantineTransactionError, "rule set differs"):
            readback_quarantine_policy(POLICY, runner=fake)

    def test_invalid_table_and_incomplete_policy_fail_before_nft(self):
        fake = FakeNft()
        with self.assertRaises(QuarantineTransactionError):
            apply_quarantine_policy(POLICY, table="filter", runner=fake)
        self.assertEqual(fake.calls, [])


if __name__ == "__main__":
    unittest.main()
