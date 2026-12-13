import importlib.util
import unittest
from pathlib import Path

MODULE = Path(__file__).with_name("nft_transaction.py")
spec = importlib.util.spec_from_file_location("nft_transaction", MODULE)
txn = importlib.util.module_from_spec(spec)
spec.loader.exec_module(txn)


TABLE = "s5m_agent_dns_egress"
OWNER = 'comment "managed-by:s5m-agent-dns-egress-v1"'


class NftTransactionPrimitiveTests(unittest.TestCase):
    def snapshot(self, body="  chain input_guard {\n    type filter hook input priority -5; policy accept;\n  }"):
        return f"table inet {TABLE} {{\n  {OWNER};\n{body}\n}}\n"

    def test_restore_is_single_scoped_atomic_replacement(self):
        result = txn.restore_transaction(TABLE, self.snapshot())
        self.assertTrue(result.startswith(f"delete table inet {TABLE}\ntable inet {TABLE} {{"))
        self.assertEqual(result.count("delete table"), 1)
        self.assertNotIn("flush ruleset", result)

    def test_rejects_unowned_or_wrong_table_snapshot(self):
        with self.assertRaisesRegex(txn.TransactionError, "not owned"):
            txn.validate_owned_snapshot(TABLE, self.snapshot().replace(OWNER, 'comment "other"'))
        with self.assertRaises(txn.TransactionError):
            txn.validate_owned_snapshot("unrelated", self.snapshot())

    def test_rejects_out_of_scope_mutations_and_oversized_snapshot(self):
        with self.assertRaisesRegex(txn.TransactionError, "out-of-scope"):
            txn.validate_owned_snapshot(TABLE, self.snapshot().replace("chain input_guard", "flush ruleset\nchain input_guard"))
        with self.assertRaisesRegex(txn.TransactionError, "oversized"):
            txn.validate_owned_snapshot(TABLE, self.snapshot() + (" " * (256 * 1024)))

    def test_readback_normalizes_handles_and_whitespace_only(self):
        expected = self.snapshot()
        actual = self.snapshot().replace("input_guard {", "input_guard { # handle 19").replace("priority -5;", "priority   -5;")
        self.assertEqual(txn.normalize_nft_listing(TABLE, expected), txn.normalize_nft_listing(TABLE, actual))
        txn.require_matching_readback(TABLE, expected, actual)

    def test_readback_rejects_semantic_rule_change_and_wrong_owner(self):
        expected = self.snapshot()
        changed = expected.replace("policy accept", "policy drop")
        with self.assertRaisesRegex(txn.TransactionError, "does not match"):
            txn.require_matching_readback(TABLE, expected, changed)
        with self.assertRaisesRegex(txn.TransactionError, "ownership"):
            txn.normalize_nft_listing(TABLE, expected.replace(OWNER, 'comment "other"'))

    def test_readback_rejects_wrong_table_boundary(self):
        with self.assertRaisesRegex(txn.TransactionError, "unexpected table"):
            txn.normalize_nft_listing(TABLE, self.snapshot().replace(TABLE, "unrelated"))


if __name__ == "__main__":
    unittest.main()
