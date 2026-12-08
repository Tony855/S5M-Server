import importlib.util
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

MODULE = Path(__file__).with_name("controller.py")
spec = importlib.util.spec_from_file_location("s5m_agent_egress_table_detection", MODULE)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


def result(code=0, stdout="", stderr=""):
    return SimpleNamespace(returncode=code, stdout=stdout, stderr=stderr)


class OwnedTableDetectionTests(unittest.TestCase):
    def test_missing_table_requires_successful_inventory(self):
        with patch.object(guard.subprocess, "run", return_value=result(stdout="table inet filter\ntable ip nat\n")) as run:
            self.assertFalse(guard.owned_table_exists())
        run.assert_called_once_with(["nft", "list", "tables"], text=True, capture_output=True)

    def test_inventory_failure_is_not_misclassified_as_missing(self):
        with patch.object(guard.subprocess, "run", return_value=result(1, stderr="Operation not permitted")):
            with self.assertRaisesRegex(guard.GuardError, "inventory failed"):
                guard.owned_table_exists()

    def test_present_table_inspection_failure_is_fatal(self):
        with patch.object(guard.subprocess, "run", side_effect=[
            result(stdout="table inet s5m_agent_dns_egress\n"),
            result(1, stderr="nftables unavailable"),
        ]):
            with self.assertRaisesRegex(guard.GuardError, "inspection failed"):
                guard.owned_table_exists()

    def test_owned_table_is_recognized(self):
        with patch.object(guard.subprocess, "run", side_effect=[
            result(stdout="table inet s5m_agent_dns_egress\n"),
            result(stdout='table inet s5m_agent_dns_egress {\n  comment "managed-by:s5m-agent-dns-egress-v1"\n}\n'),
        ]):
            self.assertTrue(guard.owned_table_exists())

    def test_unowned_table_is_rejected(self):
        with patch.object(guard.subprocess, "run", side_effect=[
            result(stdout="table inet s5m_agent_dns_egress\n"),
            result(stdout='table inet s5m_agent_dns_egress {\n  comment "other-owner"\n}\n'),
        ]):
            with self.assertRaisesRegex(guard.GuardError, "not owned"):
                guard.owned_table_exists()


if __name__ == "__main__":
    unittest.main()
