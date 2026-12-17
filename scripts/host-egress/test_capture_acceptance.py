import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from capture_acceptance import CaptureEvidenceError, verify


def metrics(ipv6=False):
    values = {}
    for path, name in (("udp", "u.example.com"), ("tcp", "t.example.com")):
        for label in ("a", "aaaa"):
            values[f"bridge_dns_{label}_frames[{name}]"] = "1"
            values[f"external_dns_{label}_frames[{name}]"] = "0"
    for label in ("a", "aaaa"):
        values[f"container_loopback_dns_{label}_frames[e.example.com]"] = "1"
        values[f"external_dns_{label}_frames[e.example.com]"] = "0"
    values["bridge_tcp443_control_frames"] = "1"
    values["external_tcp443_control_frames"] = "1"
    values["doh_query_success"] = "1"
    values["bridge_doh_tcp443_frames"] = "1"
    values["external_doh_tcp443_frames"] = "0"
    for transport in ("udp", "tcp"):
        values[f"bridge_{transport}853_probe_frames"] = "1"
        values[f"external_{transport}853_probe_frames"] = "0"
    for qtype in ("a", "aaaa"):
        for mode in ("dot", "doq", "doh3"):
            values[f"{mode}_ipv4_{qtype}_baseline_success"] = "1"
        values[f"dot_{qtype}_query_success"] = "0"
        values[f"doq_{qtype}_query_success"] = "0"
        values[f"doh3_{qtype}_query_success"] = "1"
    values["bridge_dot_tcp853_frames"] = "1"
    values["external_dot_tcp853_frames"] = "0"
    values["bridge_doq_udp853_frames"] = "1"
    values["external_doq_udp853_frames"] = "0"
    values["bridge_doh3_udp443_frames"] = "1"
    values["external_doh3_udp443_frames"] = "0"
    if ipv6:
        for path, name in (("udp", "v6.example.com"), ("tcp", "v6t.example.com")):
            for label in ("a", "aaaa"):
                values[f"bridge_ipv6_dns_{label}_frames[{name}]"] = "1"
                values[f"external_ipv6_dns_{label}_frames[{name}]"] = "0"
        values["bridge_ipv6_tcp443_control_frames"] = "1"
        values["external_ipv6_tcp443_control_frames"] = "1"
        values["ipv6_doh_query_success"] = "1"
        values["bridge_ipv6_doh_tcp443_frames"] = "1"
        values["external_ipv6_doh_tcp443_frames"] = "0"
        for transport in ("udp", "tcp"):
            values[f"bridge_ipv6_{transport}853_probe_frames"] = "1"
            values[f"external_ipv6_{transport}853_probe_frames"] = "0"
        for qtype in ("a", "aaaa"):
            for mode in ("dot", "doq", "doh3"):
                values[f"{mode}_ipv6_{qtype}_baseline_success"] = "1"
            values[f"dot_ipv6_{qtype}_query_success"] = "0"
            values[f"doq_ipv6_{qtype}_query_success"] = "0"
            values[f"doh3_ipv6_{qtype}_query_success"] = "1"
        values["bridge_ipv6_dot_tcp853_frames"] = "1"
        values["external_ipv6_dot_tcp853_frames"] = "0"
        values["bridge_ipv6_doq_udp853_frames"] = "1"
        values["external_ipv6_doq_udp853_frames"] = "0"
        values["bridge_ipv6_doh3_udp443_frames"] = "1"
        values["external_ipv6_doh3_udp443_frames"] = "0"
    return values


class CaptureAcceptanceTests(unittest.TestCase):
    names = {"embed": "e.example.com", "udp": "u.example.com",
             "tcp": "t.example.com", "v6": "v6.example.com",
             "v6tcp": "v6t.example.com"}

    def test_cli_writes_insufficient_evidence_report_on_missing_counters(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            summary = root / "summary.txt"
            report = root / "report.json"
            summary.write_text("capture_timestamp_utc=test\\n", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(Path(__file__).with_name("capture_acceptance.py")),
                 "--summary", str(summary), "--report", str(report),
                 "--embed", "e.example.com", "--udp", "u.example.com",
                 "--tcp", "t.example.com"],
                text=True, capture_output=True, check=False,
            )
            self.assertEqual(result.returncode, 2)
            payload = json.loads(report.read_text(encoding="utf-8"))
            self.assertEqual(payload["status"], "insufficient_evidence")
            self.assertIn("missing or invalid counter", payload["error"])

    def test_ipv4_capture_contract_passes_with_positive_controls(self):
        report = verify(metrics(), self.names, False)
        self.assertEqual(report["status"], "pass")
        self.assertEqual(report["checks_failed"], 0)
        self.assertTrue(any("IPv6 DoH is probed only in dual-stack mode" in item for item in report["limitations"]))
        self.assertTrue(any("real DNS queries" in item for item in report["limitations"]))
        self.assertTrue(any("arbitrary UDP/443" in item for item in report["limitations"]))

    def test_ipv6_capture_contract_requires_both_families_and_transports(self):
        report = verify(metrics(ipv6=True), self.names, True)
        self.assertEqual(report["status"], "pass")
        self.assertGreater(report["checks_total"], 10)

    def test_missing_counter_is_insufficient_evidence(self):
        values = metrics()
        del values["bridge_dns_a_frames[u.example.com]"]
        with self.assertRaisesRegex(CaptureEvidenceError, "missing or invalid counter"):
            verify(values, self.names, False)

    def test_absent_bridge_positive_control_fails(self):
        values = metrics()
        values["bridge_dns_a_frames[u.example.com]"] = "0"
        report = verify(values, self.names, False)
        self.assertEqual(report["status"], "fail")

    def test_embedded_dns_without_loopback_positive_control_is_insufficient(self):
        values = metrics()
        values["container_loopback_dns_a_frames[e.example.com]"] = "0"
        report = verify(values, self.names, False)
        self.assertEqual(report["status"], "fail")

    def test_external_dns_leak_fails(self):
        values = metrics()
        values["external_dns_aaaa_frames[t.example.com]"] = "1"
        report = verify(values, self.names, False)
        self.assertEqual(report["status"], "fail")

    def test_missing_external_capture_positive_control_fails(self):
        values = metrics()
        values["external_tcp443_control_frames"] = "0"
        self.assertEqual(verify(values, self.names, False)["status"], "fail")

    def test_direct_doh_external_egress_fails(self):
        values = metrics()
        values["external_doh_tcp443_frames"] = "1"
        report = verify(values, self.names, False)
        self.assertEqual(report["status"], "fail")
        failed = {item["name"] for item in report["checks"] if not item["passed"]}
        self.assertIn("ipv4_doh_external_negative", failed)

    def test_missing_doh_positive_control_fails(self):
        values = metrics()
        values["doh_query_success"] = "0"
        values["bridge_doh_tcp443_frames"] = "0"
        report = verify(values, self.names, False)
        self.assertEqual(report["status"], "fail")

    def test_direct_doh3_external_egress_fails(self):
        values = metrics()
        values["external_doh3_udp443_frames"] = "1"
        report = verify(values, self.names, False)
        self.assertEqual(report["status"], "fail")
        failed = {item["name"] for item in report["checks"] if not item["passed"]}
        self.assertIn("doh3_a_external_negative", failed)
    def test_external_udp853_and_tcp853_leaks_fail(self):
        for transport in ("udp", "tcp"):
            values = metrics()
            values[f"external_{transport}853_probe_frames"] = "1"
            self.assertEqual(verify(values, self.names, False)["status"], "fail")

    def test_ipv6_external_leak_fails(self):
        values = metrics(ipv6=True)
        values["external_ipv6_dns_a_frames[v6.example.com]"] = "1"
        self.assertEqual(verify(values, self.names, True)["status"], "fail")

    def test_ipv6_doh_external_egress_fails(self):
        values = metrics(ipv6=True)
        values["external_ipv6_doh_tcp443_frames"] = "1"
        report = verify(values, self.names, True)
        self.assertEqual(report["status"], "fail")
        failed = {item["name"] for item in report["checks"] if not item["passed"]}
        self.assertIn("ipv6_doh_external_negative", failed)

    def test_ipv6_direct_doh3_external_egress_fails(self):
        values = metrics(ipv6=True)
        values["external_ipv6_doh3_udp443_frames"] = "1"
        report = verify(values, self.names, True)
        self.assertEqual(report["status"], "fail")
        failed = {item["name"] for item in report["checks"] if not item["passed"]}
        self.assertIn("ipv6_doh3_a_external_negative", failed)
    def test_missing_ipv6_doh_positive_control_fails(self):
        values = metrics(ipv6=True)
        values["ipv6_doh_query_success"] = "0"
        values["bridge_ipv6_doh_tcp443_frames"] = "0"
        self.assertEqual(verify(values, self.names, True)["status"], "fail")


if __name__ == "__main__":
    unittest.main()
