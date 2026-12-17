import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import protocol_probe


class ProtocolProbeTests(unittest.TestCase):
    def test_builds_distinct_a_and_aaaa_wire_queries(self):
        a, query_id = protocol_probe.build_dns_query("probe.example", "A")
        aaaa, _ = protocol_probe.build_dns_query("probe.example", "AAAA")
        self.assertEqual(query_id, 0x5A5A)
        self.assertNotEqual(a, aaaa)
        self.assertEqual(struct.unpack("!H", a[-4:-2])[0], 1)
        self.assertEqual(struct.unpack("!H", aaaa[-4:-2])[0], 28)

    def test_rejects_mismatched_dns_response(self):
        with self.assertRaisesRegex(ValueError, "does not match"):
            protocol_probe.validate_dns_response(struct.pack("!HHHHHH", 1, 0x8180, 1, 1, 0, 0), 0x5A5A)

    def test_accepts_matching_dns_response_header(self):
        response = struct.pack("!HHHHHH", 0x5A5A, 0x8180, 1, 1, 0, 0)
        protocol_probe.validate_dns_response(response, 0x5A5A)

    @patch("protocol_probe.subprocess.run")
    def test_doq_uses_quic_transport_and_ipv6_family(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, "answer", "")
        result = protocol_probe.run_kdig("doq", "probe.example", "AAAA", 6, 3)
        self.assertTrue(result["success"])
        args = run.call_args.args[0]
        self.assertIn("+quic", args)
        self.assertIn("-6", args)
        self.assertIn("@2606:4700:4700::1111", args)

    @patch("protocol_probe.subprocess.run")
    def test_dot_uses_tls_transport(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, "answer", "")
        result = protocol_probe.run_kdig("dot", "probe.example", "A", 4, 3)
        self.assertTrue(result["success"])
        self.assertIn("+tls", run.call_args.args[0])
        self.assertNotIn("+quic", run.call_args.args[0])

    @patch("protocol_probe.subprocess.run")
    def test_doh3_requires_http3_and_valid_dns_response(self, run):
        def execute(args, **kwargs):
            output = Path(args[args.index("--output") + 1])
            output.write_bytes(struct.pack("!HHHHHH", 0x5A5A, 0x8180, 1, 1, 0, 0))
            return subprocess.CompletedProcess(args, 0, "3", "")
        run.side_effect = execute
        result = protocol_probe.run_doh3("probe.example", "A", 4, 5)
        self.assertTrue(result["success"])
        args = run.call_args.args[0]
        self.assertIn("--http3-only", args)
        self.assertIn("cloudflare-dns.com:443:1.1.1.1", args)

    @patch("protocol_probe.subprocess.run")
    def test_doh3_rejects_http2_fallback(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, "2", "")
        result = protocol_probe.run_doh3("probe.example", "A", 4, 5)
        self.assertFalse(result["success"])
        self.assertIn("HTTP/3", result["stderr"])


if __name__ == "__main__":
    unittest.main()
