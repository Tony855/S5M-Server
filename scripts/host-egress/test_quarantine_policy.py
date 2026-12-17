import unittest

from quarantine_policy import (
    QuarantinePolicyError,
    compile_quarantine_policy,
    validate_policy,
)


BASE = {
    "schema_version": 2,
    "generation": 9,
    "container_id": "a" * 64,
    "container_addresses": ["172.20.0.2", "fd00:1234::2"],
    "host_veth_interfaces": ["vethabc123"],
    "controller_endpoints": [
        {"address": "203.0.113.10", "protocol": "tcp", "port": 443},
        {"address": "2001:db8::10", "protocol": "tcp", "port": 443},
    ],
    "bootstrap_dot_addresses": ["198.51.100.53", "2001:db8::53"],
}


class QuarantinePolicyTests(unittest.TestCase):
    def test_renders_dual_stack_default_deny_on_input_and_forward(self):
        rendered = compile_quarantine_policy(BASE)
        self.assertIn("chain input_quarantine", rendered)
        self.assertIn("chain forward_quarantine", rendered)
        self.assertIn('iifname "vethabc123" ip daddr 203.0.113.10 tcp dport 443 accept', rendered)
        self.assertIn('iifname "vethabc123" ip6 daddr 2001:db8::10 tcp dport 443 accept', rendered)
        self.assertIn('iifname "vethabc123" ip daddr 198.51.100.53 tcp dport 853 accept', rendered)
        self.assertIn('iifname "vethabc123" ip6 daddr 2001:db8::53 tcp dport 853 accept', rendered)
        self.assertIn('iifname "vethabc123" drop', rendered)
        self.assertNotIn("saddr", rendered)

    def test_all_accept_rules_are_exact_destination_tuples(self):
        rendered = compile_quarantine_policy(BASE)
        accept_rules = [line.strip() for line in rendered.splitlines() if line.strip().endswith(" accept")]
        self.assertTrue(accept_rules)
        self.assertTrue(all("iifname" in line and " daddr " in line for line in accept_rules))
        self.assertFalse(any("udp dport 443 accept" in line for line in accept_rules))
        self.assertNotIn("ct state established accept", rendered)

    def test_requires_both_container_address_families(self):
        value = dict(BASE, container_addresses=["172.20.0.2"])
        with self.assertRaisesRegex(QuarantinePolicyError, "both IPv4 and IPv6"):
            validate_policy(value)

    def test_requires_exact_controller_allowlist(self):
        value = dict(BASE, controller_endpoints=[])
        with self.assertRaisesRegex(QuarantinePolicyError, "non-empty"):
            validate_policy(value)

    def test_rejects_unknown_fields_and_missing_fields(self):
        value = dict(BASE, allow_all=True)
        with self.assertRaises(QuarantinePolicyError):
            validate_policy(value)
        value = dict(BASE)
        del value["generation"]
        with self.assertRaises(QuarantinePolicyError):
            validate_policy(value)

    def test_rejects_invalid_container_identity(self):
        value = dict(BASE, container_id="short")
        with self.assertRaisesRegex(QuarantinePolicyError, "full lowercase"):
            validate_policy(value)

    def test_rejects_invalid_or_duplicate_endpoints(self):
        duplicate = BASE["controller_endpoints"] + [BASE["controller_endpoints"][0]]
        value = dict(BASE, controller_endpoints=duplicate)
        with self.assertRaisesRegex(QuarantinePolicyError, "duplicate socket"):
            validate_policy(value)
        value = dict(BASE, controller_endpoints=[
            {"address": "203.0.113.10", "protocol": "icmp", "port": 443}
        ])
        with self.assertRaisesRegex(QuarantinePolicyError, "tcp or udp"):
            validate_policy(value)

    def test_rejects_noncanonical_and_special_addresses(self):
        value = dict(BASE, bootstrap_dot_addresses=["127.0.0.1"])
        with self.assertRaises(QuarantinePolicyError):
            validate_policy(value)
        value = dict(BASE, bootstrap_dot_addresses=["2001:0db8::53"])
        with self.assertRaisesRegex(QuarantinePolicyError, "canonical"):
            validate_policy(value)

    def test_rejects_missing_or_unsafe_host_veth_interfaces(self):
        for interfaces in ([], ["eth0"], ["vethabc", "vethabc"], ["veth;drop"]):
            value = dict(BASE, host_veth_interfaces=interfaces)
            with self.subTest(interfaces=interfaces), self.assertRaises(QuarantinePolicyError):
                validate_policy(value)

    def test_interface_drop_covers_arbitrary_source_addresses(self):
        rendered = compile_quarantine_policy(BASE)
        self.assertIn('iifname "vethabc123" drop', rendered)
        self.assertNotIn("ip saddr", rendered)
        self.assertNotIn("ip6 saddr", rendered)

    def test_rejects_unsafe_table_name(self):
        with self.assertRaisesRegex(QuarantinePolicyError, "table name"):
            compile_quarantine_policy(BASE, table="inet_filter")


if __name__ == "__main__":
    unittest.main()
