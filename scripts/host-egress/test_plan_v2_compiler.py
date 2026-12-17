#!/usr/bin/env python3
"""Tests for the read-only Plan v2 default-deny egress compiler."""
from __future__ import annotations

import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import plan_v2_compiler


def make_plan():
    now = datetime.now(timezone.utc).replace(microsecond=0)
    stamp = lambda value: value.strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "schema_version": 2,
        "generation": 7,
        "generated_at": stamp(now - timedelta(seconds=10)),
        "expires_at": stamp(now + timedelta(seconds=290)),
        "config_sha256": "a" * 64,
        "controller": {
            "host": "control.example.net", "port": 443, "transport": "https",
            "purpose": "control-plane", "source": "active-config",
            "resolved_addresses": ["1.0.0.1"], "resolution_ttl_seconds": 600,
        },
        "bootstrap": {"dot_ipv4": ["4.2.2.1"], "dot_ipv6": ["2001:4860:4860::8888"]},
        "proxy_endpoints": [{
            "host": "proxy.example.net", "port": 443, "transport": "tcp",
            "purpose": "proxy-node", "source": "active-config",
            "resolved_addresses": ["8.8.4.4"], "resolution_ttl_seconds": 600,
        }],
        "data_sources": [],
        "dns_upstreams": [
            {
                "host": "resolver.example.net", "port": 443,
                "endpoint_role": "routed-upstream", "protocol": "doh",
                "routing_intent": "proxy", "proxy_group": "DNS-PROXY",
                "source_path": "dns.nameserver[0]",
                "resolved_addresses": ["9.9.9.9"], "resolution_ttl_seconds": 600,
                "evidence_sha256": "b" * 64,
            },
            {
                "host": "resolver2.example.net", "port": 853,
                "endpoint_role": "routed-upstream", "protocol": "doq",
                "routing_intent": "proxy", "proxy_group": "DNS-PROXY",
                "source_path": "dns.nameserver[1]",
                "resolved_addresses": ["149.112.112.112"], "resolution_ttl_seconds": 600,
                "evidence_sha256": "c" * 64,
            },
            {
                "host": "4.2.2.1", "port": 853,
                "endpoint_role": "bootstrap", "protocol": "dot",
                "routing_intent": "direct", "proxy_group": None,
                "source_path": "dns.nameserver[2]",
                "resolved_addresses": ["4.2.2.1"], "resolution_ttl_seconds": 600,
                "evidence_sha256": None,
            },
        ],
    }


class PlanV2CompilerTests(unittest.TestCase):
    def compile(self, value=None, addresses=None, interfaces=None):
        return plan_v2_compiler.compile_plan_v2(
            value or make_plan(),
            addresses or ["172.19.0.9", "fd00:1234::9"],
            host_veth_interfaces=interfaces or ["vethabc123"],
        )

    def test_renders_interface_bound_dual_stack_default_deny(self):
        result = self.compile()
        script = result["nft_script"]
        self.assertEqual(result["dns_endpoint_count"], 3)
        self.assertEqual(result["direct_dns_drop_socket_count"], 2)
        self.assertEqual(result["permitted_socket_count"], 4)
        self.assertIn('iifname "vethabc123" ip daddr 1.0.0.1 tcp dport 443 accept', script)
        self.assertIn('iifname "vethabc123" ip daddr 8.8.4.4 tcp dport 443 accept', script)
        self.assertIn('iifname "vethabc123" ip daddr 4.2.2.1 tcp dport 853 accept', script)
        self.assertIn('iifname "vethabc123" ip6 daddr 2001:4860:4860::8888 tcp dport 853 accept', script)
        self.assertIn('iifname "vethabc123" drop', script)
        self.assertIn('iifname "vethabc123" ip daddr 9.9.9.9 tcp dport 443 drop', script)
        self.assertIn('iifname "vethabc123" ip daddr 149.112.112.112 udp dport 853 drop', script)
        self.assertNotIn("policy drop", script)
        self.assertIn("Docker embedded-DNS upstream forwarding", result["scope_warning"])

    def test_unlisted_tcp443_and_udp443_are_denied_by_interface_fallback(self):
        script = self.compile()["nft_script"]
        self.assertIn('iifname "vethabc123" drop', script)
        # Unlisted resolvers do not inherit the Master/proxy TCP/443 exceptions.
        self.assertNotIn('ip daddr 9.9.9.9 tcp dport 443 accept', script)
        self.assertNotIn('ip daddr 149.112.112.112 udp dport 853 accept', script)

    def test_master_and_proxy_endpoints_are_the_only_general_tcp443_exceptions(self):
        script = self.compile()["nft_script"]
        self.assertIn('ip daddr 1.0.0.1 tcp dport 443 accept', script)
        self.assertIn('ip daddr 8.8.4.4 tcp dport 443 accept', script)
        self.assertNotIn('ip daddr 9.9.9.9 tcp dport 443 accept', script)

    def test_rejects_bootstrap_endpoint_outside_exact_bootstrap_allowlist(self):
        value = make_plan()
        value["dns_upstreams"][2]["resolved_addresses"] = ["4.2.2.2"]
        value["dns_upstreams"][2]["host"] = "4.2.2.2"
        with self.assertRaisesRegex(plan_v2_compiler.CompileError, "exact bootstrap allowlist"):
            self.compile(value)

    def test_rejects_dns_endpoint_socket_collision_with_proxy_node(self):
        value = make_plan()
        value["dns_upstreams"][0]["resolved_addresses"] = ["8.8.4.4"]
        with self.assertRaisesRegex(plan_v2_compiler.CompileError, "conflicts"):
            self.compile(value)

    def test_rejects_routed_dot_endpoint_that_overlaps_bootstrap_exception(self):
        value = make_plan()
        value["dns_upstreams"][0].update({
            "host": "bootstrap-overlap.example.net", "port": 853, "protocol": "dot",
            "resolved_addresses": ["4.2.2.1"],
            "source_path": "dns.nameserver[3]",
        })
        with self.assertRaisesRegex(plan_v2_compiler.CompileError, "conflicts"):
            self.compile(value)

    def test_rejects_invalid_container_addresses(self):
        with self.assertRaisesRegex(plan_v2_compiler.CompileError, "unicast"):
            self.compile(addresses=["127.0.0.1"])

    def test_requires_exact_host_veth_interfaces(self):
        with self.assertRaisesRegex(plan_v2_compiler.CompileError, "veth"):
            self.compile(interfaces=["eth0"])
        with self.assertRaisesRegex(plan_v2_compiler.CompileError, "duplicate"):
            self.compile(interfaces=["vethabc123", "vethabc123"])

    def test_accepts_maximum_length_linux_veth_name(self):
        interface = "veth12345678901"  # Linux IFNAMSIZ permits 15 visible characters.
        result = self.compile(interfaces=[interface])
        self.assertIn(interface, result["nft_script"])
        with self.assertRaisesRegex(plan_v2_compiler.CompileError, "veth"):
            self.compile(interfaces=[interface + "x"])

    def test_requires_schema_v2_and_dns_endpoints(self):
        value = make_plan()
        value["schema_version"] = 1
        value.pop("dns_upstreams")
        with self.assertRaisesRegex(plan_v2_compiler.CompileError, "Plan v2 is required"):
            self.compile(value)

    def test_rejects_direct_upstream_even_if_plan_object_is_tampered(self):
        value = make_plan()
        value["dns_upstreams"][0]["endpoint_role"] = "direct-upstream"
        with self.assertRaises(plan_v2_compiler.CompileError):
            self.compile(value)


if __name__ == "__main__":
    unittest.main()
