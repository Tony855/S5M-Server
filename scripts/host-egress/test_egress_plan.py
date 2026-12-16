import importlib.util
import hashlib
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from datetime import datetime, timedelta, timezone
from pathlib import Path

MODULE = Path(__file__).with_name("plan.py")
spec = importlib.util.spec_from_file_location("s5m_egress_plan", MODULE)
planmod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(planmod)

NOW = datetime(2026, 12, 3, 10, 0, 0, tzinfo=timezone.utc)


def valid_plan():
    return {
        "schema_version": 1,
        "generation": 7,
        "generated_at": "2026-12-03T09:00:00Z",
        "expires_at": "2026-12-03T10:00:01Z",
        "config_sha256": "a" * 64,
        "controller": {"host": "bind.v2net.cc", "port": 443, "transport": "wss",
                       "purpose": "control-plane", "source": "agent.central_url", "resolved_addresses": ["1.1.1.1"], "resolution_ttl_seconds": 7200},
        "bootstrap": {"dot_ipv4": ["223.5.5.5", "223.6.6.6"], "dot_ipv6": []},
        "proxy_endpoints": [{"host": "proxy.example.net", "port": 443, "transport": "tls",
                             "purpose": "proxy-node", "source": "mihomo.proxies[0]", "resolved_addresses": ["8.8.8.8"], "resolution_ttl_seconds": 7200}],
        "data_sources": [{"host": "github.com", "port": 443, "transport": "https",
                          "purpose": "mihomo-release", "source": "mihomo.update.asset",
                          "sha256": "b" * 64, "resolved_addresses": ["140.82.112.3"], "resolution_ttl_seconds": 7200}],
    }


class EgressPlanTests(unittest.TestCase):
    def test_valid_plan_is_normalized_without_side_effects(self):
        parsed = planmod.validate_plan(valid_plan(), now=NOW)
        self.assertEqual(parsed["generation"], 7)
        self.assertEqual(parsed["controller"]["host"], "bind.v2net.cc")
        self.assertEqual(parsed["bootstrap"]["dot_ipv4"], ["223.5.5.5", "223.6.6.6"])
        self.assertEqual(len(parsed["proxy_endpoints"]), 1)
        self.assertEqual(len(parsed["data_sources"]), 1)

    def test_rejects_wildcards_suffixes_urls_and_cidr(self):
        for host in ("*.v2net.cc", "+.v2net.cc", "v2net.cc/", "https://example.com", "10.0.0.0/8"):
            item = valid_plan()
            item["controller"]["host"] = host
            with self.subTest(host=host), self.assertRaises(planmod.PlanError):
                planmod.validate_plan(item, now=NOW)

    def test_rejects_unpinned_data_sources_and_unknown_data_purposes(self):
        item = valid_plan()
        del item["data_sources"][0]["sha256"]
        with self.assertRaises(planmod.PlanError):
            planmod.validate_plan(item, now=NOW)
        item = valid_plan()
        item["data_sources"][0]["purpose"] = "arbitrary-https"
        with self.assertRaises(planmod.PlanError):
            planmod.validate_plan(item, now=NOW)

    def test_accepts_all_inventory_data_source_purposes_when_pinned(self):
        for purpose in ("mihomo-release", "geoip-mmdb", "geoip-asn", "geosite", "rule-provider", "external-ui"):
            item = valid_plan()
            item["data_sources"][0]["purpose"] = purpose
            with self.subTest(purpose=purpose):
                parsed = planmod.validate_plan(item, now=NOW)
                self.assertEqual(parsed["data_sources"][0]["purpose"], purpose)

    def test_rejects_expired_or_overlong_plan(self):
        item = valid_plan()
        item["expires_at"] = "2026-12-03T08:59:59Z"
        with self.assertRaises(planmod.PlanError):
            planmod.validate_plan(item, now=NOW)
        item = valid_plan()
        item["expires_at"] = "2026-12-04T10:00:01Z"
        with self.assertRaises(planmod.PlanError):
            planmod.validate_plan(item, now=NOW)

    def test_rejects_nonliteral_bootstrap_and_duplicate_proxy(self):
        item = valid_plan()
        item["bootstrap"]["dot_ipv4"] = ["dns.example.net"]
        with self.assertRaises(planmod.PlanError):
            planmod.validate_plan(item, now=NOW)
        item = valid_plan()
        item["proxy_endpoints"].append(dict(item["proxy_endpoints"][0]))
        with self.assertRaises(planmod.PlanError):
            planmod.validate_plan(item, now=NOW)

    def test_rejects_provider_download_as_proxy_node_allowlist(self):
        item = valid_plan()
        item["proxy_endpoints"][0]["purpose"] = "proxy-provider"
        with self.assertRaises(planmod.PlanError):
            planmod.validate_plan(item, now=NOW)

    def test_rejects_missing_resolution_evidence_and_short_dns_ttl(self):
        item = valid_plan()
        del item["controller"]["resolved_addresses"]
        with self.assertRaises(planmod.PlanError):
            planmod.validate_plan(item, now=NOW)
        item = valid_plan()
        item["controller"]["resolution_ttl_seconds"] = 30
        with self.assertRaises(planmod.PlanError):
            planmod.validate_plan(item, now=NOW)

    def test_rejects_noncanonical_or_duplicate_resolved_addresses(self):
        for addresses in (["127.0.0.1"], ["8.8.8.8", "8.8.8.8"], ["proxy.example.net"]):
            item = valid_plan()
            item["proxy_endpoints"][0]["resolved_addresses"] = addresses
            with self.subTest(addresses=addresses), self.assertRaises(planmod.PlanError):
                planmod.validate_plan(item, now=NOW)

    def test_rejects_private_shared_and_special_endpoint_addresses(self):
        for address in ("10.0.0.7", "172.16.0.8", "192.168.1.9",
                        "100.64.0.10", "198.18.0.1", "192.0.2.10",
                        "2001:db8::10", "fc00::1", "fe80::1"):
            item = valid_plan()
            item["controller"]["host"] = address
            item["controller"]["resolved_addresses"] = [address]
            with self.subTest(host=address), self.assertRaises(planmod.PlanError):
                planmod.validate_plan(item, now=NOW)

            item = valid_plan()
            item["proxy_endpoints"][0]["resolved_addresses"] = [address]
            with self.subTest(resolved_address=address), self.assertRaises(planmod.PlanError):
                planmod.validate_plan(item, now=NOW)

    def test_rejects_non_string_endpoint_enums(self):
        for field, value in (("transport", []), ("purpose", {})):
            item = valid_plan()
            item["controller"][field] = value
            with self.subTest(field=field), self.assertRaises(planmod.PlanError):
                planmod.validate_plan(item, now=NOW)

    def test_rejects_unknown_fields_and_boolean_integer_confusion(self):
        item = valid_plan()
        item["allow_all_https"] = True
        with self.assertRaises(planmod.PlanError):
            planmod.validate_plan(item, now=NOW)
        item = valid_plan()
        item["generation"] = True
        with self.assertRaises(planmod.PlanError):
            planmod.validate_plan(item, now=NOW)

    def test_rejects_duplicate_json_keys(self):
        raw = b'{"schema_version":1,"schema_version":1}'
        with self.assertRaises(planmod.PlanError):
            json.loads(raw, object_pairs_hook=planmod._unique_object)

    def test_rejects_plan_bound_to_different_active_config(self):
        item = valid_plan()
        with self.assertRaises(planmod.PlanError):
            planmod.validate_plan(item, now=NOW, expected_config_sha256="c" * 64)
        parsed = planmod.validate_plan(
            item, now=NOW, expected_config_sha256=item["config_sha256"])
        self.assertEqual(parsed["config_sha256"], item["config_sha256"])

    def test_rejects_malformed_expected_active_config_digest(self):
        with self.assertRaises(planmod.PlanError):
            planmod.validate_plan(valid_plan(), now=NOW, expected_config_sha256="not-a-digest")

    def test_canonical_hash_is_stable(self):
        item = valid_plan()
        first = planmod.canonical_plan_hash(item, now=NOW)
        second = planmod.canonical_plan_hash(dict(item), now=NOW)
        self.assertEqual(first, second)
        self.assertEqual(len(first), 64)

    def test_cli_requires_and_checks_active_config_artifact(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            config = root / "active.yaml"
            config_raw = b"proxies: []\ndns: {}\n"
            config.write_bytes(config_raw)
            item = valid_plan()
            cli_now = datetime.now(timezone.utc).replace(microsecond=0)
            item["generated_at"] = cli_now.isoformat().replace("+00:00", "Z")
            item["expires_at"] = (cli_now + timedelta(minutes=30)).isoformat().replace("+00:00", "Z")
            item["config_sha256"] = hashlib.sha256(config_raw).hexdigest()
            plan_path = root / "plan.json"
            plan_path.write_text(json.dumps(item), encoding="utf-8")
            stdout = StringIO()
            with redirect_stdout(stdout):
                self.assertEqual(planmod.main([str(plan_path), "--config-file", str(config)]), 0)
            self.assertIn('"valid": true', stdout.getvalue())

            item["config_sha256"] = "c" * 64
            plan_path.write_text(json.dumps(item), encoding="utf-8")
            stderr = StringIO()
            with redirect_stderr(stderr):
                self.assertEqual(planmod.main([str(plan_path), "--config-file", str(config)]), 1)
            self.assertIn("does not match the active config artifact", stderr.getvalue())

    def test_bounded_artifact_reader_rejects_symlinks_and_directories(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "target"
            target.write_bytes(b"safe")
            link = root / "link"
            link.symlink_to(target)
            with self.assertRaises(OSError):
                planmod._read_bounded_regular_file(link, 1024, "test artifact")
            with self.assertRaises(planmod.PlanError):
                planmod._read_bounded_regular_file(root, 1024, "test artifact")

    def test_load_plan_size_limit(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "plan.json"
            path.write_bytes(b" " * (256 * 1024 + 1))
            with self.assertRaises(planmod.PlanError):
                planmod.load_plan(path, now=NOW)


    def test_schema_v2_accepts_explicit_dns_protocol_and_routing_identity(self):
        item = valid_plan()
        item["schema_version"] = 2
        item["dns_upstreams"] = [{
            "host": "resolver.example.net", "port": 443,
            "endpoint_role": "routed-upstream", "protocol": "doh",
            "routing_intent": "proxy", "proxy_group": "DNS-PROXY",
            "source_path": "dns.nameserver[0]",
            "resolved_addresses": ["1.1.1.1"], "resolution_ttl_seconds": 7200,
            "evidence_sha256": "c" * 64,
        }]
        parsed = planmod.validate_plan(item, now=NOW)
        self.assertEqual(parsed["schema_version"], 2)
        self.assertEqual(parsed["dns_upstreams"][0]["protocol"], "doh")
        self.assertEqual(parsed["dns_upstreams"][0]["routing_intent"], "proxy")
        self.assertEqual(parsed["dns_upstreams"][0]["proxy_group"], "DNS-PROXY")

    def test_schema_v2_accepts_pinned_literal_ip_without_fake_dns_evidence(self):
        item = valid_plan()
        item["schema_version"] = 2
        item["dns_upstreams"] = [{
            "host": "1.1.1.1", "port": 853,
            "endpoint_role": "bootstrap", "protocol": "dot",
            "routing_intent": "direct", "proxy_group": None,
            "source_path": "dns.default-nameserver[0]",
            "resolved_addresses": ["1.1.1.1"], "resolution_ttl_seconds": 7200,
            "evidence_sha256": None,
        }]
        parsed = planmod.validate_plan(item, now=NOW)
        self.assertEqual(parsed["dns_upstreams"][0]["host"], "1.1.1.1")
        self.assertEqual(parsed["dns_upstreams"][0]["resolved_addresses"], ["1.1.1.1"])
        self.assertIsNone(parsed["dns_upstreams"][0]["evidence_sha256"])

    def test_schema_v2_rejects_literal_ip_evidence_or_address_mismatch(self):
        for field, value in (("evidence_sha256", "c" * 64),
                             ("resolved_addresses", ["8.8.8.8"])):
            item = valid_plan()
            item["schema_version"] = 2
            item["dns_upstreams"] = [{
                "host": "1.1.1.1", "port": 853,
                "endpoint_role": "bootstrap", "protocol": "dot",
                "routing_intent": "direct", "proxy_group": None,
                "source_path": "dns.default-nameserver[0]",
                "resolved_addresses": ["1.1.1.1"], "resolution_ttl_seconds": 7200,
                "evidence_sha256": None,
            }]
            item["dns_upstreams"][0][field] = value
            with self.subTest(field=field), self.assertRaises(planmod.PlanError):
                planmod.validate_plan(item, now=NOW)

    def test_schema_v2_rejects_direct_upstream_without_explicit_authorization(self):
        # A direct routing label is descriptive, not an authorization grant.
        # Schema v2 has no exact-endpoint authorization object, so both
        # hostname and literal-IP direct-upstreams must remain fail-closed.
        for host, port, protocol, addresses, evidence_digest in (
            ("resolver.example.net", 853, "dot", ["1.1.1.1"], "c" * 64),
            ("1.1.1.1", 853, "dot", ["1.1.1.1"], None),
        ):
            item = valid_plan()
            item["schema_version"] = 2
            item["dns_upstreams"] = [{
                "host": host, "port": port,
                "endpoint_role": "direct-upstream", "protocol": protocol,
                "routing_intent": "direct", "proxy_group": None,
                "source_path": "dns.direct-nameserver[0]",
                "resolved_addresses": addresses, "resolution_ttl_seconds": 7200,
                "evidence_sha256": evidence_digest,
            }]
            with self.subTest(host=host), self.assertRaisesRegex(
                planmod.PlanError, "no explicit direct-DNS authorization contract"
            ):
                planmod.validate_plan(item, now=NOW)

    def test_schema_v2_keeps_bootstrap_direct_exception_separate(self):
        item = valid_plan()
        item["schema_version"] = 2
        item["dns_upstreams"] = [{
            "host": "1.1.1.1", "port": 853,
            "endpoint_role": "bootstrap", "protocol": "dot",
            "routing_intent": "direct", "proxy_group": None,
            "source_path": "dns.default-nameserver[0]",
            "resolved_addresses": ["1.1.1.1"], "resolution_ttl_seconds": 7200,
            "evidence_sha256": None,
        }]
        parsed = planmod.validate_plan(item, now=NOW)
        self.assertEqual(parsed["dns_upstreams"][0]["endpoint_role"], "bootstrap")

    def test_schema_v2_rejects_dns_role_routing_and_protocol_mismatch(self):
        mutations = [
            ("endpoint_role", "unknown"), ("protocol", "https"),
            ("routing_intent", "direct"), ("proxy_group", None),
            ("source_path", "dns.nameserver[*]"), ("evidence_sha256", "not-a-digest"),
            ("port", 853), ("resolved_addresses", ["127.0.0.1"]),
        ]
        for field, value in mutations:
            item = valid_plan()
            item["schema_version"] = 2
            endpoint = {
                "host": "resolver.example.net", "port": 443,
                "endpoint_role": "routed-upstream", "protocol": "doh",
                "routing_intent": "proxy", "proxy_group": "DNS-PROXY",
                "source_path": "dns.nameserver[0]",
                "resolved_addresses": ["1.1.1.1"], "resolution_ttl_seconds": 7200,
                "evidence_sha256": "c" * 64,
            }
            endpoint[field] = value
            item["dns_upstreams"] = [endpoint]
            with self.subTest(field=field), self.assertRaises(planmod.PlanError):
                planmod.validate_plan(item, now=NOW)

    def test_schema_v2_requires_dns_inventory_and_exact_keys(self):
        item = valid_plan()
        item["schema_version"] = 2
        with self.assertRaises(planmod.PlanError):
            planmod.validate_plan(item, now=NOW)
        item["dns_upstreams"] = []
        item["unexpected"] = True
        with self.assertRaises(planmod.PlanError):
            planmod.validate_plan(item, now=NOW)

    def test_schema_v2_bootstrap_and_direct_upstream_cannot_be_routed(self):
        for role, intent in (("bootstrap", "proxy"), ("direct-upstream", "rules")):
            item = valid_plan()
            item["schema_version"] = 2
            item["dns_upstreams"] = [{
                "host": "resolver.example.net", "port": 853,
                "endpoint_role": role, "protocol": "dot",
                "routing_intent": intent, "proxy_group": "DNS-PROXY" if intent == "proxy" else None,
                "source_path": "dns.default-nameserver[0]",
                "resolved_addresses": ["1.1.1.1"], "resolution_ttl_seconds": 7200,
                "evidence_sha256": "c" * 64,
            }]
            with self.subTest(role=role, intent=intent), self.assertRaises(planmod.PlanError):
                planmod.validate_plan(item, now=NOW)


    def test_schema_v2_accepts_nested_policy_source_path_and_rejects_noncanonical_paths(self):
        for source_path in ("dns.nameserver-policy[0][1]", "dns.proxy-server-nameserver-policy[2][0]"):
            item = valid_plan()
            item["schema_version"] = 2
            item["dns_upstreams"] = [{
                "host": "resolver.example.net", "port": 443,
                "endpoint_role": "routed-upstream", "protocol": "doh",
                "routing_intent": "proxy", "proxy_group": "DNS-PROXY",
                "source_path": source_path,
                "resolved_addresses": ["1.1.1.1"], "resolution_ttl_seconds": 7200,
                "evidence_sha256": "c" * 64,
            }]
            self.assertEqual(planmod.validate_plan(item, now=NOW)["dns_upstreams"][0]["source_path"], source_path)
        for source_path in ("dns.nameserver-policy[0]", "dns.nameserver-policy[-1][0]",
                            "dns.nameserver-policy[0]suffix", "dns.nameserver.policy[0]",
                            "dns.nameserver-policy[0][]"):
            item = valid_plan()
            item["schema_version"] = 2
            item["dns_upstreams"] = [{
                "host": "resolver.example.net", "port": 443,
                "endpoint_role": "routed-upstream", "protocol": "doh",
                "routing_intent": "proxy", "proxy_group": "DNS-PROXY",
                "source_path": source_path,
                "resolved_addresses": ["1.1.1.1"], "resolution_ttl_seconds": 7200,
                "evidence_sha256": "c" * 64,
            }]
            with self.subTest(source_path=source_path), self.assertRaises(planmod.PlanError):
                planmod.validate_plan(item, now=NOW)


if __name__ == "__main__":
    unittest.main()

