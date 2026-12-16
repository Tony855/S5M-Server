import base64
import datetime
import importlib.util
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).parent
import sys
sys.path.insert(0, str(HERE))
import evidence

spec = importlib.util.spec_from_file_location("s5m_generate_plan", HERE / "generate_plan.py")
generator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(generator)

NOW = datetime.datetime(2026, 12, 3, 10, 0, 0, tzinfo=datetime.timezone.utc)
DIGEST = "a" * 64


class PlanGeneratorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp.name)
        cls.private = cls.root / "private.pem"
        cls.public = cls.root / "public.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(cls.private)],
                       check=True, capture_output=True)
        subprocess.run(["openssl", "pkey", "-in", str(cls.private), "-pubout", "-out", str(cls.public)],
                       check=True, capture_output=True)
        cls.pem = cls.public.read_text(encoding="ascii")

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def signed(self, qname="controller.example.com", dns_context=None):
        doc = {
            "schema_version": 2 if dns_context else 1,
            "resolver_id": "resolver-prod", "qname": qname, "qtype": "A",
            "answers": [{"family": 4, "address": "1.1.1.1", "ttl_seconds": 900}],
            "observed_at": "2026-12-03T09:59:00Z", "expires_at": "2026-12-03T10:10:00Z",
            "config_sha256": DIGEST, "generation": 4, "key_id": "key-1", "signature": ""
        }
        if dns_context:
            doc.update(dns_context)
        payload = evidence._canonical_payload(doc)
        payload_path, signature_path = self.root / "payload", self.root / "signature"
        payload_path.write_bytes(payload)
        subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(self.private),
                        "-rawin", "-in", str(payload_path), "-out", str(signature_path)],
                       check=True, capture_output=True)
        doc["signature"] = base64.b64encode(signature_path.read_bytes()).decode("ascii")
        return doc

    def trust(self):
        return {"schema_version": 1, "keys": [{
            "key_id": "key-1", "resolver_id": "resolver-prod", "public_key_pem": self.pem,
            "not_before": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z",
            "revoked": False
        }]}

    def manifest(self):
        return {
            "schema_version": 1,
            "controller": {"host": "controller.example.com", "port": 443, "transport": "https",
                           "purpose": "control-plane", "source": "active-config", "evidence": ["controller-a.json"]},
            "bootstrap": {"dot_ipv4": ["1.1.1.1"], "dot_ipv6": []},
            "proxy_endpoints": [], "data_sources": []
        }

    def build(self, manifest=None, trust=None, docs=None, **kwargs):
        evidence_docs = docs or [self.signed()]
        generation = kwargs.pop("generation", 4)
        with patch.object(generator, "_evidence_paths", return_value=evidence_docs):
            return generator.build_plan(manifest or self.manifest(), trust or self.trust(),
                config_digest=DIGEST, generation=generation, evidence_base=self.root, now=NOW, **kwargs)

    def test_generates_plan_from_verified_dns_evidence(self):
        result = self.build()
        self.assertEqual(result["controller"]["resolved_addresses"], ["1.1.1.1"])
        self.assertEqual(result["config_sha256"], DIGEST)
        self.assertEqual(result["generation"], 4)
        self.assertLessEqual(datetime.datetime.fromisoformat(result["expires_at"].replace("Z", "+00:00")),
                             datetime.datetime(2026, 12, 3, 10, 10, tzinfo=datetime.timezone.utc))

    def test_generates_pinned_geodata_rule_provider_and_ui_sources(self):
        for purpose in ("geoip-asn", "rule-provider", "external-ui"):
            manifest = self.manifest()
            manifest["data_sources"] = [{
                "host": "controller.example.com", "port": 443, "transport": "https",
                "purpose": purpose, "source": "mihomo." + purpose,
                "sha256": "b" * 64, "evidence": ["data-source-a.json"]
            }]
            with self.subTest(purpose=purpose):
                result = self.build(manifest=manifest)
                self.assertEqual(result["data_sources"][0]["purpose"], purpose)
                self.assertEqual(result["data_sources"][0]["sha256"], "b" * 64)

    def test_rejects_bad_signature_and_generation_mismatch(self):
        doc = self.signed()
        doc["answers"][0]["address"] = "8.8.8.8"
        with self.assertRaises(evidence.EvidenceError):
            self.build(docs=[doc])
        with self.assertRaises(evidence.EvidenceError):
            self.build(manifest=self.manifest(), docs=[self.signed()], trust=self.trust(),
                       generation=5)

    def test_rejects_controller_wrong_purpose_and_missing_evidence(self):
        manifest = self.manifest()
        manifest["controller"]["purpose"] = "proxy-node"
        with self.assertRaises(generator.GeneratorError):
            self.build(manifest=manifest)
        manifest = self.manifest()
        manifest["controller"]["evidence"] = []
        with self.assertRaises(generator.GeneratorError):
            generator._evidence_paths(manifest["controller"]["evidence"], self.root)

    def test_rejects_output_or_state_aliasing_inputs_and_lock(self):
        args = SimpleNamespace(
            manifest=self.root / "manifest.json",
            trust_store=self.root / "trust.json",
            config_file=self.root / "active.yaml",
            generation_state=self.root / "generation.json",
            output=self.root / "plan.json",
        )
        generator._ensure_distinct_paths(args)
        args.output = args.manifest
        with self.assertRaises(generator.GeneratorError):
            generator._ensure_distinct_paths(args)
        args.output = self.root / "generation.json.lock"
        with self.assertRaises(generator.GeneratorError):
            generator._ensure_distinct_paths(args)
        args.output = self.root / "plan-alias.json"
        args.output.symlink_to(args.config_file)
        with self.assertRaises(generator.GeneratorError):
            generator._ensure_distinct_paths(args)

    def test_rejects_evidence_aliasing_output_state_and_config(self):
        args = SimpleNamespace(
            manifest=self.root / "manifest.json",
            trust_store=self.root / "trust.json",
            config_file=self.root / "active.yaml",
            generation_state=self.root / "generation.json",
            output=self.root / "plan.json",
        )
        manifest = self.manifest()
        manifest["controller"]["evidence"] = ["plan.json"]
        with self.assertRaises(generator.GeneratorError):
            generator._ensure_evidence_paths_distinct(manifest, args)
        manifest["controller"]["evidence"] = ["generation.json"]
        with self.assertRaises(generator.GeneratorError):
            generator._ensure_evidence_paths_distinct(manifest, args)
        manifest["controller"]["evidence"] = ["active.yaml"]
        with self.assertRaises(generator.GeneratorError):
            generator._ensure_evidence_paths_distinct(manifest, args)
        manifest["controller"]["evidence"] = ["safe-evidence.json"]
        generator._ensure_evidence_paths_distinct(manifest, args)

    def test_rejects_manifest_evidence_path_traversal(self):
        with self.assertRaises(generator.GeneratorError):
            generator._evidence_paths(["../outside.json"], self.root)

    def test_rejects_invalid_bootstrap_and_manifest_extra_fields(self):
        manifest = self.manifest()
        manifest["bootstrap"]["dot_ipv4"] = ["dns.example.com"]
        with self.assertRaises(generator.plan.PlanError):
            self.build(manifest=manifest)
        manifest = self.manifest()
        manifest["unexpected"] = True
        with self.assertRaises(generator.GeneratorError):
            self.build(manifest=manifest)

    def test_assembles_go_dns_extractor_output_with_explicit_evidence_map(self):
        upstreams = [{
            "host": "resolver.example.com", "port": 443,
            "endpoint_role": "routed-upstream", "protocol": "doh",
            "routing_intent": "proxy", "proxy_group": "DNS-PROXY",
            "source_path": "dns.nameserver[0]", "evidence": [],
        }]
        manifest = generator.assemble_manifest_v2(
            self.manifest(), upstreams, {"dns.nameserver[0]": ["dns-a.json"]}
        )
        self.assertEqual(manifest["schema_version"], 2)
        self.assertEqual(manifest["dns_upstreams"][0]["evidence"], ["dns-a.json"])
        self.assertEqual(manifest["dns_upstreams"][0]["proxy_group"], "DNS-PROXY")

    def test_dns_extractor_adapter_rejects_missing_or_unused_evidence_paths(self):
        upstreams = [{
            "host": "resolver.example.com", "port": 443,
            "endpoint_role": "routed-upstream", "protocol": "doh",
            "routing_intent": "rules", "proxy_group": None,
            "source_path": "dns.nameserver[0]", "evidence": [],
        }]
        with self.assertRaises(generator.GeneratorError):
            generator.assemble_manifest_v2(self.manifest(), upstreams, {})
        with self.assertRaises(generator.GeneratorError):
            generator.assemble_manifest_v2(
                self.manifest(), upstreams,
                {"dns.nameserver[0]": ["dns-a.json"], "dns.fallback[0]": ["unused.json"]}
            )

    def test_dns_extractor_adapter_keeps_literal_endpoints_evidence_free(self):
        upstreams = [{
            "host": "1.1.1.1", "port": 853,
            "endpoint_role": "bootstrap", "protocol": "dot",
            "routing_intent": "direct", "proxy_group": None,
            "source_path": "dns.default-nameserver[0]", "evidence": [],
        }]
        manifest = generator.assemble_manifest_v2(
            self.manifest(), upstreams, {"dns.default-nameserver[0]": []}
        )
        self.assertEqual(manifest["dns_upstreams"][0]["evidence"], [])

    def test_generates_v2_dns_upstream_with_verified_signed_document_digest(self):
        manifest = self.manifest()
        manifest["schema_version"] = 2
        manifest["controller"]["host"] = "resolver.example.com"
        manifest["dns_upstreams"] = [{
            "host": "resolver.example.com", "port": 443,
            "endpoint_role": "routed-upstream", "protocol": "doh",
            "routing_intent": "proxy", "proxy_group": "DNS-PROXY",
            "source_path": "dns.nameserver[0]", "evidence": ["dns-a.json"],
        }]
        doc = self.signed("resolver.example.com", dns_context={
            "source_path": "dns.nameserver[0]", "port": 443,
            "protocol": "doh", "endpoint_role": "routed-upstream",
        })
        result = self.build(manifest=manifest, docs=[doc])
        endpoint = result["dns_upstreams"][0]
        self.assertEqual(result["schema_version"], 2)
        self.assertEqual(endpoint["resolved_addresses"], ["1.1.1.1"])
        expected_evidence_set = "S5M-DNS-EVIDENCE-SET-v1\\nA:" + evidence.canonical_signed_document_sha256(doc) + "\\n"
        import hashlib
        self.assertEqual(endpoint["evidence_sha256"],
                         hashlib.sha256(expected_evidence_set.encode("ascii")).hexdigest())
        self.assertEqual(endpoint["routing_intent"], "proxy")

    def test_v2_literal_dns_endpoint_requires_no_evidence_and_is_exactly_pinned(self):
        manifest = self.manifest()
        manifest["schema_version"] = 2
        manifest["dns_upstreams"] = [{
            "host": "1.1.1.1", "port": 853,
            "endpoint_role": "bootstrap", "protocol": "dot",
            "routing_intent": "direct", "proxy_group": None,
            "source_path": "dns.default-nameserver[0]", "evidence": [],
        }]
        result = self.build(manifest=manifest)
        endpoint = result["dns_upstreams"][0]
        self.assertIsNone(endpoint["evidence_sha256"])
        self.assertEqual(endpoint["resolved_addresses"], ["1.1.1.1"])

    def test_v2_literal_dns_endpoint_rejects_fabricated_evidence(self):
        manifest = self.manifest()
        manifest["schema_version"] = 2
        manifest["dns_upstreams"] = [{
            "host": "1.1.1.1", "port": 853,
            "endpoint_role": "bootstrap", "protocol": "dot",
            "routing_intent": "direct", "proxy_group": None,
            "source_path": "dns.default-nameserver[0]", "evidence": ["fake.json"],
        }]
        with self.assertRaises(generator.GeneratorError):
            self.build(manifest=manifest)


    def test_extractor_adapter_accepts_unique_nested_policy_source_paths(self):
        upstreams = []
        evidence_map = {}
        for index, source_path in enumerate(("dns.nameserver-policy[0][0]", "dns.nameserver-policy[0][1]")):
            upstreams.append({
                "host": "resolver.example.com", "port": 443,
                "endpoint_role": "routed-upstream", "protocol": "doh",
                "routing_intent": "rules", "proxy_group": None,
                "source_path": source_path, "evidence": [],
            })
            evidence_map[source_path] = [f"dns-{index}.json"]
        manifest = generator.assemble_manifest_v2(self.manifest(), upstreams, evidence_map)
        self.assertEqual([item["source_path"] for item in manifest["dns_upstreams"]],
                         ["dns.nameserver-policy[0][0]", "dns.nameserver-policy[0][1]"])


if __name__ == "__main__":
    unittest.main()
