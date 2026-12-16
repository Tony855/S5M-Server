#!/usr/bin/env python3
"""Cross-language Go extractor -> signed Evidence -> Plan v2 -> read-only Preflight."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))

import evidence
import generate_plan
import preflight_plan_v2


@unittest.skipUnless(os.geteuid() == 0, "run this integration test as root for protected-artifact checks")
class DNSPlanV2CrossLanguageE2ETests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="s5m-dns-plan-v2-e2e-", dir="/root")
        self.root = Path(self.temp.name)
        self.now = datetime.now(timezone.utc).replace(microsecond=0)
        self.generation = 23
        self.config = self.root / "active-mihomo.yaml"
        self.config_bytes = b"""proxies:
  - name: DIRECT
    type: direct
proxy-groups:
  - name: DNS-PROXY
    type: select
    proxies:
      - DIRECT
dns:
  enable: true
  nameserver-policy:
    '+.example.com':
      - 'https://resolver-a.example.com/dns-query#DNS-PROXY'
      - 'https://resolver-b.example.com/dns-query#DNS-PROXY'
"""
        self.config.write_bytes(self.config_bytes)
        self.config.chmod(0o600)
        self.config_digest = hashlib.sha256(self.config_bytes).hexdigest()

        self.private = self.root / "ed25519-private.pem"
        self.public = self.root / "ed25519-public.pem"
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(self.private)],
            check=True, capture_output=True, timeout=10,
        )
        subprocess.run(
            ["openssl", "pkey", "-in", str(self.private), "-pubout", "-out", str(self.public)],
            check=True, capture_output=True, timeout=10,
        )
        self.private.chmod(0o600)
        self.public.chmod(0o600)
        self.public_pem = self.public.read_text(encoding="ascii")

        self.trust = {
            "schema_version": 1,
            "keys": [{
                "key_id": "e2e-key",
                "resolver_id": "e2e-resolver",
                "public_key_pem": self.public_pem,
                "not_before": (self.now - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "not_after": (self.now + timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "revoked": False,
            }],
        }

    def tearDown(self):
        self.temp.cleanup()

    def _signed_document(self, qname, address, *, source_path=None, port=None,
                         protocol=None, endpoint_role=None):
        observed = self.now - timedelta(seconds=1)
        expires = self.now + timedelta(seconds=300)
        document = {
            "schema_version": 2 if source_path is not None else 1,
            "resolver_id": "e2e-resolver",
            "qname": qname,
            "qtype": "A",
            "answers": [{"family": 4, "address": address, "ttl_seconds": 600}],
            "observed_at": observed.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expires_at": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "config_sha256": self.config_digest,
            "generation": self.generation,
            "key_id": "e2e-key",
            "signature": "",
        }
        if source_path is not None:
            document.update({
                "source_path": source_path,
                "port": port,
                "protocol": protocol,
                "endpoint_role": endpoint_role,
            })
        payload = evidence._canonical_payload(document)
        payload_file = self.root / "signing-payload"
        signature_file = self.root / "signing-signature"
        payload_file.write_bytes(payload)
        payload_file.chmod(0o600)
        subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", str(self.private),
             "-rawin", "-in", str(payload_file), "-out", str(signature_file)],
            check=True, capture_output=True, timeout=10,
        )
        document["signature"] = base64.b64encode(signature_file.read_bytes()).decode("ascii")
        return document

    def _write_json(self, name, value):
        path = self.root / name
        path.write_text(json.dumps(value, sort_keys=True), encoding="utf-8")
        path.chmod(0o600)
        return path

    def test_real_go_output_flows_through_signed_evidence_plan_and_preflight(self):
        extractor = os.environ.get("S5M_DNS_PLAN_EXTRACTOR")
        self.assertTrue(extractor, "S5M_DNS_PLAN_EXTRACTOR must point to the built Go CLI")
        self.assertTrue(Path(extractor).is_file(), "built Go DNS extractor binary is missing")

        extracted_run = subprocess.run(
            [extractor, "--config-file", str(self.config)],
            check=True, capture_output=True, text=True, timeout=20,
        )
        extracted = json.loads(extracted_run.stdout)
        self.assertEqual(len(extracted), 2)
        expected_paths = [
            "dns.nameserver-policy[0][0]",
            "dns.nameserver-policy[0][1]",
        ]
        self.assertEqual([item["source_path"] for item in extracted], expected_paths)
        self.assertEqual(len({item["source_path"] for item in extracted}), 2)
        self.assertTrue(all(item["protocol"] == "doh" for item in extracted))
        self.assertTrue(all(item["routing_intent"] == "proxy" for item in extracted))
        self.assertTrue(all(item["proxy_group"] == "DNS-PROXY" for item in extracted))

        controller_doc = self._signed_document("controller.example.net", "9.9.9.9")
        self._write_json("controller-a.json", controller_doc)
        evidence_map = {}
        dns_addresses = {
            expected_paths[0]: ("resolver-a.example.com", "1.1.1.1", "dns-a.json"),
            expected_paths[1]: ("resolver-b.example.com", "8.8.8.8", "dns-b.json"),
        }
        for source_path, (qname, address, filename) in dns_addresses.items():
            doc = self._signed_document(
                qname, address, source_path=source_path, port=443,
                protocol="doh", endpoint_role="routed-upstream",
            )
            self._write_json(filename, doc)
            evidence_map[source_path] = [filename]

        base_manifest = {
            "schema_version": 1,
            "controller": {
                "host": "controller.example.net",
                "port": 443,
                "transport": "https",
                "purpose": "control-plane",
                "source": "active-config",
                "evidence": ["controller-a.json"],
            },
            "bootstrap": {"dot_ipv4": [], "dot_ipv6": []},
            "proxy_endpoints": [],
            "data_sources": [],
        }
        manifest = generate_plan.assemble_manifest_v2(base_manifest, extracted, evidence_map)
        self.assertEqual(
            [item["source_path"] for item in manifest["dns_upstreams"]],
            expected_paths,
        )

        plan_value = generate_plan.build_plan(
            manifest, self.trust,
            config_digest=self.config_digest,
            generation=self.generation,
            evidence_base=self.root,
            now=self.now,
        )
        self.assertEqual(len(plan_value["dns_upstreams"]), 2)
        self.assertEqual(
            [item["source_path"] for item in plan_value["dns_upstreams"]],
            expected_paths,
        )

        result = preflight_plan_v2.validate_preflight(
            plan_value, self.trust, evidence_map, self.root, extracted,
            config_sha256=self.config_digest,
        )
        self.assertTrue(result["valid"])
        self.assertTrue(result["source_paths_match"])
        self.assertEqual(result["dns_endpoints"], 2)
        self.assertEqual(result["extractor_entries"], 2)
        self.assertEqual(result["signed_evidence_documents"], 2)
        self.assertFalse(result["firewall_mutated"])
        self.assertFalse(result["apply_authorized"])

        duplicate = [dict(item) for item in extracted]
        duplicate[1]["source_path"] = duplicate[0]["source_path"]
        with self.assertRaisesRegex(preflight_plan_v2.PreflightError, "unique"):
            preflight_plan_v2.compare_extractor(plan_value, duplicate)


if __name__ == "__main__":
    unittest.main()
