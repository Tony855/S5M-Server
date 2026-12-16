import base64
import copy
import datetime
import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

MODULE = Path(__file__).with_name("evidence.py")
spec = importlib.util.spec_from_file_location("s5m_dns_evidence", MODULE)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
NOW = datetime.datetime(2026, 12, 3, 10, 0, 0, tzinfo=datetime.timezone.utc)
DIGEST = "a" * 64


class SignedEvidenceTests(unittest.TestCase):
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

    def evidence(self):
        return {
            "schema_version": 1, "resolver_id": "resolver-prod-1", "qname": "bind.v2net.cc",
            "qtype": "A", "answers": [{"family": 4, "address": "1.1.1.1", "ttl_seconds": 600}],
            "observed_at": "2026-12-03T09:59:00Z", "expires_at": "2026-12-03T10:05:00Z",
            "config_sha256": DIGEST, "generation": 9, "key_id": "key-2026-01", "signature": ""
        }

    def trust(self):
        return {"schema_version": 1, "keys": [{
            "key_id": "key-2026-01", "resolver_id": "resolver-prod-1", "public_key_pem": self.pem,
            "not_before": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z",
            "revoked": False
        }]}

    def sign(self, evidence):
        payload = mod._canonical_payload(evidence)
        message = self.root / "payload"
        signature = self.root / "signature"
        message.write_bytes(payload)
        subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(self.private),
                        "-rawin", "-in", str(message), "-out", str(signature)],
                       check=True, capture_output=True)
        evidence["signature"] = base64.b64encode(signature.read_bytes()).decode("ascii")
        return evidence

    def verify(self, evidence=None, trust=None, **overrides):
        args = dict(expected_qname="bind.v2net.cc", expected_qtype="A",
                    expected_config_sha256=DIGEST, expected_generation=9, now=NOW)
        args.update(overrides)
        return mod.verify_evidence(evidence or self.sign(self.evidence()),
                                   trust or self.trust(), **args)

    def test_valid_signature_and_bound_metadata(self):
        result = self.verify()
        self.assertTrue(result["valid"])
        self.assertEqual(result["answers"][0]["address"], "1.1.1.1")

    def test_v2_signature_binds_exact_dns_endpoint_identity(self):
        doc = self.evidence()
        doc.update({
            "schema_version": 2, "source_path": "dns.nameserver[0]",
            "port": 443, "protocol": "doh", "endpoint_role": "routed-upstream",
        })
        signed = self.sign(doc)
        result = self.verify(
            signed, expected_source_path="dns.nameserver[0]", expected_port=443,
            expected_protocol="doh", expected_endpoint_role="routed-upstream",
        )
        self.assertEqual(result["source_path"], "dns.nameserver[0]")
        self.assertEqual(result["port"], 443)
        self.assertEqual(result["protocol"], "doh")
        self.assertEqual(result["endpoint_role"], "routed-upstream")

        for overrides in (
            {"expected_source_path": "dns.fallback[0]"},
            {"expected_port": 853},
            {"expected_protocol": "dot"},
            {"expected_endpoint_role": "bootstrap"},
        ):
            with self.subTest(overrides=overrides), self.assertRaisesRegex(
                mod.EvidenceError, "endpoint identity"
            ):
                expected = {
                    "expected_source_path": "dns.nameserver[0]", "expected_port": 443,
                    "expected_protocol": "doh", "expected_endpoint_role": "routed-upstream",
                }
                expected.update(overrides)
                self.verify(signed, **expected)

    def test_endpoint_context_rejects_legacy_v1_evidence(self):
        with self.assertRaisesRegex(mod.EvidenceError, "evidence v2 is required"):
            self.verify(
                expected_source_path="dns.nameserver[0]", expected_port=443,
                expected_protocol="doh", expected_endpoint_role="routed-upstream",
            )

    def test_rejects_tampering_after_signing(self):
        evidence = self.sign(self.evidence())
        evidence["answers"][0]["address"] = "8.8.8.8"
        with self.assertRaises(mod.EvidenceError):
            self.verify(evidence)

    def test_rejects_wrong_qname_qtype_config_or_generation(self):
        for overrides in (
            {"expected_qname": "other.example"},
            {"expected_qtype": "AAAA"},
            {"expected_config_sha256": "b" * 64},
            {"expected_generation": 8},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(mod.EvidenceError):
                self.verify(**overrides)

    def test_rejects_expired_future_or_ttl_exceeding_evidence(self):
        for field, value in (("expires_at", "2026-12-03T09:58:00Z"),
                             ("observed_at", "2026-12-03T10:01:00Z"),
                             ("expires_at", "2026-12-03T10:10:00Z")):
            evidence = self.evidence()
            evidence[field] = value
            with self.subTest(field=field, value=value), self.assertRaises(mod.EvidenceError):
                self.verify(self.sign(evidence))

    def test_rejects_bad_or_duplicate_answers_and_family_mismatch(self):
        mutations = [
            lambda e: e.update(answers=[]),
            lambda e: e["answers"][0].update(address="127.0.0.1"),
            lambda e: e["answers"][0].update(address="8.8.8.8", family=6),
            lambda e: e["answers"].append(dict(e["answers"][0])),
            lambda e: e["answers"][0].update(ttl_seconds=True),
        ]
        for mutate in mutations:
            evidence = self.evidence()
            mutate(evidence)
            with self.assertRaises(mod.EvidenceError):
                self.verify(self.sign(evidence))

    def test_rejects_unknown_revoked_or_wrong_resolver_key(self):
        for mutate in (
            lambda t: t["keys"][0].update(revoked=True),
            lambda t: t["keys"][0].update(resolver_id="other"),
            lambda t: t["keys"][0].update(key_id="unknown"),
        ):
            trust = self.trust()
            mutate(trust)
            with self.assertRaises(mod.EvidenceError):
                self.verify(trust=trust)

    def test_rejects_duplicate_json_keys(self):
        with self.assertRaises(mod.EvidenceError):
            json.loads(b'{"schema_version":1,"schema_version":1}', object_pairs_hook=mod._unique)

    def test_rejects_invalid_signature(self):
        evidence = self.sign(self.evidence())
        evidence["signature"] = base64.b64encode(b"x" * 64).decode("ascii")
        with self.assertRaises(mod.EvidenceError):
            self.verify(evidence)

    def test_rejects_key_outside_validity_window(self):
        trust = self.trust()
        trust["keys"][0]["not_after"] = "2026-12-03T09:59:59Z"
        with self.assertRaises(mod.EvidenceError):
            self.verify(trust=trust)

    def test_canonical_signed_document_digest_binds_signature_and_metadata(self):
        signed = self.sign(self.evidence())
        digest = mod.canonical_signed_document_sha256(signed)
        reordered = dict(reversed(list(signed.items())))
        self.assertEqual(mod.canonical_signed_document_sha256(reordered), digest)
        tampered = dict(signed)
        tampered["generation"] += 1
        self.assertNotEqual(mod.canonical_signed_document_sha256(tampered), digest)

    def test_nested_policy_source_path_is_canonical_and_signed(self):
        for source_path in ("dns.nameserver-policy[0][1]", "dns.proxy-server-nameserver-policy[1][0]"):
            doc = self.evidence()
            doc.update({"schema_version": 2, "source_path": source_path,
                        "port": 443, "protocol": "doh", "endpoint_role": "routed-upstream"})
            signed = self.sign(doc)
            result = self.verify(signed, expected_source_path=source_path, expected_port=443,
                                 expected_protocol="doh", expected_endpoint_role="routed-upstream")
            self.assertEqual(result["source_path"], source_path)

    def test_rejects_noncanonical_nested_source_paths(self):
        for source_path in ("dns.nameserver-policy[0]", "dns.nameserver-policy[-1][0]",
                            "dns.nameserver-policy[0]tail", "dns.nameserver.policy[0]",
                            "dns.nameserver-policy[0][]"):
            doc = self.evidence()
            doc.update({"schema_version": 2, "source_path": source_path,
                        "port": 443, "protocol": "doh", "endpoint_role": "routed-upstream"})
            with self.subTest(source_path=source_path), self.assertRaises(mod.EvidenceError):
                self.verify(self.sign(doc))

if __name__ == "__main__":
    unittest.main()
