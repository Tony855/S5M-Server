import base64
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from attestation import (
    AttestationError, PAYLOAD_KEYS, attestation_payload_sha256,
    canonical_payload, issue_attestation,
)


def payload():
    return {
        "schema": "s5m.host-egress.payload.v1",
        "transaction_id": "heg-7-" + "a" * 32,
        "host_egress_generation": 7,
        "config_request_id": "config-req-8",
        "config_generation": 8,
        "runtime_config_sha256": "1" * 64,
        "container_id": "2" * 64,
        "network_identity_sha256": "3" * 64,
        "nft_expected_sha256": "4" * 64,
        "nft_readback_sha256": "4" * 64,
        "observed_at": 1800000000,
        "expires_at": 1800000120,
    }


class HostAttestationSignerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.private = self.root / "private.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", str(self.private)], check=True, capture_output=True)
        os.chmod(self.private, 0o600)
        self.public = self.root / "public.pem"
        subprocess.run(["openssl", "pkey", "-in", str(self.private), "-pubout", "-out", str(self.public)], check=True, capture_output=True)

    def tearDown(self):
        self.temp.cleanup()

    def test_signs_contract_payload_and_signature_verifies(self):
        value = payload()
        envelope = issue_attestation(value, self.private, require_root=False)
        signature = base64.b64decode(envelope["signature_ed25519"], validate=True)
        self.assertEqual(len(signature), 64)
        signed = self.root / "signed-input"
        signed.write_bytes(b"S5M-HOST-EGRESS-ATTESTATION-V1\n" + canonical_payload(value))
        sig = self.root / "sig"
        sig.write_bytes(signature)
        subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(self.public), "-rawin", "-in", str(signed), "-sigfile", str(sig)], check=True, capture_output=True)
        self.assertEqual(len(attestation_payload_sha256(envelope)), 64)

    def test_rejects_nft_readback_mismatch(self):
        value = payload()
        value["nft_readback_sha256"] = "5" * 64
        with self.assertRaises(AttestationError):
            issue_attestation(value, self.private, require_root=False)

    def test_rejects_transaction_generation_mismatch(self):
        value = payload()
        value["transaction_id"] = "heg-6-" + "a" * 32
        with self.assertRaises(AttestationError):
            canonical_payload(value)

    def test_rejects_extra_or_reordered_fields(self):
        value = payload()
        value["unexpected"] = True
        with self.assertRaises(AttestationError):
            canonical_payload(value)
        reordered = dict(reversed(list(payload().items())))
        with self.assertRaises(AttestationError):
            canonical_payload(reordered)

    def test_rejects_expired_and_oversized_lifetime(self):
        value = payload()
        value["expires_at"] = value["observed_at"] + 301
        with self.assertRaises(AttestationError):
            canonical_payload(value)

    def test_private_key_symlink_is_rejected(self):
        link = self.root / "key-link.pem"
        link.symlink_to(self.private)
        with self.assertRaises(OSError):
            issue_attestation(payload(), link, require_root=False)


if __name__ == "__main__":
    unittest.main()
