import os
import stat
import tempfile
import unittest
from pathlib import Path

from provision_attestation_keys import ProvisionError, provision


class AttestationKeyProvisioningTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.parent = Path(self.temp.name)
        os.chmod(self.parent, 0o700)

    def tearDown(self):
        self.temp.cleanup()

    def test_creates_host_private_and_public_trust_anchor(self):
        fingerprint = provision(self.parent, require_root=False)
        self.assertRegex(fingerprint, r"^[0-9a-f]{64}$")
        target = self.parent / "attestation-keys"
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((target / "ed25519-private.pem").stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((target / "ed25519-public.pem").stat().st_mode), 0o644)
        self.assertEqual((target / "ed25519-public-fingerprint.sha256").read_text(), fingerprint + "\n")

    def test_is_idempotent_without_rotating_existing_key(self):
        first = provision(self.parent, require_root=False)
        second = provision(self.parent, require_root=False)
        self.assertEqual(first, second)

    def test_rejects_writable_parent(self):
        os.chmod(self.parent, 0o777)
        with self.assertRaises(ProvisionError):
            provision(self.parent, require_root=False)

    def test_rejects_tampered_public_key_or_fingerprint(self):
        provision(self.parent, require_root=False)
        target = self.parent / "attestation-keys"
        (target / "ed25519-public-fingerprint.sha256").write_text("0" * 64 + "\n")
        with self.assertRaises(ProvisionError):
            provision(self.parent, require_root=False)

    def test_rejects_symlink_key_directory(self):
        target = self.parent / "attestation-keys"
        target.symlink_to(self.parent, target_is_directory=True)
        with self.assertRaises(ProvisionError):
            provision(self.parent, require_root=False)


if __name__ == "__main__":
    unittest.main()
