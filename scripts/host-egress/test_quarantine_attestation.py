from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from container_identity import ContainerIdentity, NetworkIdentity
from quarantine_attestation import (
    QuarantineAttestationError,
    _canonical_payload,
    issue_quarantine_attestation,
)


def identity(**overrides):
    value = ContainerIdentity(
        container_id="a" * 64,
        name="s5m-agent",
        running=True,
        privileged=False,
        network_mode="bridge",
        networks=(
            NetworkIdentity(
                name="agent-net",
                network_id="b" * 64,
                driver="bridge",
                addresses=("172.18.0.2", "fd00:1::2"),
                host_veth="vethabc123",
                host_veth_ifindex=123,
                host_veth_iflink=2,
                container_ifname="eth0",
                container_ifindex=2,
            ),
        ),
        netns_inode=777,
    )
    return ContainerIdentity(**{**value.__dict__, **overrides})


class QuarantineAttestationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.private = self.root / "private.pem"
        self.public = self.root / "public.pem"
        self.boot_id = self.root / "boot-id"
        self.output_dir = self.root / "run"
        self.output_dir.mkdir(mode=0o700)
        self.output = self.output_dir / "proof.json"
        self.boot_id.write_text("01234567-89ab-cdef-0123-456789abcdef\n", encoding="ascii")
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "Ed25519", "-out", str(self.private)],
            check=True, capture_output=True,
        )
        subprocess.run(
            ["openssl", "pkey", "-in", str(self.private), "-pubout", "-out", str(self.public)],
            check=True, capture_output=True,
        )
        self.private.chmod(0o600)
        self.public.chmod(0o644)

    def tearDown(self):
        self.temp.cleanup()

    def issue(self, **kwargs):
        args = {
            "identity": identity(),
            "generation": 17,
            "policy_sha256": "c" * 64,
            "nft_readback_sha256": "d" * 64,
            "private_key_path": self.private,
            "output_path": self.output,
            "boot_id_path": self.boot_id,
            "now": 1_800_000_000,
            "require_root": False,
        }
        args.update(kwargs)
        return issue_quarantine_attestation(**args)

    def test_issues_domain_separated_ed25519_proof_with_exact_identity(self):
        result = self.issue()
        envelope = json.loads(self.output.read_text(encoding="ascii"))
        payload = envelope["payload"]
        self.assertEqual(envelope["schema"], "s5m.agent-quarantine.attestation.v1")
        self.assertEqual(payload["container_id"], "a" * 64)
        self.assertEqual(payload["netns_inode"], 777)
        self.assertEqual(payload["interfaces"], [{
            "name": "eth0",
            "ifindex": 2,
            "addresses": ["172.18.0.2", "fd00:1::2"],
        }])
        self.assertEqual(result["generation"], 17)
        signed_input = self.root / "signed-input"
        signed_input.write_bytes(
            b"S5M-AGENT-QUARANTINE-ATTESTATION-V1\n" + _canonical_payload(payload)
        )
        signature = self.root / "signature"
        signature.write_bytes(base64.b64decode(envelope["signature_ed25519"]))
        verified = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(self.public),
             "-rawin", "-in", str(signed_input), "-sigfile", str(signature)],
            capture_output=True,
        )
        self.assertEqual(verified.returncode, 0, verified.stderr.decode(errors="replace"))

    def test_rejects_invalid_generation_and_digest(self):
        with self.assertRaises(QuarantineAttestationError):
            self.issue(generation=True)
        with self.assertRaises(QuarantineAttestationError):
            self.issue(policy_sha256="not-a-digest")

    def test_rejects_identity_without_both_address_families(self):
        only_v4 = NetworkIdentity(
            "agent-net", "b" * 64, "bridge", ("172.18.0.2",),
            "vethabc123", 123, 2, "eth0", 2,
        )
        with self.assertRaises(QuarantineAttestationError):
            issue_quarantine_attestation(
                identity=identity(networks=(only_v4,)),
                generation=17,
                policy_sha256="c" * 64,
                nft_readback_sha256="d" * 64,
                private_key_path=self.private,
                output_path=self.output,
                boot_id_path=self.boot_id,
                now=1_800_000_000,
                require_root=False,
            )

    def test_rejects_inconsistent_interface_index(self):
        first = NetworkIdentity(
            "agent-net", "b" * 64, "bridge", ("172.18.0.2",),
            "vethabc123", 123, 2, "eth0", 2,
        )
        second = NetworkIdentity(
            "agent-net-v6", "c" * 64, "bridge", ("fd00:1::2",),
            "vethdef456", 124, 3, "eth0", 3,
        )
        with self.assertRaises(QuarantineAttestationError):
            issue_quarantine_attestation(
                identity=identity(networks=(first, second)),
                generation=17,
                policy_sha256="c" * 64,
                nft_readback_sha256="d" * 64,
                private_key_path=self.private,
                output_path=self.output,
                boot_id_path=self.boot_id,
                now=1_800_000_000,
                require_root=False,
            )

    def test_rejects_malformed_boot_id_and_symlink_output(self):
        self.boot_id.write_text("not-a-boot-id", encoding="ascii")
        with self.assertRaises(QuarantineAttestationError):
            self.issue()
        self.boot_id.write_text("01234567-89ab-cdef-0123-456789abcdef\n", encoding="ascii")
        target = self.root / "target"
        target.write_text("untouched", encoding="ascii")
        self.output.symlink_to(target)
        with self.assertRaises(QuarantineAttestationError):
            self.issue()
        self.assertEqual(target.read_text(encoding="ascii"), "untouched")

    def test_payload_rejects_noncanonical_or_duplicate_addresses(self):
        payload = {
            "schema": "s5m.agent-quarantine.attestation.v1",
            "generation": 1,
            "host_boot_id": "01234567-89ab-cdef-0123-456789abcdef",
            "container_id": "a" * 64,
            "network_identity_sha256": "b" * 64,
            "policy_sha256": "c" * 64,
            "nft_readback_sha256": "d" * 64,
            "netns_inode": 777,
            "interfaces": [{
                "name": "eth0", "ifindex": 2,
                "addresses": ["172.18.0.2", "172.18.0.2", "fd00:1::2"],
            }],
            "observed_at": 100,
            "expires_at": 160,
        }
        with self.assertRaises(QuarantineAttestationError):
            _canonical_payload(payload)


if __name__ == "__main__":
    unittest.main()
