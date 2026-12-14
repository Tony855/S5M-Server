"""Ed25519 signer for the S5M Host Egress Attestation v1 contract.

This module is deliberately side-effect free with respect to Docker/nftables.
The caller may issue only after controller apply and kernel readback succeed.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Any

SCHEMA = "s5m.host-egress.attestation.v1"
PAYLOAD_SCHEMA = "s5m.host-egress.payload.v1"
SIGNING_PREFIX = b"S5M-HOST-EGRESS-ATTESTATION-V1\n"
MAX_DOCUMENT_BYTES = 16 * 1024
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
TRANSACTION_RE = re.compile(r"^heg-([1-9][0-9]*)-([0-9a-f]{32})$")
PAYLOAD_KEYS = (
    "schema", "transaction_id", "host_egress_generation", "config_request_id",
    "config_generation", "runtime_config_sha256", "container_id",
    "network_identity_sha256", "nft_expected_sha256", "nft_readback_sha256",
    "observed_at", "expires_at",
)


class AttestationError(ValueError):
    pass


def canonical_payload(payload: dict[str, Any]) -> bytes:
    if not isinstance(payload, dict) or tuple(payload.keys()) != PAYLOAD_KEYS:
        raise AttestationError("payload members or member order do not match v1 contract")
    validate_payload(payload)
    return json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def validate_payload(payload: dict[str, Any], *, now: int | None = None) -> None:
    if payload.get("schema") != PAYLOAD_SCHEMA:
        raise AttestationError("unsupported host attestation payload schema")
    if not isinstance(payload.get("transaction_id"), str):
        raise AttestationError("transaction_id is invalid")
    match = TRANSACTION_RE.fullmatch(payload["transaction_id"])
    if not match:
        raise AttestationError("transaction_id must bind generation and random suffix")
    generation = payload.get("host_egress_generation")
    if type(generation) is not int or generation <= 0 or int(match.group(1)) != generation:
        raise AttestationError("host generation does not match transaction_id")
    if not isinstance(payload.get("config_request_id"), str) or not payload["config_request_id"] or len(payload["config_request_id"]) > 128:
        raise AttestationError("config_request_id is invalid")
    config_generation = payload.get("config_generation")
    if type(config_generation) is not int or config_generation <= 0:
        raise AttestationError("config_generation must be a positive integer")
    for key in ("runtime_config_sha256", "network_identity_sha256", "nft_expected_sha256", "nft_readback_sha256"):
        value = payload.get(key)
        if not isinstance(value, str) or not DIGEST_RE.fullmatch(value):
            raise AttestationError(f"{key} must be lowercase SHA-256")
    container_id = payload.get("container_id")
    if not isinstance(container_id, str) or not DIGEST_RE.fullmatch(container_id):
        raise AttestationError("container_id must be a full lowercase Docker ID")
    if payload["nft_expected_sha256"] != payload["nft_readback_sha256"]:
        raise AttestationError("nft expected and kernel readback digests differ")
    observed = payload.get("observed_at")
    expires = payload.get("expires_at")
    if type(observed) is not int or type(expires) is not int or observed <= 0 or expires <= observed:
        raise AttestationError("attestation timestamps are invalid")
    if expires - observed > 300:
        raise AttestationError("attestation lifetime exceeds 300 seconds")
    if now is not None and (observed > now or expires <= now or now - observed > 120):
        raise AttestationError("attestation is future-dated, expired, or stale")


def _read_private_key(path: Path, *, require_root: bool) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    if require_root:
        current = Path("/")
        for part in path.absolute().parts[1:-1]:
            current = current / part
            parent = current.lstat()
            if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0 or parent.st_mode & 0o022:
                raise AttestationError("private-key parent directories must be root-owned and not writable by group/other")
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > 16 * 1024:
            raise AttestationError("private key must be a bounded regular file")
        if require_root and (info.st_uid != 0 or info.st_mode & 0o077):
            raise AttestationError("private key must be root-owned and mode 0600 or stricter")
        data = os.read(fd, 16 * 1024 + 1)
        if len(data) > 16 * 1024:
            raise AttestationError("private key exceeds size limit")
        return data
    finally:
        os.close(fd)


def issue_attestation(
    payload: dict[str, Any],
    private_key_path: Path,
    *,
    require_root: bool = True,
) -> dict[str, Any]:
    """Sign one validated payload with an Ed25519 PEM private key."""
    payload_bytes = canonical_payload(payload)
    key_bytes = _read_private_key(Path(private_key_path), require_root=require_root)
    with tempfile.TemporaryDirectory(prefix="s5m-host-egress-sign-") as directory:
        os.chmod(directory, 0o700)
        root = Path(directory)
        key_path, input_path, signature_path = root / "key.pem", root / "payload", root / "signature"
        key_path.write_bytes(key_bytes)
        input_path.write_bytes(SIGNING_PREFIX + payload_bytes)
        for path in (key_path, input_path):
            os.chmod(path, 0o600)
        try:
            result = subprocess.run(
                ["openssl", "pkeyutl", "-sign", "-inkey", str(key_path), "-rawin", "-in", str(input_path), "-out", str(signature_path)],
                text=True, capture_output=True, timeout=5, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise AttestationError(f"OpenSSL Ed25519 signer unavailable or failed: {exc}") from exc
        if result.returncode != 0:
            raise AttestationError("OpenSSL Ed25519 signing failed")
        signature = signature_path.read_bytes()
    if len(signature) != 64:
        raise AttestationError("Ed25519 signature must be exactly 64 bytes")
    envelope = {
        "schema": SCHEMA,
        "payload": payload,
        "signature_ed25519": base64.b64encode(signature).decode("ascii"),
    }
    encoded = json.dumps(envelope, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    if len(encoded) > MAX_DOCUMENT_BYTES:
        raise AttestationError("attestation envelope exceeds 16 KiB")
    return envelope


def attestation_payload_sha256(envelope: dict[str, Any]) -> str:
    if not isinstance(envelope, dict) or set(envelope) != {"schema", "payload", "signature_ed25519"} or envelope.get("schema") != SCHEMA:
        raise AttestationError("invalid host attestation envelope")
    return hashlib.sha256(canonical_payload(envelope["payload"])).hexdigest()
