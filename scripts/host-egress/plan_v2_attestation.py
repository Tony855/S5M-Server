#!/usr/bin/env python3
"""Ed25519 signer for the opt-in Plan v2 Host Egress proof."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from container_identity import require_same_container_identity
from nft_transaction import normalize_nft_listing, require_matching_readback
from attestation import _read_private_key
from host_attestation_pipeline import _atomic_write, _next_generation

SCHEMA = "s5m.host-egress.attestation.v2"
PAYLOAD_SCHEMA = "s5m.host-egress.payload.v2"
SIGNING_PREFIX = b"S5M-HOST-EGRESS-ATTESTATION-V2\\n"
DIGEST = re.compile(r"^[0-9a-f]{64}$")
TXN = re.compile(r"^heg-([1-9][0-9]*)-([0-9a-f]{32})$")
PAYLOAD_KEYS = (
    "schema", "transaction_id", "host_egress_generation",
    "plan_generation", "plan_sha256", "policy_sha256",
    "config_request_id", "config_generation", "runtime_config_sha256",
    "container_id", "network_identity_sha256",
    "nft_expected_sha256", "nft_readback_sha256",
    "observed_at", "expires_at",
)


class PlanV2AttestationError(ValueError):
    pass


def _canonical_payload(payload: dict[str, Any]) -> bytes:
    if not isinstance(payload, dict) or tuple(payload) != PAYLOAD_KEYS:
        raise PlanV2AttestationError("Plan v2 payload fields/order do not match the v2 contract")
    if payload.get("schema") != PAYLOAD_SCHEMA:
        raise PlanV2AttestationError("unsupported Plan v2 payload schema")
    match = TXN.fullmatch(payload.get("transaction_id", "") if isinstance(payload.get("transaction_id"), str) else "")
    generation = payload.get("host_egress_generation")
    if type(generation) is not int or generation <= 0 or not match or int(match.group(1)) != generation:
        raise PlanV2AttestationError("host transaction ID/generation mismatch")
    for key in ("plan_generation", "config_generation"):
        if type(payload.get(key)) is not int or payload[key] <= 0:
            raise PlanV2AttestationError(f"{key} must be a positive integer")
    for key in ("plan_sha256", "policy_sha256", "runtime_config_sha256",
                "network_identity_sha256", "nft_expected_sha256", "nft_readback_sha256",
                "container_id"):
        if not isinstance(payload.get(key), str) or not DIGEST.fullmatch(payload[key]):
            raise PlanV2AttestationError(f"{key} must be a lowercase SHA-256 digest")
    if payload["nft_expected_sha256"] != payload["nft_readback_sha256"]:
        raise PlanV2AttestationError("nft expected/readback digest mismatch")
    if not isinstance(payload.get("config_request_id"), str) or not payload["config_request_id"] or len(payload["config_request_id"]) > 128:
        raise PlanV2AttestationError("config_request_id is invalid")
    observed, expires = payload.get("observed_at"), payload.get("expires_at")
    if type(observed) is not int or type(expires) is not int or observed <= 0 or expires <= observed or expires - observed > 300:
        raise PlanV2AttestationError("attestation freshness window is invalid")
    return json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def issue_plan_v2_attestation(
    *, before_identity, after_identity, active_config, lifecycle,
    plan_generation: int, plan_sha256: str, policy_sha256: str,
    table: str, expected_nft_listing: str, readback_nft_listing: str,
    private_key_path: Path, generation_path: Path, output_path: Path,
    identity_output_path: Path, transaction_state: str,
    now: int | None = None, require_root: bool = True,
) -> dict[str, Any]:
    """Publish a v2 proof only after the caller's apply and independent readback."""
    if transaction_state != "applied":
        raise PlanV2AttestationError("v2 proof requires a fully applied transaction")
    try:
        require_same_container_identity(before_identity, after_identity)
        require_matching_readback(table, expected_nft_listing, readback_nft_listing)
    except ValueError as exc:
        raise PlanV2AttestationError(f"container identity or nft readback failed: {exc}") from exc
    if active_config.container_id != before_identity.container_id or lifecycle.container_id != before_identity.container_id:
        raise PlanV2AttestationError("active config/lifecycle belongs to another container")
    if lifecycle.runtime_config_sha256 != active_config.sha256 or lifecycle.generation <= 0 or not lifecycle.request_id:
        raise PlanV2AttestationError("active lifecycle does not bind current runtime config")
    if type(plan_generation) is not int or plan_generation <= 0:
        raise PlanV2AttestationError("Plan generation must be positive")
    if not DIGEST.fullmatch(plan_sha256) or not DIGEST.fullmatch(policy_sha256):
        raise PlanV2AttestationError("Plan/policy digest is invalid")

    expected = normalize_nft_listing(table, expected_nft_listing).encode("utf-8")
    readback = normalize_nft_listing(table, readback_nft_listing).encode("utf-8")
    identity_bytes = json.dumps(before_identity.as_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
    observed = int(time.time()) if now is None else now
    if type(observed) is not int or observed <= 0:
        raise PlanV2AttestationError("observation timestamp is invalid")
    generation = _next_generation(Path(generation_path), require_root=require_root)
    payload = {
        "schema": PAYLOAD_SCHEMA,
        "transaction_id": f"heg-{generation}-{os.urandom(16).hex()}",
        "host_egress_generation": generation,
        "plan_generation": plan_generation,
        "plan_sha256": plan_sha256,
        "policy_sha256": policy_sha256,
        "config_request_id": lifecycle.request_id,
        "config_generation": lifecycle.generation,
        "runtime_config_sha256": active_config.sha256,
        "container_id": before_identity.container_id,
        "network_identity_sha256": hashlib.sha256(identity_bytes).hexdigest(),
        "nft_expected_sha256": hashlib.sha256(expected).hexdigest(),
        "nft_readback_sha256": hashlib.sha256(readback).hexdigest(),
        "observed_at": observed,
        "expires_at": observed + 300,
    }
    payload_bytes = _canonical_payload(payload)
    with tempfile.TemporaryDirectory(prefix="s5m-host-egress-v2-sign-") as directory:
        os.chmod(directory, 0o700)
        root = Path(directory)
        key = root / "private.pem"
        signed = root / "signed-input"
        signature = root / "signature"
        key_bytes = _read_private_key(Path(private_key_path), require_root=require_root)
        key.write_bytes(key_bytes)
        signed.write_bytes(SIGNING_PREFIX + payload_bytes)
        os.chmod(key, 0o600)
        os.chmod(signed, 0o600)
        try:
            result = subprocess.run(
                ["openssl", "pkeyutl", "-sign", "-inkey", str(key), "-rawin",
                 "-in", str(signed), "-out", str(signature)],
                text=True, capture_output=True, timeout=5, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise PlanV2AttestationError(f"OpenSSL signer failed: {exc}") from exc
        if result.returncode:
            raise PlanV2AttestationError("OpenSSL Ed25519 signing failed")
        signature_bytes = signature.read_bytes()
    if len(signature_bytes) != 64:
        raise PlanV2AttestationError("Ed25519 signature must be 64 bytes")
    envelope = {
        "schema": SCHEMA,
        "payload": payload,
        "signature_ed25519": base64.b64encode(signature_bytes).decode("ascii"),
    }
    encoded = json.dumps(envelope, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    if len(encoded) > 16 * 1024:
        raise PlanV2AttestationError("v2 attestation exceeds 16 KiB")
    _atomic_write(Path(identity_output_path), identity_bytes, 0o644, require_root=require_root)
    _atomic_write(Path(output_path), encoded + b"\n", 0o644, require_root=require_root)
    return {
        "transaction_id": payload["transaction_id"],
        "host_egress_generation": generation,
        "plan_generation": plan_generation,
        "plan_sha256": plan_sha256,
        "policy_sha256": policy_sha256,
        "host_attestation_sha256": hashlib.sha256(payload_bytes).hexdigest(),
    }


def _unique_json_members(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise PlanV2AttestationError(f"duplicate JSON member: {key}")
        value[key] = item
    return value


def _read_protected_verification_file(path: Path, *, require_root: bool, limit: int = 16 * 1024) -> bytes:
    from host_attestation_pipeline import _read_protected_public_file
    return _read_protected_public_file(Path(path), require_root=require_root, limit=limit)


def verify_plan_v2_attestation(
    *,
    identity,
    active_config,
    lifecycle,
    plan_generation: int,
    plan_sha256: str,
    policy_sha256: str,
    table: str,
    expected_nft_listing: str,
    readback_nft_listing: str,
    public_key_path: Path,
    output_path: Path,
    identity_output_path: Path,
    now: int | None = None,
    require_root: bool = True,
) -> dict[str, Any]:
    """Verify the current signed v2 proof against the exact active runtime and kernel policy."""
    import json
    import base64
    import hashlib
    import subprocess
    import tempfile

    from container_identity import ContainerIdentity
    from nft_transaction import normalize_nft_listing, require_matching_readback

    if not isinstance(identity, ContainerIdentity):
        raise PlanV2AttestationError("a validated live Docker identity is required")
    if active_config.container_id != identity.container_id or lifecycle.container_id != identity.container_id:
        raise PlanV2AttestationError("active config/lifecycle belongs to another container")
    if lifecycle.runtime_config_sha256 != active_config.sha256 or lifecycle.generation <= 0 or not lifecycle.request_id:
        raise PlanV2AttestationError("active lifecycle does not bind the current runtime config")
    if type(plan_generation) is not int or plan_generation <= 0:
        raise PlanV2AttestationError("Plan generation must be positive")
    if not DIGEST.fullmatch(plan_sha256) or not DIGEST.fullmatch(policy_sha256):
        raise PlanV2AttestationError("Plan/policy digest is invalid")

    try:
        require_matching_readback(table, expected_nft_listing, readback_nft_listing)
        expected = normalize_nft_listing(table, expected_nft_listing).encode("utf-8")
        readback = normalize_nft_listing(table, readback_nft_listing).encode("utf-8")
    except ValueError as exc:
        raise PlanV2AttestationError(f"active Plan v2 nft readback is invalid: {exc}") from exc

    identity_bytes = json.dumps(identity.as_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
    try:
        published_identity = _read_protected_verification_file(
            Path(identity_output_path), require_root=require_root
        )
        raw = _read_protected_verification_file(Path(output_path), require_root=require_root)
        public_key = _read_protected_verification_file(Path(public_key_path), require_root=require_root)
        envelope = json.loads(raw, object_pairs_hook=_unique_json_members)
    except (OSError, ValueError, TypeError, UnicodeError, json.JSONDecodeError) as exc:
        raise PlanV2AttestationError(f"current Plan v2 proof or trust material is unavailable/invalid: {exc}") from exc
    if published_identity != identity_bytes:
        raise PlanV2AttestationError("published Docker identity does not match the live container")
    if not isinstance(envelope, dict) or tuple(envelope) != ("schema", "payload", "signature_ed25519"):
        raise PlanV2AttestationError("Plan v2 attestation envelope fields/order are invalid")
    if envelope["schema"] != SCHEMA or not isinstance(envelope["payload"], dict):
        raise PlanV2AttestationError("Plan v2 attestation schema is invalid")
    payload = envelope["payload"]
    try:
        payload_bytes = _canonical_payload(payload)
    except (PlanV2AttestationError, TypeError, ValueError) as exc:
        raise PlanV2AttestationError(f"Plan v2 attestation payload is invalid: {exc}") from exc

    observed = int(time.time()) if now is None else now
    if type(observed) is not int or payload["observed_at"] > observed or payload["expires_at"] <= observed or observed - payload["observed_at"] > 120:
        raise PlanV2AttestationError("Plan v2 attestation is future-dated, expired or stale")

    expected_bindings = {
        "plan_generation": plan_generation,
        "plan_sha256": plan_sha256,
        "policy_sha256": policy_sha256,
        "config_request_id": lifecycle.request_id,
        "config_generation": lifecycle.generation,
        "runtime_config_sha256": active_config.sha256,
        "container_id": identity.container_id,
        "network_identity_sha256": hashlib.sha256(identity_bytes).hexdigest(),
        "nft_expected_sha256": hashlib.sha256(expected).hexdigest(),
        "nft_readback_sha256": hashlib.sha256(readback).hexdigest(),
    }
    if any(payload.get(key) != value for key, value in expected_bindings.items()):
        raise PlanV2AttestationError("Plan v2 attestation does not match the exact active generation, identity and nft policy")

    signature_text = envelope["signature_ed25519"]
    if not isinstance(signature_text, str):
        raise PlanV2AttestationError("Plan v2 signature encoding is invalid")
    try:
        signature = base64.b64decode(signature_text, validate=True)
    except (ValueError, TypeError) as exc:
        raise PlanV2AttestationError("Plan v2 signature encoding is invalid") from exc
    if len(signature) != 64:
        raise PlanV2AttestationError("Plan v2 Ed25519 signature must be 64 bytes")

    with tempfile.TemporaryDirectory(prefix="s5m-plan-v2-verify-") as directory:
        root = Path(directory)
        key_file, input_file, signature_file = root / "public.pem", root / "signed-input", root / "signature"
        key_file.write_bytes(public_key)
        input_file.write_bytes(SIGNING_PREFIX + payload_bytes)
        signature_file.write_bytes(signature)
        for item in (key_file, input_file, signature_file):
            os.chmod(item, 0o600)
        try:
            result = subprocess.run(
                ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(key_file),
                 "-rawin", "-in", str(input_file), "-sigfile", str(signature_file)],
                text=True, capture_output=True, timeout=5, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise PlanV2AttestationError(f"OpenSSL Ed25519 verification failed: {exc}") from exc
        if result.returncode:
            raise PlanV2AttestationError("Plan v2 Ed25519 signature verification failed")

    return {
        "host_egress_generation": payload["host_egress_generation"],
        "plan_generation": payload["plan_generation"],
        "config_generation": payload["config_generation"],
        "config_request_id": payload["config_request_id"],
        "runtime_config_sha256": payload["runtime_config_sha256"],
        "container_id": payload["container_id"],
        "network_identity_sha256": payload["network_identity_sha256"],
        "policy_sha256": payload["policy_sha256"],
        "attestation_sha256": hashlib.sha256(payload_bytes).hexdigest(),
        "expires_at": payload["expires_at"],
    }
