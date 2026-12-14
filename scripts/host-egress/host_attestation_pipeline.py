#!/usr/bin/env python3
"""Build and persist one signed Host Egress Attestation after verified apply.

The caller must invoke this only after nft apply and kernel readback succeed.
This module never runs Docker or nft and never changes routing policy.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import stat
import tempfile
import time
from pathlib import Path
from typing import Any

from active_runtime_config import ActiveRuntimeConfig
from active_runtime_lifecycle import ActiveRuntimeLifecycle
from attestation import issue_attestation, validate_payload
from container_identity import ContainerIdentity, require_same_container_identity
from nft_transaction import normalize_nft_listing, require_matching_readback

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_MAX_GENERATION_BYTES = 32


class HostAttestationPipelineError(ValueError):
    pass


def _require_safe_directory(path: Path, *, require_root: bool) -> None:
    current = Path("/")
    for part in path.absolute().parts[1:]:
        current = current / part
        info = current.lstat()
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
            raise HostAttestationPipelineError(f"unsafe attestation directory: {current}")
        if require_root and info.st_uid != 0:
            raise HostAttestationPipelineError(f"attestation directory is not root-owned: {current}")
        if require_root and info.st_mode & 0o022:
            raise HostAttestationPipelineError(f"attestation directory is group/world writable: {current}")


def _atomic_write(path: Path, data: bytes, mode: int, *, require_root: bool) -> None:
    _require_safe_directory(path.parent, require_root=require_root)
    if path.exists() or path.is_symlink():
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
            raise HostAttestationPipelineError(f"refusing to replace non-regular file: {path}")
        if require_root and info.st_uid != 0:
            raise HostAttestationPipelineError(f"existing attestation state is not root-owned: {path}")
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    temp = Path(temp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb", closefd=True) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        directory_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if temp.exists():
            temp.unlink()


def _next_generation(path: Path, *, require_root: bool) -> int:
    _require_safe_directory(path.parent, require_root=require_root)
    if path.exists() or path.is_symlink():
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(path, flags)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
                raise HostAttestationPipelineError("host generation state must be a private regular file")
            if require_root and info.st_uid != 0:
                raise HostAttestationPipelineError("host generation state must be root-owned")
            raw = os.read(fd, _MAX_GENERATION_BYTES + 1)
            if len(raw) > _MAX_GENERATION_BYTES:
                raise HostAttestationPipelineError("host generation state is oversized")
        finally:
            os.close(fd)
        text = raw.decode("ascii", errors="strict").strip()
        if not re.fullmatch(r"(?:0|[1-9][0-9]{0,19})", text):
            raise HostAttestationPipelineError("host generation state is malformed")
        current = int(text)
    else:
        current = 0
    if current >= (1 << 64) - 1:
        raise HostAttestationPipelineError("host egress generation is exhausted")
    value = current + 1
    _atomic_write(path, f"{value}\n".encode("ascii"), 0o600, require_root=require_root)
    return value


def issue_after_verified_apply(
    *,
    before_identity: ContainerIdentity,
    after_identity: ContainerIdentity,
    active_config: ActiveRuntimeConfig,
    lifecycle: ActiveRuntimeLifecycle,
    table: str,
    expected_nft_listing: str,
    readback_nft_listing: str,
    private_key_path: Path,
    generation_path: Path,
    output_path: Path,
    transaction_state: str,
    now: int | None = None,
    require_root: bool = True,
) -> dict[str, Any]:
    """Issue an attestation only for matching identity, active config and nft readback."""
    if transaction_state != "applied":
        raise HostAttestationPipelineError("attestation requires an applied nft transaction")
    if not isinstance(before_identity, ContainerIdentity) or not isinstance(after_identity, ContainerIdentity):
        raise HostAttestationPipelineError("validated Docker identity snapshots are required")
    try:
        require_same_container_identity(before_identity, after_identity)
    except ValueError as exc:
        raise HostAttestationPipelineError(f"container identity changed after nft readback: {exc}") from exc
    if not isinstance(active_config, ActiveRuntimeConfig) or not isinstance(lifecycle, ActiveRuntimeLifecycle):
        raise HostAttestationPipelineError("validated active config and lifecycle snapshots are required")
    if active_config.container_id != before_identity.container_id or lifecycle.container_id != before_identity.container_id:
        raise HostAttestationPipelineError("active Agent config/lifecycle belongs to another container")
    if lifecycle.runtime_config_sha256 != active_config.sha256 or lifecycle.generation <= 0 or not lifecycle.request_id:
        raise HostAttestationPipelineError("active Agent lifecycle does not bind the inspected config generation")

    try:
        require_matching_readback(table, expected_nft_listing, readback_nft_listing)
        expected = normalize_nft_listing(table, expected_nft_listing).encode("utf-8")
        readback = normalize_nft_listing(table, readback_nft_listing).encode("utf-8")
    except ValueError as exc:
        raise HostAttestationPipelineError(f"nft kernel readback is not verified: {exc}") from exc
    expected_sha = hashlib.sha256(expected).hexdigest()
    readback_sha = hashlib.sha256(readback).hexdigest()
    identity_bytes = json.dumps(
        before_identity.as_dict(), sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    identity_sha = hashlib.sha256(identity_bytes).hexdigest()

    observed = int(time.time()) if now is None else now
    if type(observed) is not int or observed <= 0:
        raise HostAttestationPipelineError("attestation observation time is invalid")
    generation = _next_generation(Path(generation_path), require_root=require_root)
    payload = {
        "schema": "s5m.host-egress.payload.v1",
        "transaction_id": f"heg-{generation}-{secrets.token_hex(16)}",
        "host_egress_generation": generation,
        "config_request_id": lifecycle.request_id,
        "config_generation": lifecycle.generation,
        "runtime_config_sha256": active_config.sha256,
        "container_id": before_identity.container_id,
        "network_identity_sha256": identity_sha,
        "nft_expected_sha256": expected_sha,
        "nft_readback_sha256": readback_sha,
        "observed_at": observed,
        "expires_at": observed + 300,
    }
    try:
        validate_payload(payload, now=observed)
        envelope = issue_attestation(payload, Path(private_key_path), require_root=require_root)
    except Exception as exc:
        raise HostAttestationPipelineError(f"cannot issue signed host attestation: {exc}") from exc
    encoded = json.dumps(envelope, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    if len(encoded) > 16 * 1024:
        raise HostAttestationPipelineError("signed host attestation exceeds 16 KiB")
    _atomic_write(Path(output_path), encoded + b"\n", 0o644, require_root=require_root)
    return {
        "transaction_id": payload["transaction_id"],
        "host_egress_generation": generation,
        "config_request_id": lifecycle.request_id,
        "config_generation": lifecycle.generation,
        "host_attestation_sha256": hashlib.sha256(
            json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("ascii")
        ).hexdigest(),
        "output_path": str(output_path),
    }
