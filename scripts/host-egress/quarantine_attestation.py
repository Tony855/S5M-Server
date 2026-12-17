#!/usr/bin/env python3
"""Ed25519 issuer for the S5M Agent host quarantine proof contract.

The signer runs on the Docker host after quarantine nftables installation and
kernel readback. The private key never leaves the host.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from attestation import _read_private_key
from container_identity import ContainerIdentity

SCHEMA = "s5m.agent-quarantine.attestation.v1"
SIGNING_PREFIX = b"S5M-AGENT-QUARANTINE-ATTESTATION-V1\n"
PAYLOAD_KEYS = (
    "schema", "generation", "host_boot_id", "container_id",
    "network_identity_sha256", "policy_sha256", "nft_readback_sha256",
    "netns_inode", "interfaces", "observed_at", "expires_at",
)
DIGEST = re.compile(r"^[0-9a-f]{64}$")
BOOT_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
INTERFACE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
MAX_DOCUMENT_BYTES = 16 * 1024
MAX_LIFETIME_SECONDS = 60


class QuarantineAttestationError(ValueError):
    pass


def _canonical_payload(payload: dict[str, Any]) -> bytes:
    if not isinstance(payload, dict) or tuple(payload.keys()) != PAYLOAD_KEYS:
        raise QuarantineAttestationError("quarantine payload fields/order do not match v1 contract")
    if payload["schema"] != SCHEMA:
        raise QuarantineAttestationError("unsupported quarantine payload schema")
    if type(payload["generation"]) is not int or payload["generation"] <= 0:
        raise QuarantineAttestationError("quarantine generation must be a positive integer")
    if not isinstance(payload["host_boot_id"], str) or not BOOT_ID.fullmatch(payload["host_boot_id"]):
        raise QuarantineAttestationError("host boot ID is invalid")
    for key in ("container_id", "network_identity_sha256", "policy_sha256", "nft_readback_sha256"):
        if not isinstance(payload[key], str) or not DIGEST.fullmatch(payload[key]):
            raise QuarantineAttestationError(f"{key} must be a lowercase SHA-256 digest")
    if type(payload["netns_inode"]) is not int or payload["netns_inode"] <= 0:
        raise QuarantineAttestationError("network namespace inode must be a positive integer")
    interfaces = payload["interfaces"]
    if not isinstance(interfaces, list) or not interfaces or len(interfaces) > 16:
        raise QuarantineAttestationError("one or more container interfaces are required")
    names, indexes, families = set(), set(), set()
    previous_name = ""
    normalized = []
    for item in interfaces:
        if not isinstance(item, dict) or tuple(item.keys()) != ("name", "ifindex", "addresses"):
            raise QuarantineAttestationError("interface fields/order do not match the v1 contract")
        name, ifindex, addresses = item["name"], item["ifindex"], item["addresses"]
        if not isinstance(name, str) or not INTERFACE.fullmatch(name) or name in names or name <= previous_name:
            raise QuarantineAttestationError("container interface names must be unique, valid and sorted")
        if type(ifindex) is not int or ifindex <= 0 or ifindex in indexes:
            raise QuarantineAttestationError("container interface indexes must be unique positive integers")
        if not isinstance(addresses, list) or not addresses:
            raise QuarantineAttestationError("each container interface must have assigned addresses")
        parsed = []
        for raw in addresses:
            if not isinstance(raw, str):
                raise QuarantineAttestationError("container interface address must be a string")
            try:
                address = ipaddress.ip_address(raw)
            except ValueError as exc:
                raise QuarantineAttestationError("container interface address is invalid") from exc
            if (str(address) != raw or address.is_unspecified or address.is_loopback
                    or address.is_link_local or address.is_multicast or address.is_reserved):
                raise QuarantineAttestationError("container interface address is not canonical unicast")
            if address in parsed:
                raise QuarantineAttestationError("container interface contains duplicate addresses")
            parsed.append(address)
            families.add(address.version)
        parsed.sort(key=lambda address: (address.version, int(address)))
        if [str(address) for address in parsed] != addresses:
            raise QuarantineAttestationError("container interface addresses must be sorted")
        names.add(name)
        indexes.add(ifindex)
        previous_name = name
        normalized.append(item)
    if families != {4, 6}:
        raise QuarantineAttestationError("quarantine proof must bind both IPv4 and IPv6 addresses")
    observed, expires = payload["observed_at"], payload["expires_at"]
    if (type(observed) is not int or type(expires) is not int or observed <= 0
            or expires <= observed or expires - observed > MAX_LIFETIME_SECONDS):
        raise QuarantineAttestationError("quarantine proof freshness window is invalid")
    return json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def _read_boot_id(path: Path) -> str:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_size > 128:
        raise QuarantineAttestationError("host boot ID must be a bounded regular non-symlink file")
    value = path.read_text(encoding="ascii").strip()
    if not BOOT_ID.fullmatch(value):
        raise QuarantineAttestationError("host boot ID file is malformed")
    return value


def _container_interfaces(identity: ContainerIdentity) -> list[dict[str, Any]]:
    grouped: dict[str, dict[str, Any]] = {}
    for network in identity.networks:
        if (not network.container_ifname or type(network.container_ifindex) is not int
                or network.container_ifindex <= 0):
            raise QuarantineAttestationError("validated Docker identity is missing container interface identity")
        item = grouped.setdefault(network.container_ifname, {
            "name": network.container_ifname,
            "ifindex": network.container_ifindex,
            "addresses": set(),
        })
        if item["ifindex"] != network.container_ifindex:
            raise QuarantineAttestationError("one container interface has inconsistent indexes")
        item["addresses"].update(network.addresses)
    result = []
    for name in sorted(grouped):
        item = grouped[name]
        addresses = sorted(item["addresses"], key=lambda raw: (
            ipaddress.ip_address(raw).version, int(ipaddress.ip_address(raw))
        ))
        result.append({"name": name, "ifindex": item["ifindex"], "addresses": addresses})
    return result


def _check_output_directory(path: Path, *, require_root: bool) -> None:
    if not path.is_dir() or path.is_symlink():
        raise QuarantineAttestationError("proof output parent must be a real directory")
    info = path.stat(follow_symlinks=False)
    if require_root and info.st_uid != 0:
        raise QuarantineAttestationError("proof output parent must be root-owned")
    if info.st_mode & 0o022:
        raise QuarantineAttestationError("proof output parent must not be group/world writable")


def _atomic_write(path: Path, data: bytes, *, require_root: bool) -> None:
    path = Path(path)
    _check_output_directory(path.parent, require_root=require_root)
    if path.exists() or path.is_symlink():
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or (require_root and info.st_uid != 0)):
            raise QuarantineAttestationError("refusing to replace unsafe quarantine proof path")
    fd, name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp = Path(name)
    try:
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        dir_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if tmp.exists():
            tmp.unlink()


def issue_quarantine_attestation(
    *,
    identity: ContainerIdentity,
    generation: int,
    policy_sha256: str,
    nft_readback_sha256: str,
    private_key_path: Path,
    output_path: Path,
    boot_id_path: Path = Path("/proc/sys/kernel/random/boot_id"),
    now: int | None = None,
    require_root: bool = True,
) -> dict[str, Any]:
    if not isinstance(identity, ContainerIdentity) or identity.running is not True or identity.privileged is not False:
        raise QuarantineAttestationError("a validated running unprivileged Docker identity is required")
    if type(identity.netns_inode) is not int or identity.netns_inode <= 0:
        raise QuarantineAttestationError("container network namespace identity is missing")
    if type(generation) is not int or generation <= 0:
        raise QuarantineAttestationError("quarantine generation must be positive")
    if not DIGEST.fullmatch(policy_sha256) or not DIGEST.fullmatch(nft_readback_sha256):
        raise QuarantineAttestationError("policy/readback digest is invalid")
    identity_bytes = json.dumps(identity.as_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
    observed = int(time.time()) if now is None else now
    payload = {
        "schema": SCHEMA,
        "generation": generation,
        "host_boot_id": _read_boot_id(Path(boot_id_path)),
        "container_id": identity.container_id,
        "network_identity_sha256": hashlib.sha256(identity_bytes).hexdigest(),
        "policy_sha256": policy_sha256,
        "nft_readback_sha256": nft_readback_sha256,
        "netns_inode": identity.netns_inode,
        "interfaces": _container_interfaces(identity),
        "observed_at": observed,
        "expires_at": observed + MAX_LIFETIME_SECONDS,
    }
    payload_bytes = _canonical_payload(payload)
    key_bytes = _read_private_key(Path(private_key_path), require_root=require_root)
    with tempfile.TemporaryDirectory(prefix="s5m-quarantine-sign-") as directory:
        os.chmod(directory, 0o700)
        root = Path(directory)
        key, signed, signature = root / "private.pem", root / "signed-input", root / "signature"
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
            raise QuarantineAttestationError(f"OpenSSL Ed25519 signer failed: {exc}") from exc
        if result.returncode:
            raise QuarantineAttestationError("OpenSSL Ed25519 signing failed")
        signature_bytes = signature.read_bytes()
    if len(signature_bytes) != 64:
        raise QuarantineAttestationError("Ed25519 signature must be exactly 64 bytes")
    envelope = {
        "schema": SCHEMA,
        "payload": payload,
        "signature_ed25519": base64.b64encode(signature_bytes).decode("ascii"),
    }
    encoded = json.dumps(envelope, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n"
    if len(encoded) > MAX_DOCUMENT_BYTES:
        raise QuarantineAttestationError("quarantine proof exceeds 16 KiB")
    _atomic_write(Path(output_path), encoded, require_root=require_root)
    return {
        "generation": generation,
        "container_id": identity.container_id,
        "network_identity_sha256": payload["network_identity_sha256"],
        "policy_sha256": policy_sha256,
        "nft_readback_sha256": nft_readback_sha256,
        "proof_sha256": hashlib.sha256(encoded).hexdigest(),
        "expires_at": payload["expires_at"],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--help-contract", action="store_true")
    args = parser.parse_args(argv)
    if args.help_contract:
        print("Use issue_quarantine_attestation() from the host runtime controller; no standalone unsigned inputs are accepted.")
        return 0
    print("This module is a library; invoke it only from the identity-bound quarantine runtime controller.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
