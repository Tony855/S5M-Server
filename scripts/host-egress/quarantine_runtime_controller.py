#!/usr/bin/env python3
"""Durable, identity-bound runtime quarantine reconciler.

This is an opt-in host-side quarantine installer, not an unquarantine/readiness
controller. It only installs restrictive policy. It deliberately does not
remove quarantine when an Agent lifecycle state changes; release requires a
separate authenticated activation contract and packet-level acceptance.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Callable

from container_identity import ContainerIdentity, inspect_container_identity
from quarantine_identity_binding import (
    IdentityPolicyError,
    build_identity_bound_policy,
    require_same_identity_binding,
)
from quarantine_nft_transaction import (
    QuarantineTransactionError,
    apply_deny_only_quarantine,
    apply_quarantine_policy,
    readback_quarantine_policy,
)
from quarantine_attestation import (
    QuarantineAttestationError,
    issue_quarantine_attestation,
)

CONFIG_KEYS = {
    "schema_version", "container", "generation",
    "controller_endpoints", "bootstrap_dot_addresses",
}
STATE_KEYS = {
    "schema_version", "generation", "container_id", "identity_sha256",
    "policy_sha256", "status",
}
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
MAX_CONFIG_BYTES = 16 * 1024
MAX_STATE_BYTES = 16 * 1024


class RuntimeQuarantineError(RuntimeError):
    pass


def _unique_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise RuntimeQuarantineError(f"duplicate JSON member: {key}")
        value[key] = item
    return value


def _check_directory(path: Path, *, require_root: bool) -> None:
    current = Path("/")
    for part in path.absolute().parts[1:]:
        current = current / part
        try:
            info = current.lstat()
        except OSError as exc:
            raise RuntimeQuarantineError(f"state/config directory is unavailable: {current}") from exc
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
            raise RuntimeQuarantineError(f"state/config path is not a real directory: {current}")
        if require_root and (info.st_uid != 0 or info.st_mode & 0o022):
            raise RuntimeQuarantineError(f"state/config directory must be root-owned and not group/world writable: {current}")


def _read_private_json(path: Path, *, limit: int, require_root: bool) -> dict:
    _check_directory(path.parent, require_root=require_root)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise RuntimeQuarantineError(f"cannot safely open protected file {path}: {exc}") from exc
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o177
                or info.st_size <= 0 or info.st_size > limit
                or (require_root and info.st_uid != 0)):
            raise RuntimeQuarantineError(f"protected file must be a bounded root-owned regular file mode 0600: {path}")
        raw = os.read(fd, limit + 1)
        if len(raw) > limit or len(raw) != info.st_size:
            raise RuntimeQuarantineError(f"protected file changed or exceeded its size limit: {path}")
    finally:
        os.close(fd)
    try:
        value = json.loads(raw, object_pairs_hook=_unique_object)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeQuarantineError(f"protected file contains invalid JSON: {path}") from exc
    if not isinstance(value, dict):
        raise RuntimeQuarantineError(f"protected file must contain a JSON object: {path}")
    return value


def load_config(path: Path, *, require_root: bool = True) -> dict:
    value = _read_private_json(Path(path), limit=MAX_CONFIG_BYTES, require_root=require_root)
    if set(value) != CONFIG_KEYS:
        raise RuntimeQuarantineError("runtime quarantine config has missing or unknown fields")
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        raise RuntimeQuarantineError("runtime quarantine config schema_version 1 is required")
    if not isinstance(value["container"], str) or not _NAME.fullmatch(value["container"]):
        raise RuntimeQuarantineError("runtime quarantine config has an invalid Agent container name")
    if type(value["generation"]) is not int or value["generation"] <= 0:
        raise RuntimeQuarantineError("runtime quarantine generation must be a positive integer")
    if not isinstance(value["controller_endpoints"], list) or not value["controller_endpoints"]:
        raise RuntimeQuarantineError("explicit Master controller endpoint tuples are required")
    if not isinstance(value["bootstrap_dot_addresses"], list) or not value["bootstrap_dot_addresses"]:
        raise RuntimeQuarantineError("explicit Bootstrap DoT IP addresses are required")
    return value


def _read_state(path: Path, *, require_root: bool) -> dict | None:
    try:
        value = _read_private_json(path, limit=MAX_STATE_BYTES, require_root=require_root)
    except RuntimeQuarantineError as exc:
        if not Path(path).exists() and not Path(path).is_symlink():
            return None
        raise
    if set(value) != STATE_KEYS:
        raise RuntimeQuarantineError("durable runtime quarantine state has missing or unknown fields")
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        raise RuntimeQuarantineError("unsupported durable runtime quarantine state schema")
    if type(value["generation"]) is not int or value["generation"] <= 0:
        raise RuntimeQuarantineError("durable runtime quarantine generation is invalid")
    if not isinstance(value["container_id"], str) or not re.fullmatch(r"[0-9a-f]{64}", value["container_id"]):
        raise RuntimeQuarantineError("durable runtime quarantine container ID is invalid")
    for key in ("identity_sha256", "policy_sha256"):
        if not isinstance(value[key], str) or not _SHA256.fullmatch(value[key]):
            raise RuntimeQuarantineError(f"durable runtime quarantine {key} is invalid")
    if value["status"] not in ("quarantined", "identity_changed_deny_only", "apply_failed", "proof_issue_failed"):
        raise RuntimeQuarantineError("durable runtime quarantine status is invalid")
    return value


def _write_state(path: Path, value: dict, *, require_root: bool) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    _check_directory(path.parent, require_root=require_root)
    if path.exists() or path.is_symlink():
        existing = path.lstat()
        if (not stat.S_ISREG(existing.st_mode) or stat.S_ISLNK(existing.st_mode)
                or stat.S_IMODE(existing.st_mode) & 0o177
                or (require_root and existing.st_uid != 0)):
            raise RuntimeQuarantineError("refusing to replace unsafe durable runtime quarantine state")
    raw = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()
    if len(raw) > MAX_STATE_BYTES:
        raise RuntimeQuarantineError("durable runtime quarantine state exceeds its size limit")
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    temp = Path(temp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb", closefd=True) as stream:
            stream.write(raw)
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


@contextmanager
def _controller_lock(path: Path, *, require_root: bool):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    _check_directory(path.parent, require_root=require_root)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o177 or (require_root and info.st_uid != 0):
            raise RuntimeQuarantineError("runtime quarantine lock must be a private root-owned regular file")
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)



def _fsync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _invalidate_proof_files(proof_path: Path, staging_path: Path, *, require_root: bool) -> None:
    parent = Path(proof_path).parent
    if Path(staging_path).parent != parent or Path(staging_path) == Path(proof_path):
        raise RuntimeQuarantineError("proof and staging files must be distinct paths in one directory")
    parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    _check_directory(parent, require_root=require_root)
    for path in (Path(proof_path), Path(staging_path)):
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or (require_root and info.st_uid != 0)):
            raise RuntimeQuarantineError(f"refusing to remove unsafe quarantine proof path: {path}")
        path.unlink()
    _fsync_directory(parent)


def _publish_staged_proof(staging_path: Path, proof_path: Path, *, require_root: bool) -> str:
    staging_path, proof_path = Path(staging_path), Path(proof_path)
    if staging_path.parent != proof_path.parent or staging_path == proof_path:
        raise RuntimeQuarantineError("proof and staging files must be distinct paths in one directory")
    _check_directory(proof_path.parent, require_root=require_root)
    try:
        info = staging_path.lstat()
    except OSError as exc:
        raise RuntimeQuarantineError(f"staged quarantine proof is unavailable: {exc}") from exc
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_size <= 0 or info.st_size > 16 * 1024
            or (require_root and info.st_uid != 0)):
        raise RuntimeQuarantineError("staged quarantine proof is not a bounded root-owned regular file")
    if proof_path.exists() or proof_path.is_symlink():
        raise RuntimeQuarantineError("quarantine proof appeared before atomic publication; refusing overwrite")
    raw = staging_path.read_bytes()
    if len(raw) != info.st_size:
        raise RuntimeQuarantineError("staged quarantine proof changed before publication")
    os.rename(staging_path, proof_path)
    _fsync_directory(proof_path.parent)
    return hashlib.sha256(raw).hexdigest()



_BOOT_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _read_host_trust_input(path: Path, *, limit: int, require_root: bool, allow_procfs_zero_size: bool = False) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise RuntimeQuarantineError(f"cannot safely open host quarantine trust input {path}: {exc}") from exc
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022
                or (require_root and info.st_uid != 0)
                or info.st_size > limit
                or (info.st_size <= 0 and not allow_procfs_zero_size)):
            raise RuntimeQuarantineError(f"host quarantine trust input is not a bounded protected regular file: {path}")
        raw = os.read(fd, limit + 1)
        if len(raw) > limit or (info.st_size > 0 and len(raw) != info.st_size):
            raise RuntimeQuarantineError(f"host quarantine trust input changed or exceeded its size limit: {path}")
    finally:
        os.close(fd)
    if not raw:
        raise RuntimeQuarantineError(f"host quarantine trust input is empty: {path}")
    return raw


def _atomic_publish_runtime_file(path: Path, data: bytes, *, mode: int, require_root: bool) -> None:
    path = Path(path)
    _check_directory(path.parent, require_root=require_root)
    if path.exists() or path.is_symlink():
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or (require_root and info.st_uid != 0)):
            raise RuntimeQuarantineError(f"refusing to replace unsafe host quarantine trust path: {path}")
    fd, name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp = Path(name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        _fsync_directory(path.parent)
    finally:
        if tmp.exists():
            tmp.unlink()


def _publish_quarantine_verifier_inputs(
    *, public_key_path: Path, boot_id_path: Path, output_dir: Path, require_root: bool
) -> dict:
    public_key = _read_host_trust_input(Path(public_key_path), limit=16 * 1024, require_root=require_root)
    if not public_key.startswith(b"-----BEGIN PUBLIC KEY-----") or b"-----END PUBLIC KEY-----" not in public_key:
        raise RuntimeQuarantineError("host quarantine public key is not a PKIX PEM public key")
    boot_id_raw = _read_host_trust_input(
        Path(boot_id_path), limit=128, require_root=require_root, allow_procfs_zero_size=True
    )
    boot_id = boot_id_raw.decode("ascii", errors="strict").strip()
    if not _BOOT_ID.fullmatch(boot_id):
        raise RuntimeQuarantineError("host kernel boot ID is malformed")
    output_dir = Path(output_dir)
    public_output = output_dir / "ed25519-public.pem"
    boot_output = output_dir / "host-boot-id"
    _atomic_publish_runtime_file(public_output, public_key, mode=0o644, require_root=require_root)
    _atomic_publish_runtime_file(boot_output, (boot_id + "\\n").encode("ascii"), mode=0o444, require_root=require_root)
    return {
        "public_key_sha256": hashlib.sha256(public_key).hexdigest(),
        "host_boot_id": boot_id,
    }


def _readback_digest(policy: dict, readback: Callable) -> str:
    try:
        listing = readback(policy)
    except (OSError, subprocess.SubprocessError, QuarantineTransactionError, ValueError) as exc:
        raise RuntimeQuarantineError(f"kernel quarantine readback failed: {exc}") from exc
    if not isinstance(listing, str) or not listing:
        raise RuntimeQuarantineError("kernel quarantine readback returned no table listing")
    return hashlib.sha256(listing.encode("utf-8")).hexdigest()


def _identity_addresses(identity: ContainerIdentity) -> list[str]:
    return sorted({
        address
        for network in identity.networks
        for address in network.addresses
    }, key=lambda raw: (ipaddress.ip_address(raw).version, int(ipaddress.ip_address(raw))))


def _identity_interfaces(identity: ContainerIdentity) -> list[str]:
    interfaces = sorted({network.host_veth for network in identity.networks if network.host_veth})
    if not interfaces or len(interfaces) != len(identity.networks):
        raise RuntimeQuarantineError("Docker identity is missing one or more exact host veth interfaces")
    return interfaces


def _persist_failure_state(state_path: Path, generation: int, binding: dict,
                           policy_sha256: str, status: str, require_root: bool) -> None:
    value = {
        "schema_version": 1,
        "generation": generation,
        "container_id": binding["container_id"],
        "identity_sha256": binding["identity_sha256"],
        "policy_sha256": policy_sha256,
        "status": status,
    }
    _write_state(state_path, value, require_root=require_root)


def reconcile_runtime_quarantine(
    config_path: Path,
    *,
    state_path: Path = Path("/var/lib/s5m-agent-quarantine/state.json"),
    lock_path: Path = Path("/run/s5m-agent-quarantine/controller.lock"),
    proof_path: Path = Path("/run/s5m-agent-quarantine/proof.json"),
    proof_staging_path: Path | None = None,
    private_key_path: Path = Path("/etc/s5m-agent-egress/attestation-keys/ed25519-private.pem"),
    public_key_path: Path = Path("/etc/s5m-agent-egress/attestation-public/ed25519-public.pem"),
    boot_id_path: Path = Path("/proc/sys/kernel/random/boot_id"),
    inspector: Callable[[str], ContainerIdentity] = inspect_container_identity,
    apply_policy: Callable = apply_quarantine_policy,
    apply_deny_only: Callable = apply_deny_only_quarantine,
    readback_policy: Callable = readback_quarantine_policy,
    publish_inputs: Callable = _publish_quarantine_verifier_inputs,
    issue_proof: Callable = issue_quarantine_attestation,
    require_root: bool = True,
) -> dict:
    """Install quarantine and publish a signed proof only after final readback.

    A previous proof is invalidated before any config/identity work. The new
    proof is first written to a private staging name, then the exact Docker
    identity and kernel table are independently rechecked before atomic
    publication. Any error leaves the public proof absent. This command never
    releases quarantine.
    """
    proof_path = Path(proof_path)
    staging_path = Path(proof_staging_path) if proof_staging_path else proof_path.with_name(proof_path.name + ".pending")
    with _controller_lock(lock_path, require_root=require_root):
        _invalidate_proof_files(proof_path, staging_path, require_root=require_root)
        config = load_config(Path(config_path), require_root=require_root)
        Path(state_path).parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        _check_directory(Path(state_path).parent, require_root=require_root)
        previous = _read_state(Path(state_path), require_root=require_root)
        before = inspector(config["container"])
        binding = build_identity_bound_policy(
            before,
            generation=config["generation"],
            controller_endpoints=config["controller_endpoints"],
            bootstrap_dot_addresses=config["bootstrap_dot_addresses"],
        )
        policy = binding["policy"]
        policy_bytes = json.dumps(policy, sort_keys=True, separators=(",", ":")).encode()
        policy_sha256 = hashlib.sha256(policy_bytes).hexdigest()

        if previous is not None:
            if config["generation"] < previous["generation"]:
                raise RuntimeQuarantineError("generation rollback/replay rejected")
            same_request = (
                config["generation"] == previous["generation"]
                and binding["container_id"] == previous["container_id"]
                and binding["identity_sha256"] == previous["identity_sha256"]
                and policy_sha256 == previous["policy_sha256"]
                and previous["status"] in ("quarantined", "apply_failed", "proof_issue_failed")
            )
            if config["generation"] == previous["generation"] and not same_request:
                raise RuntimeQuarantineError("same-generation policy or Docker identity mutation rejected")

        # Re-inspect before committing any nftables changes.
        before_apply = inspector(config["container"])
        try:
            second_binding = build_identity_bound_policy(
                before_apply,
                generation=config["generation"],
                controller_endpoints=config["controller_endpoints"],
                bootstrap_dot_addresses=config["bootstrap_dot_addresses"],
            )
            require_same_identity_binding(binding, second_binding)
        except IdentityPolicyError as exc:
            union = sorted(set(_identity_addresses(before) + _identity_addresses(before_apply)),
                           key=lambda raw: (ipaddress.ip_address(raw).version, int(ipaddress.ip_address(raw))))
            interfaces = sorted(set(_identity_interfaces(before) + _identity_interfaces(before_apply)))
            apply_deny_only(union, interfaces)
            _persist_failure_state(Path(state_path), config["generation"], binding,
                                   policy_sha256, "identity_changed_deny_only", require_root)
            raise RuntimeQuarantineError("Docker identity changed before nft commit; deny-only quarantine installed") from exc

        after_apply = None
        try:
            apply_policy(policy)
            after_apply = inspector(config["container"])
            third_binding = build_identity_bound_policy(
                after_apply,
                generation=config["generation"],
                controller_endpoints=config["controller_endpoints"],
                bootstrap_dot_addresses=config["bootstrap_dot_addresses"],
            )
            require_same_identity_binding(binding, third_binding)
        except IdentityPolicyError as exc:
            if after_apply is None:
                after_apply = inspector(config["container"])
            union = sorted(set(_identity_addresses(before) + _identity_addresses(after_apply)),
                           key=lambda raw: (ipaddress.ip_address(raw).version, int(ipaddress.ip_address(raw))))
            interfaces = sorted(set(_identity_interfaces(before) + _identity_interfaces(after_apply)))
            apply_deny_only(union, interfaces)
            _persist_failure_state(Path(state_path), config["generation"], binding,
                                   policy_sha256, "identity_changed_deny_only", require_root)
            raise RuntimeQuarantineError("Docker identity changed during nft commit; deny-only quarantine installed") from exc
        except Exception:
            _persist_failure_state(Path(state_path), config["generation"], binding,
                                   policy_sha256, "apply_failed", require_root)
            raise

        # The apply primitive already performed an independent readback. Read
        # the kernel table again here and bind its exact listing digest into the
        # proof. The second post-sign readback below closes the proof-publication
        # window against an intervening policy mutation.
        try:
            nft_readback_sha256 = _readback_digest(policy, readback_policy)
        except RuntimeQuarantineError as exc:
            try:
                apply_deny_only(_identity_addresses(after_apply), _identity_interfaces(after_apply))
            except Exception as deny_error:
                _persist_failure_state(Path(state_path), config["generation"], binding,
                                       policy_sha256, "apply_failed", require_root)
                raise RuntimeQuarantineError(
                    f"kernel quarantine readback failed and deny-only fallback failed: {deny_error}"
                ) from deny_error
            _persist_failure_state(Path(state_path), config["generation"], binding,
                                   policy_sha256, "apply_failed", require_root)
            raise RuntimeQuarantineError(
                f"kernel quarantine readback failed; deny-only quarantine installed: {exc}"
            ) from exc
        try:
            publish_inputs(
                public_key_path=Path(public_key_path),
                boot_id_path=Path(boot_id_path),
                output_dir=proof_path.parent,
                require_root=require_root,
            )
            proof_result = issue_proof(
                identity=after_apply,
                generation=config["generation"],
                policy_sha256=policy_sha256,
                nft_readback_sha256=nft_readback_sha256,
                private_key_path=Path(private_key_path),
                output_path=staging_path,
                require_root=require_root,
            )
            if not isinstance(proof_result, dict) or proof_result.get("generation") != config["generation"]:
                raise RuntimeQuarantineError("quarantine proof issuer returned an invalid result")
        except Exception as exc:
            _invalidate_proof_files(proof_path, staging_path, require_root=require_root)
            _persist_failure_state(Path(state_path), config["generation"], binding,
                                   policy_sha256, "proof_issue_failed", require_root)
            raise RuntimeQuarantineError(f"quarantine policy is installed but signed proof issuance failed: {exc}") from exc

        final_identity = after_apply
        try:
            final_identity = inspector(config["container"])
            final_binding = build_identity_bound_policy(
                final_identity,
                generation=config["generation"],
                controller_endpoints=config["controller_endpoints"],
                bootstrap_dot_addresses=config["bootstrap_dot_addresses"],
            )
            require_same_identity_binding(binding, final_binding)
            final_readback_sha256 = _readback_digest(policy, readback_policy)
            if final_readback_sha256 != nft_readback_sha256:
                raise RuntimeQuarantineError("kernel quarantine policy changed while the signed proof was staged")
        except IdentityPolicyError as exc:
            _invalidate_proof_files(proof_path, staging_path, require_root=require_root)
            union = sorted(set(_identity_addresses(before) + _identity_addresses(final_identity)),
                           key=lambda raw: (ipaddress.ip_address(raw).version, int(ipaddress.ip_address(raw))))
            interfaces = sorted(set(_identity_interfaces(before) + _identity_interfaces(final_identity)))
            apply_deny_only(union, interfaces)
            _persist_failure_state(Path(state_path), config["generation"], binding,
                                   policy_sha256, "identity_changed_deny_only", require_root)
            raise RuntimeQuarantineError("Docker identity changed during proof publication; deny-only quarantine installed") from exc
        except RuntimeQuarantineError as exc:
            _invalidate_proof_files(proof_path, staging_path, require_root=require_root)
            try:
                addresses = sorted(set(_identity_addresses(before) + _identity_addresses(final_identity)),
                                   key=lambda raw: (ipaddress.ip_address(raw).version, int(ipaddress.ip_address(raw))))
                interfaces = sorted(set(_identity_interfaces(before) + _identity_interfaces(final_identity)))
                apply_deny_only(addresses, interfaces)
            except Exception as deny_error:
                _persist_failure_state(Path(state_path), config["generation"], binding,
                                       policy_sha256, "apply_failed", require_root)
                raise RuntimeQuarantineError(
                    f"quarantine proof final verification failed and deny-only fallback failed: {deny_error}"
                ) from deny_error
            _persist_failure_state(Path(state_path), config["generation"], binding,
                                   policy_sha256, "apply_failed", require_root)
            raise RuntimeQuarantineError(
                f"quarantine proof final verification failed; deny-only quarantine installed: {exc}"
            ) from exc
        except Exception as exc:
            _invalidate_proof_files(proof_path, staging_path, require_root=require_root)
            _persist_failure_state(Path(state_path), config["generation"], binding,
                                   policy_sha256, "proof_issue_failed", require_root)
            raise RuntimeQuarantineError(f"quarantine proof final verification failed: {exc}") from exc

        _persist_failure_state(Path(state_path), config["generation"], binding,
                               policy_sha256, "quarantined", require_root)
        try:
            proof_sha256 = _publish_staged_proof(staging_path, proof_path, require_root=require_root)
        except Exception as exc:
            _invalidate_proof_files(proof_path, staging_path, require_root=require_root)
            _persist_failure_state(Path(state_path), config["generation"], binding,
                                   policy_sha256, "proof_issue_failed", require_root)
            raise RuntimeQuarantineError(f"quarantine proof could not be atomically published: {exc}") from exc
        return {
            "status": "quarantined",
            "generation": config["generation"],
            "container_id": binding["container_id"],
            "identity_sha256": binding["identity_sha256"],
            "policy_sha256": policy_sha256,
            "nft_readback_sha256": nft_readback_sha256,
            "proof_sha256": proof_sha256,
            "proof_expires_at": proof_result.get("expires_at"),
            "proof_path": str(proof_path),
            "state_path": str(state_path),
        }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("apply",))
    parser.add_argument("--config", type=Path, default=Path("/etc/s5m-agent-quarantine/config.json"))
    parser.add_argument("--state", type=Path, default=Path("/var/lib/s5m-agent-quarantine/state.json"))
    parser.add_argument("--lock", type=Path, default=Path("/run/s5m-agent-quarantine/controller.lock"))
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        print("runtime quarantine controller must run as root", file=sys.stderr)
        return 1
    try:
        result = reconcile_runtime_quarantine(args.config, state_path=args.state, lock_path=args.lock)
    except (RuntimeQuarantineError, IdentityPolicyError, QuarantineTransactionError, OSError, ValueError) as exc:
        print(f"runtime quarantine apply failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
