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
    if value["status"] not in ("quarantined", "identity_changed_deny_only", "apply_failed"):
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
    inspector: Callable[[str], ContainerIdentity] = inspect_container_identity,
    apply_policy: Callable = apply_quarantine_policy,
    apply_deny_only: Callable = apply_deny_only_quarantine,
    require_root: bool = True,
) -> dict:
    """Install quarantine, rechecking exact Docker identity around nft commit.

    This command never releases quarantine. A changed identity during apply
    triggers a deny-only policy for the union of both observed address sets.
    Missing evidence, stale generations, nft failures or persistence failures
    return non-zero; callers must keep readiness blocked.
    """
    with _controller_lock(lock_path, require_root=require_root):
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
                and previous["status"] in ("quarantined", "apply_failed")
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

        _persist_failure_state(Path(state_path), config["generation"], binding,
                               policy_sha256, "quarantined", require_root)
        return {
            "status": "quarantined",
            "generation": config["generation"],
            "container_id": binding["container_id"],
            "identity_sha256": binding["identity_sha256"],
            "policy_sha256": policy_sha256,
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
