#!/usr/bin/env python3
"""Resolve and hash the exact Mihomo config mounted into a Docker Agent.

This is a host-side provenance primitive. It does not prove that Mihomo has
successfully parsed or loaded the bytes; runtime API/readback remains a
separate attestation claim.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable


class RuntimeConfigError(ValueError):
    pass


MAX_CONFIG_BYTES = 16 * 1024 * 1024
_CONTAINER_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


@dataclass(frozen=True)
class ActiveRuntimeConfig:
    container_id: str
    container_name: str
    container_path: str
    host_path: str
    mount_type: str
    size_bytes: int
    sha256: str

    def as_dict(self) -> dict:
        return {
            "container_id": self.container_id,
            "container_name": self.container_name,
            "container_path": self.container_path,
            "host_path": self.host_path,
            "mount_type": self.mount_type,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
        }


def _safe_absolute_path(value: str, label: str) -> Path:
    if not isinstance(value, str) or not value.startswith("/") or "\x00" in value:
        raise RuntimeConfigError(f"{label} must be an absolute path")
    path = Path(value)
    if str(path) != value or any(part in (".", "..") for part in path.parts):
        raise RuntimeConfigError(f"{label} must be canonical and contain no dot segments")
    return path


def _read_protected_file(path: Path, *, max_bytes: int, require_root: bool = True) -> tuple[bytes, os.stat_result]:
    # Reject symlinks in every path component, not only the final file.
    current = Path("/")
    for part in path.parts[1:-1]:
        current = current / part
        try:
            st = current.lstat()
        except OSError as exc:
            raise RuntimeConfigError(f"runtime config parent is unavailable: {current}") from exc
        if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
            raise RuntimeConfigError(f"runtime config parent is not a real directory: {current}")
        if require_root and (st.st_uid != 0 or st.st_mode & 0o022):
            raise RuntimeConfigError(f"runtime config parent must be root-owned and not group/world writable: {current}")

    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise RuntimeConfigError("active Mihomo config cannot be opened safely") from exc
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or (require_root and before.st_uid != 0) or before.st_mode & 0o022:
            raise RuntimeConfigError("active Mihomo config must be a root-owned regular file and not group/world writable")
        if before.st_size <= 0 or before.st_size > max_bytes:
            raise RuntimeConfigError("active Mihomo config is empty or exceeds the size limit")
        chunks = []
        remaining = max_bytes + 1
        while remaining:
            chunk = os.read(fd, min(1024 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        after = os.fstat(fd)
        if len(raw) > max_bytes or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) or len(raw) != after.st_size:
            raise RuntimeConfigError("active Mihomo config changed while being read")
        try:
            current_path = path.lstat()
        except OSError as exc:
            raise RuntimeConfigError("active Mihomo config path changed while being read") from exc
        if stat.S_ISLNK(current_path.st_mode) or (current_path.st_dev, current_path.st_ino) != (after.st_dev, after.st_ino):
            raise RuntimeConfigError("active Mihomo config path was replaced while being read")
        return raw, after
    finally:
        os.close(fd)


def inspect_active_runtime_config(
    container_name: str,
    runner: Callable = subprocess.run,
    *,
    max_bytes: int = MAX_CONFIG_BYTES,
    require_root: bool = True,
) -> ActiveRuntimeConfig:
    """Hash the host file backing the exact config.yaml used by Mihomo.

    Docker inspect is authoritative for container env and mount source. Exactly
    one mount must cover MIHOMO_HOME, and the active config path is
    MIHOMO_HOME/config.yaml (never controller-config.yaml).
    """
    if not isinstance(container_name, str) or not _CONTAINER_NAME.fullmatch(container_name):
        raise RuntimeConfigError("invalid Agent container name")
    proc = runner(["docker", "inspect", container_name], text=True, capture_output=True)
    if proc.returncode:
        raise RuntimeConfigError(f"docker inspect failed: {proc.stderr.strip()}")
    try:
        records = json.loads(proc.stdout)
        if not isinstance(records, list) or len(records) != 1:
            raise ValueError("expected one container")
        item = records[0]
        container_id = item["Id"]
        actual_name = item["Name"]
        env = item["Config"]["Env"]
        mounts = item["Mounts"]
        state = item["State"]
    except (ValueError, KeyError, TypeError, IndexError) as exc:
        raise RuntimeConfigError("docker inspect omitted runtime config provenance fields") from exc

    if not isinstance(container_id, str) or not re.fullmatch(r"[0-9a-f]{64}", container_id):
        raise RuntimeConfigError("Docker returned an invalid container ID")
    if not isinstance(actual_name, str) or actual_name.lstrip("/") != container_name:
        raise RuntimeConfigError("Docker container name does not match requested Agent")
    if not isinstance(env, list) or not isinstance(mounts, list):
        raise RuntimeConfigError("Docker runtime environment or mount inventory is malformed")
    if not isinstance(state, dict) or not isinstance(state.get("Running"), bool):
        raise RuntimeConfigError("Docker container runtime state is missing or malformed")
    if state["Running"] is not True:
        raise RuntimeConfigError("Agent container is not running; active runtime config cannot be attested")

    home_values = []
    for entry in env:
        if not isinstance(entry, str) or "=" not in entry:
            raise RuntimeConfigError("Docker container environment entry is malformed")
        key, value = entry.split("=", 1)
        if key == "MIHOMO_HOME":
            home_values.append(value)
    if len(home_values) > 1:
        raise RuntimeConfigError("container has duplicate MIHOMO_HOME environment entries")
    container_home = _safe_absolute_path(home_values[0] if home_values else "/data", "MIHOMO_HOME")
    if str(container_home) == "/":
        raise RuntimeConfigError("MIHOMO_HOME cannot be the container root")
    container_config = container_home / "config.yaml"

    matching = []
    for mount in mounts:
        if not isinstance(mount, dict):
            raise RuntimeConfigError("Docker mount inventory is malformed")
        destination = mount.get("Destination")
        if destination == str(container_home):
            matching.append(mount)
        elif isinstance(destination, str) and (str(container_home).startswith(destination.rstrip("/") + "/") or destination.startswith(str(container_home).rstrip("/") + "/")):
            raise RuntimeConfigError("overlapping Docker mount makes MIHOMO_HOME provenance ambiguous")
    if len(matching) != 1:
        raise RuntimeConfigError("exactly one Docker mount must target MIHOMO_HOME")
    mount = matching[0]
    mount_type = mount.get("Type")
    source = mount.get("Source")
    if mount_type not in ("bind", "volume") or mount.get("RW") is not True:
        raise RuntimeConfigError("MIHOMO_HOME must use one writable bind or named-volume mount")
    host_home = _safe_absolute_path(source, "Docker mount source")
    host_config = host_home / "config.yaml"
    raw, _st = _read_protected_file(host_config, max_bytes=max_bytes, require_root=require_root)
    return ActiveRuntimeConfig(
        container_id=container_id,
        container_name=container_name,
        container_path=str(container_config),
        host_path=str(host_config),
        mount_type=mount_type,
        size_bytes=len(raw),
        sha256=hashlib.sha256(raw).hexdigest(),
    )
