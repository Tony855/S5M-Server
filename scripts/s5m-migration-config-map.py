#!/usr/bin/env python3
"""Render an isolated Compose .env from Native config.env using an explicit allowlist.

This helper never reads runtime.env, prints secret values, starts services, or
changes deployment mode. It creates a new root-only output file and refuses
to overwrite an existing target.
"""
from __future__ import annotations

import argparse
import os
import re
import shlex
import stat
import sys
import tempfile
from pathlib import Path

ALLOWED_KEYS = (
    "S5M_SERVER_PORT",
    "S5M_SERVER_IMAGE",
    "S5M_ADMIN_USER",
    "S5M_ADMIN_PASSWORD",
    "S5M_JWT_SECRET",
    "S5M_DATABASE_PASSWORD",
    "S5M_DATABASE_ADMIN_PASSWORD",
    "S5M_DATABASE_BOOTSTRAP_PASSWORD",
    "MIHOMO_SECRET",
)
REQUIRED_KEYS = (
    "S5M_ADMIN_USER",
    "S5M_ADMIN_PASSWORD",
    "S5M_JWT_SECRET",
    "S5M_DATABASE_PASSWORD",
    "S5M_DATABASE_ADMIN_PASSWORD",
    "S5M_DATABASE_BOOTSTRAP_PASSWORD",
)


def fail(message: str, code: int = 1) -> None:
    print(f"[FAIL] {message}", file=sys.stderr)
    raise SystemExit(code)


def secure_regular_file(path: Path, label: str) -> os.stat_result:
    # lstat every path component: checking only the final file still permits
    # an attacker-controlled symlinked parent to redirect the protected input.
    for component in (path, *path.parents):
        try:
            component_info = component.lstat()
        except OSError:
            fail(f"{label} path contains a missing or inaccessible component")
        if stat.S_ISLNK(component_info.st_mode):
            fail(f"{label} path contains a symlink component")
        if component != path and not stat.S_ISDIR(component_info.st_mode):
            fail(f"{label} path ancestor is not a directory")
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        fail(f"{label} must be a regular non-symlink file")
    if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600:
        fail(f"{label} must be root:root mode 0600")
    return info


def parse_config(path: Path) -> dict[str, str]:
    secure_regular_file(path, "Native config.env")
    values: dict[str, str] = {}
    try:
        with path.open("r", encoding="utf-8") as stream:
            for number, raw in enumerate(stream, 1):
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, raw_value = line.split("=", 1)
                key = key.strip()
                if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
                    fail(f"invalid configuration key at line {number}")
                if key in values:
                    fail(f"duplicate configuration key at line {number}")
                try:
                    parsed = shlex.split(raw_value.strip(), comments=False, posix=True)
                except ValueError:
                    fail(f"invalid quoted configuration value at line {number}")
                if len(parsed) > 1:
                    fail(f"configuration value at line {number} must be quoted when it contains whitespace")
                value = parsed[0] if parsed else ""
                if "\x00" in value or "\n" in value or "\r" in value:
                    fail(f"configuration value at line {number} contains a forbidden control character")
                values[key] = value
    except (OSError, UnicodeError):
        fail("Native config.env could not be read as UTF-8")
    return values


def validate(values: dict[str, str]) -> dict[str, str]:
    missing = [key for key in REQUIRED_KEYS if not values.get(key) or "REPLACE_WITH" in values[key]]
    if missing:
        fail("required configuration values are missing or placeholders: " + ", ".join(missing))
    if len(values["S5M_ADMIN_PASSWORD"]) < 12:
        fail("administrator password does not meet the minimum length")
    if len(values["S5M_JWT_SECRET"]) < 64:
        fail("JWT secret does not meet the minimum length")
    for key in ("S5M_DATABASE_PASSWORD", "S5M_DATABASE_ADMIN_PASSWORD",
                "S5M_DATABASE_BOOTSTRAP_PASSWORD"):
        if not re.fullmatch(r"[0-9a-fA-F]{64}", values[key]):
            fail(f"{key} must be a 64-character hexadecimal secret")
    db_secrets = {values[key] for key in (
        "S5M_DATABASE_PASSWORD", "S5M_DATABASE_ADMIN_PASSWORD",
        "S5M_DATABASE_BOOTSTRAP_PASSWORD")}
    if len(db_secrets) != 3:
        fail("application, maintenance, and bootstrap database secrets must be distinct")

    port = values.get("S5M_SERVER_PORT", "18086")
    if not port.isdigit() or not 1 <= int(port) <= 65535:
        fail("S5M_SERVER_PORT is invalid")
    image = values.get("S5M_SERVER_IMAGE", "")
    if image and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}", image):
        fail("S5M_SERVER_IMAGE contains unsupported characters")
    mihomo = values.get("MIHOMO_SECRET", "")
    if "REPLACE_WITH" in mihomo:
        mihomo = ""
    if mihomo and len(mihomo) < 32:
        fail("MIHOMO_SECRET does not meet the minimum length")

    result = {key: values.get(key, "") for key in ALLOWED_KEYS}
    result["S5M_SERVER_PORT"] = port
    result["MIHOMO_SECRET"] = mihomo
    return result


def compose_quote(value: str) -> str:
    # Compose single-quoted values are literal; escape backslash and apostrophe.
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def write_new_file(output: Path, payload: str) -> None:
    parent = output.parent
    try:
        parent_info = parent.lstat()
    except OSError:
        fail("output directory does not exist")
    if not stat.S_ISDIR(parent_info.st_mode) or stat.S_ISLNK(parent_info.st_mode):
        fail("output parent must be a real directory")
    # Check every ancestor, not only the final parent component. A symlink in
    # an earlier component could redirect publication outside the protected
    # root-owned directory tree.
    current = parent
    while True:
        try:
            ancestor_info = current.lstat()
        except OSError:
            fail("output path contains an inaccessible directory component")
        if stat.S_ISLNK(ancestor_info.st_mode):
            fail("output path contains a symlink directory component")
        if current == current.parent:
            break
        current = current.parent
    if parent_info.st_uid != 0 or stat.S_IMODE(parent_info.st_mode) != 0o700:
        fail("output parent must be root:root mode 0700")
    if output.exists() or output.is_symlink():
        fail("output file already exists; refusing to overwrite")
    fd, temporary = tempfile.mkstemp(prefix=".compose-env.", dir=parent)
    try:
        os.fchown(fd, 0, 0)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        # Hard-link publication is atomic and cannot replace an existing file.
        os.link(temporary, output, follow_symlinks=False)
        os.unlink(temporary)
        directory_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    info = output.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600:
        fail("created Compose .env has unexpected metadata")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Create a new isolated Compose .env from Native config.env; runtime.env is never read."
    )
    parser.add_argument("--config-file", required=True, type=Path)
    parser.add_argument("--output-file", required=True, type=Path)
    args = parser.parse_args()
    if os.geteuid() != 0:
        fail("run as root to protect migration secrets", 2)
    config = args.config_file.absolute()
    output = args.output_file.absolute()
    if output.name != ".env":
        fail("output filename must be .env")
    if config == output:
        fail("input and output paths must be different")
    values = validate(parse_config(config))
    payload = "".join(f"{key}={compose_quote(values[key])}\n" for key in ALLOWED_KEYS)
    write_new_file(output, payload)
    print("[ OK ] Explicit Native config.env allowlist validated")
    print("[ OK ] Compose .env rendered without reading runtime.env or exposing secret values")
    print("[ OK ] Output is a new root:root mode-0600 file in a root:root mode-0700 directory")
    print("[RESULT] Configuration mapping prepared for isolated review; no service or deployment state changed")


if __name__ == "__main__":
    main()
