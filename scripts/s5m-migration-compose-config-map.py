#!/usr/bin/env python3
"""Render a new Native config.env from the migration Compose .env allowlist.

This helper is deliberately limited to the portable shared runtime keys. It
never reads runtime.env, invokes Docker/systemd, prints secrets, or overwrites
an existing Native configuration file.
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
    "S5M_SERVER_PORT", "S5M_SERVER_IMAGE", "S5M_ADMIN_USER",
    "S5M_ADMIN_PASSWORD", "S5M_JWT_SECRET", "S5M_DATABASE_PASSWORD",
    "S5M_DATABASE_ADMIN_PASSWORD", "S5M_DATABASE_BOOTSTRAP_PASSWORD",
    "MIHOMO_SECRET",
)
REQUIRED_KEYS = (
    "S5M_ADMIN_USER", "S5M_ADMIN_PASSWORD", "S5M_JWT_SECRET",
    "S5M_DATABASE_PASSWORD", "S5M_DATABASE_ADMIN_PASSWORD",
    "S5M_DATABASE_BOOTSTRAP_PASSWORD",
)


def fail(message: str, code: int = 1) -> None:
    print(f"[FAIL] {message}", file=sys.stderr)
    raise SystemExit(code)


def secure_input(path: Path) -> None:
    for component in (path, *path.parents):
        try:
            info = component.lstat()
        except OSError:
            fail("Compose .env path contains a missing or inaccessible component")
        if stat.S_ISLNK(info.st_mode):
            fail("Compose .env path contains a symlink component")
        if component != path and not stat.S_ISDIR(info.st_mode):
            fail("Compose .env path ancestor is not a directory")
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600:
        fail("Compose .env must be a regular root:root mode-0600 file")


def decode_compose_literal(raw: str, number: int) -> str:
    value = raw.strip()
    if not (len(value) >= 2 and value[0] == "'" and value[-1] == "'"):
        fail(f"Compose .env value at line {number} must use the migration helper's single-quoted literal format")
    inner = value[1:-1]
    output = []
    index = 0
    while index < len(inner):
        char = inner[index]
        if char == "\\":
            if index + 1 >= len(inner):
                fail(f"invalid trailing escape in Compose .env line {number}")
            following = inner[index + 1]
            if following not in ("\\", "'"):
                fail(f"unsupported escape in Compose .env line {number}")
            output.append(following)
            index += 2
            continue
        if char in "\x00\r\n":
            fail(f"Compose .env value at line {number} contains a forbidden control character")
        output.append(char)
        index += 1
    return "".join(output)


def parse_compose(path: Path) -> dict[str, str]:
    secure_input(path)
    values: dict[str, str] = {}
    try:
        with path.open("r", encoding="utf-8") as stream:
            for number, raw in enumerate(stream, 1):
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if "=" not in line:
                    fail(f"invalid Compose .env entry at line {number}")
                key, value = line.split("=", 1)
                key = key.strip()
                if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
                    fail(f"invalid configuration key at line {number}")
                if key not in ALLOWED_KEYS:
                    fail(f"unsupported Compose .env key at line {number}: {key}")
                if key in values:
                    fail(f"duplicate Compose .env key at line {number}: {key}")
                values[key] = decode_compose_literal(value, number)
    except (OSError, UnicodeError):
        fail("Compose .env could not be read as UTF-8")
    return values


def validate(values: dict[str, str]) -> dict[str, str]:
    missing = [key for key in REQUIRED_KEYS if not values.get(key) or "REPLACE_WITH" in values[key]]
    if missing:
        fail("required configuration values are missing or placeholders: " + ", ".join(missing))
    if len(values["S5M_ADMIN_PASSWORD"]) < 12:
        fail("administrator password does not meet the minimum length")
    if len(values["S5M_JWT_SECRET"]) < 64:
        fail("JWT secret does not meet the minimum length")
    db_keys = ("S5M_DATABASE_PASSWORD", "S5M_DATABASE_ADMIN_PASSWORD", "S5M_DATABASE_BOOTSTRAP_PASSWORD")
    for key in db_keys:
        if not re.fullmatch(r"[0-9a-fA-F]{64}", values[key]):
            fail(f"{key} must be a 64-character hexadecimal secret")
    if len({values[key] for key in db_keys}) != 3:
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


def write_new_file(output: Path, payload: str) -> None:
    parent = output.parent
    current = parent
    while True:
        try:
            info = current.lstat()
        except OSError:
            fail("Native output path contains an inaccessible directory component")
        if stat.S_ISLNK(info.st_mode):
            fail("Native output path contains a symlink component")
        if current != parent and not stat.S_ISDIR(info.st_mode):
            fail("Native output path ancestor is not a directory")
        if current == current.parent:
            break
        current = current.parent
    info = parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        fail("Native output parent must be a real root:root mode-0700 directory")
    if output.exists() or output.is_symlink():
        fail("Native config.env already exists; refusing to overwrite")
    fd, temporary = tempfile.mkstemp(prefix=".native-config.", dir=parent)
    try:
        os.fchown(fd, 0, 0)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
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
    result = output.lstat()
    if not stat.S_ISREG(result.st_mode) or result.st_uid != 0 or stat.S_IMODE(result.st_mode) != 0o600:
        fail("created Native config.env has unexpected metadata")


def main() -> None:
    parser = argparse.ArgumentParser(description="Create a new Native config.env from the migration Compose .env allowlist.")
    parser.add_argument("--compose-env", required=True, type=Path)
    parser.add_argument("--output-file", required=True, type=Path)
    args = parser.parse_args()
    if os.geteuid() != 0:
        fail("run as root to protect migration secrets", 2)
    source = args.compose_env.absolute()
    output = args.output_file.absolute()
    if output.name != "config.env" or source == output:
        fail("output filename must be config.env and input/output paths must differ")
    values = validate(parse_compose(source))
    payload = "".join(f"{key}={shlex.quote(values[key])}\n" for key in ALLOWED_KEYS)
    write_new_file(output, payload)
    print("[ OK ] Explicit Compose migration allowlist validated")
    print("[ OK ] Native config.env rendered without reading runtime.env or exposing secret values")
    print("[ OK ] Output is a new root:root mode-0600 file in a root:root mode-0700 directory")
    print("[RESULT] Native configuration prepared for isolated review; no service or deployment state changed")


if __name__ == "__main__":
    main()
