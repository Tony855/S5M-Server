#!/usr/bin/env python3
"""Compare sanitized PostgreSQL source/target inventories before cutover.

This proves structural metadata parity only. It does NOT prove row-level data
consistency, quiesce writes, perform replication catch-up, or authorize cutover.
"""
from __future__ import annotations
import argparse
import json
import os
import stat
import sys
from pathlib import Path

def fail(message: str, code: int = 1) -> "NoReturn":
    print(f"[FAIL] {message}", file=sys.stderr)
    raise SystemExit(code)

def load_inventory(path: Path, label: str) -> dict:
    if not path.is_absolute():
        fail(f"{label} inventory path must be absolute", 2)
    for component in (path, *path.parents):
        try:
            info = component.lstat()
        except OSError:
            fail(f"{label} inventory path has a missing or inaccessible component")
        if stat.S_ISLNK(info.st_mode):
            fail(f"{label} inventory path contains a symlink component")
        if component != path and not stat.S_ISDIR(info.st_mode):
            fail(f"{label} inventory path ancestor is not a directory")
    try:
        info = path.lstat()
    except OSError:
        fail(f"{label} inventory is missing or inaccessible")
    if not stat.S_ISREG(info.st_mode):
        fail(f"{label} inventory must be a regular non-symlink file")
    if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size == 0:
        fail(f"{label} inventory must be non-empty root:root mode 0600")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        fail(f"{label} inventory is unreadable or invalid JSON")
    required = {"schema", "captured_at_utc", "server_version_num", "database",
                "database_owner", "encoding", "collation", "ctype", "extensions", "roles"}
    if not isinstance(value, dict) or not required.issubset(value):
        fail(f"{label} inventory is missing required fields")
    if value["schema"] != 1:
        fail(f"{label} inventory schema is unsupported")
    if not isinstance(value["server_version_num"], int) or value["server_version_num"] < 10000:
        fail(f"{label} PostgreSQL version is invalid")
    for key in ("database", "database_owner", "encoding", "collation", "ctype"):
        if not isinstance(value[key], str) or not value[key]:
            fail(f"{label} inventory field {key} is invalid")
    if not isinstance(value["extensions"], list) or not isinstance(value["roles"], list):
        fail(f"{label} extension or role inventory is invalid")
    for ext in value["extensions"]:
        if not isinstance(ext, dict) or not isinstance(ext.get("name"), str) or not isinstance(ext.get("version"), str):
            fail(f"{label} inventory contains an invalid extension entry")
    role_keys = {"name", "can_login", "superuser", "create_db", "create_role",
                 "replication", "bypass_rls"}
    for role in value["roles"]:
        if not isinstance(role, dict) or not role_keys.issubset(role):
            fail(f"{label} inventory contains an invalid role entry")
        if not isinstance(role["name"], str) or not role["name"]:
            fail(f"{label} inventory contains an invalid role name")
        if any(not isinstance(role[k], bool) for k in role_keys - {"name"}):
            fail(f"{label} inventory contains invalid role attributes")
    if len({x["name"] for x in value["extensions"]}) != len(value["extensions"]):
        fail(f"{label} inventory contains duplicate extensions")
    if len({x["name"] for x in value["roles"]}) != len(value["roles"]):
        fail(f"{label} inventory contains duplicate roles")
    return value

def normalized(value: dict) -> dict:
    return {
        "server_major": value["server_version_num"] // 10000,
        "database": value["database"],
        "database_owner": value["database_owner"],
        "encoding": value["encoding"],
        "collation": value["collation"],
        "ctype": value["ctype"],
        "extensions": sorted((x["name"], x["version"]) for x in value["extensions"]),
        "roles": sorted(tuple([x["name"]] + [x[k] for k in
            ("can_login", "superuser", "create_db", "create_role", "replication", "bypass_rls")])
            for x in value["roles"]),
    }

def main() -> None:
    if os.geteuid() != 0:
        fail("run as root to verify protected migration inventories", 2)
    parser = argparse.ArgumentParser(description="Read-only PostgreSQL inventory parity check.")
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--target", required=True, type=Path)
    args = parser.parse_args()
    source = normalized(load_inventory(args.source, "source"))
    target = normalized(load_inventory(args.target, "target"))
    differences = [key for key in source if source[key] != target[key]]
    if differences:
        print("[FAIL] PostgreSQL structural inventory mismatch: " + ", ".join(differences), file=sys.stderr)
        print("[RESULT] Do not cut over. This check is read-only.", file=sys.stderr)
        raise SystemExit(1)
    print("[ OK ] PostgreSQL major version, database identity/owner, encoding and locale match")
    print("[ OK ] Installed extension names and versions match")
    print("[ OK ] Role names and privilege attributes match")
    print("[RESULT] Structural inventory parity passed. This is NOT row-level data consistency proof and does NOT authorize cutover.")

if __name__ == "__main__":
    main()
