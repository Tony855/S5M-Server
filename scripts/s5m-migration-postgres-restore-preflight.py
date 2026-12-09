#!/usr/bin/env python3
"""Read-only PostgreSQL restore target preflight for S5M migration artifacts.

Validates protected backup files, archive readability, target major version,
target superuser capability, database absence, and custom-role name conflicts.
It never creates roles/databases or executes a restore.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path


def fail(message: str, code: int = 1) -> "NoReturn":
    print(f"[FAIL] {message}", file=sys.stderr)
    raise SystemExit(code)


def reject_symlink_components(path: Path) -> None:
    for component in (path, *path.parents):
        try:
            info = component.lstat()
        except FileNotFoundError:
            fail("artifact path contains a missing directory component")
        except OSError:
            fail("artifact path contains an inaccessible directory component")
        if stat.S_ISLNK(info.st_mode):
            fail("artifact path contains a symlink component")
        if component != path and not stat.S_ISDIR(info.st_mode):
            fail("artifact path ancestor is not a directory")


def protected_artifacts(directory: Path, database: str) -> dict:
    if not directory.is_absolute():
        fail("artifact directory must be an absolute path")
    reject_symlink_components(directory)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        fail("artifact directory must be a real root:root mode-0700 directory")
    files = {}
    for name in ("database.dump", "roles.sql", "inventory.json"):
        path = directory / name
        try:
            item = path.lstat()
        except OSError:
            fail(f"required artifact is missing or inaccessible: {name}")
        if not stat.S_ISREG(item.st_mode) or stat.S_ISLNK(item.st_mode):
            fail(f"artifact must be a regular non-symlink file: {name}")
        if item.st_uid != 0 or stat.S_IMODE(item.st_mode) != 0o600 or item.st_size == 0:
            fail(f"artifact must be non-empty root:root mode-0600: {name}")
        files[name] = path
    try:
        inventory = json.loads(files["inventory.json"].read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        fail("PostgreSQL inventory is unreadable or invalid JSON")
    required = {"schema", "server_version_num", "database", "roles"}
    if not isinstance(inventory, dict) or not required.issubset(inventory):
        fail("PostgreSQL inventory is missing required fields")
    if inventory["schema"] != 1 or inventory["database"] != database:
        fail("PostgreSQL inventory schema or database name does not match request")
    if not isinstance(inventory["server_version_num"], int) or inventory["server_version_num"] < 10000:
        fail("PostgreSQL inventory has an invalid source version")
    if not isinstance(inventory["roles"], list):
        fail("PostgreSQL inventory role list is invalid")
    names = []
    for role in inventory["roles"]:
        if not isinstance(role, dict) or not isinstance(role.get("name"), str) or not role["name"]:
            fail("PostgreSQL inventory contains an invalid role entry")
        names.append(role["name"])
    inventory["custom_role_names"] = sorted({n for n in names if n != "postgres" and not n.startswith("pg_")})
    return {"files": files, "inventory": inventory}


def target_inventory(host: str, port: int, user: str) -> dict:
    query = """SELECT json_build_object(
      'server_version_num', current_setting('server_version_num')::integer,
      'is_superuser', COALESCE((SELECT rolsuper FROM pg_roles WHERE rolname = current_user), false),
      'database_exists', EXISTS (SELECT 1 FROM pg_database WHERE datname = :'target_database'),
      'roles', (SELECT COALESCE(json_agg(rolname), '[]'::json) FROM pg_roles
                WHERE rolname <> 'postgres' AND rolname NOT LIKE 'pg\\_%' ESCAPE '\\')
    )::text;"""
    # Pass the database name as a psql variable, not by interpolating SQL.
    database = os.environ["S5M_PREFLIGHT_DATABASE"]
    try:
        result = subprocess.run(
            ["psql", "--no-password", "-w", "-X", "-v", "ON_ERROR_STOP=1",
             "-v", f"target_database={database}", "-A", "-t",
             "-h", host, "-p", str(port), "-U", user, "-d", "postgres", "-c", query],
            check=True, capture_output=True, text=True, timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        fail("cannot query PostgreSQL restore target; credentials or connectivity may be invalid")
    try:
        value = json.loads(result.stdout.strip())
    except json.JSONDecodeError:
        fail("PostgreSQL target returned an invalid inventory response")
    if not isinstance(value, dict) or not {"server_version_num", "is_superuser", "database_exists", "roles"}.issubset(value):
        fail("PostgreSQL target inventory is incomplete")
    if not isinstance(value["server_version_num"], int) or not isinstance(value["roles"], list):
        fail("PostgreSQL target inventory has invalid field types")
    if not all(isinstance(role, str) for role in value["roles"]):
        fail("PostgreSQL target role inventory is invalid")
    return value


def main() -> None:
    if os.geteuid() != 0:
        fail("run as root to inspect protected migration artifacts", 2)
    parser = argparse.ArgumentParser(description="Read-only PostgreSQL restore target preflight.")
    parser.add_argument("--artifact-dir", required=True, type=Path)
    parser.add_argument("--database", required=True)
    parser.add_argument("--host", default=os.environ.get("PGHOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("PGPORT", "5432")))
    parser.add_argument("--user", default=os.environ.get("PGUSER", "postgres"))
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_$-]{0,62}", args.database):
        fail("database must be a plain PostgreSQL identifier", 2)
    if not args.host or any(c in args.host for c in "\r\n"):
        fail("PostgreSQL host is invalid", 2)
    if not 1 <= args.port <= 65535:
        fail("PostgreSQL port is invalid", 2)
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,62}", args.user):
        fail("PostgreSQL user is invalid", 2)
    passfile = os.environ.get("PGPASSFILE")
    if passfile:
        path = Path(passfile)
        try:
            info = path.lstat()
        except OSError:
            fail("PGPASSFILE is missing or inaccessible")
        if not path.is_absolute() or stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            fail("PGPASSFILE must be an absolute regular non-symlink file")
        if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600:
            fail("PGPASSFILE must be root:root mode 0600")
    artifacts = protected_artifacts(args.artifact_dir.absolute(), args.database)
    try:
        subprocess.run(["pg_restore", "--list", str(artifacts["files"]["database.dump"])],
                       check=True, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        fail("PostgreSQL custom archive failed pg_restore catalog validation")
    os.environ["S5M_PREFLIGHT_DATABASE"] = args.database
    target = target_inventory(args.host, args.port, args.user)
    source_major = artifacts["inventory"]["server_version_num"] // 10000
    target_major = target["server_version_num"] // 10000
    if source_major != target_major:
        fail(f"PostgreSQL major version mismatch (source {source_major}, target {target_major})")
    if target["is_superuser"] is not True:
        fail("target connection role must be a PostgreSQL superuser for owner/ACL-preserving restore")
    if target["database_exists"] is not False:
        fail("target database already exists; refusing restore into non-empty or unknown state")
    conflicts = sorted(set(artifacts["inventory"]["custom_role_names"]) & set(target["roles"]))
    if conflicts:
        fail("target contains conflicting custom role names: " + ", ".join(conflicts))
    print("[ OK ] Protected PostgreSQL archive, role export, and inventory verified")
    print(f"[ OK ] PostgreSQL major version matches ({source_major})")
    print("[ OK ] Target connection is superuser; target database is absent")
    print("[ OK ] No custom-role name conflicts detected")
    print("[RESULT] Read-only restore preflight passed. No roles, databases, or data were changed.")


if __name__ == "__main__":
    main()
