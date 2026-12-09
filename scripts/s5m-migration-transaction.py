#!/usr/bin/env python3
"""Fail-closed local transaction ledger for planned Native/Compose migrations.

This tool only records migration intent and state. It never stops services,
changes deployment markers, reads secrets, or migrates database/config data.
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import stat
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_STATE_DIR = Path("/var/lib/s5m-server/migrations")
TERMINAL = {"accepted", "rolled_back", "aborted"}
TRANSITIONS = {
    "created": {"inventoried", "aborted"},
    "inventoried": {"backup_verified", "aborted"},
    "backup_verified": {"target_prepared", "aborted"},
    "target_prepared": {"restored", "aborted"},
    "restored": {"validated", "aborted"},
    "validated": {"source_frozen", "aborted"},
    "source_frozen": {"cutover_pending", "rollback_required", "manual_recovery"},
    "cutover_pending": {"target_active", "rollback_required", "manual_recovery"},
    "target_active": {"accepted", "rollback_required", "manual_recovery"},
    "rollback_required": {"rolled_back", "manual_recovery"},
    "accepted": set(),
    "rolled_back": set(),
    "aborted": set(),
    "manual_recovery": set(),
}
DIRECTIONS = {"native-to-compose", "compose-to-native"}


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def fail(message: str, code: int = 1) -> "NoReturn":
    print(f"[FAIL] {message}", file=sys.stderr)
    raise SystemExit(code)


def secure_state_dir() -> Path:
    raw = os.environ.get("S5M_MIGRATION_STATE_DIR")
    path = Path(raw) if raw else DEFAULT_STATE_DIR
    if not path.is_absolute():
        fail("state directory must be an absolute path", 2)
    # Refuse symlinks in every existing path component before mkdir(parents=True)
    # can follow one and create privileged transaction state elsewhere.
    for component in (path, *path.parents):
        try:
            component_info = component.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            fail(f"cannot inspect state path component ({exc.__class__.__name__})")
        if stat.S_ISLNK(component_info.st_mode):
            fail("state path contains a symlink directory component")
        if component != path and not stat.S_ISDIR(component_info.st_mode):
            fail("state path ancestor is not a directory")
    try:
        try:
            existing = path.lstat()
        except FileNotFoundError:
            existing = None
        if existing is not None and not stat.S_ISDIR(existing.st_mode):
            fail("state directory must be a real directory, not a symlink or special file")
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        st = path.lstat()
    except OSError as exc:
        fail(f"cannot prepare state directory ({exc.__class__.__name__})")
    if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
        fail("state path is not a real directory")
    if st.st_uid != 0 or stat.S_IMODE(st.st_mode) != 0o700:
        fail("state directory must be root-owned mode 0700")
    return path


def atomic_write(path: Path, payload: bytes) -> None:
    fd, tmp_name = tempfile.mkstemp(prefix=".state-", dir=path.parent)
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        dir_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass


def load_state(path: Path) -> dict:
    try:
        st = path.lstat()
    except FileNotFoundError:
        fail("transaction does not exist")
    if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
        fail("transaction state must be a regular file")
    if st.st_uid != 0 or stat.S_IMODE(st.st_mode) != 0o600:
        fail("transaction state must be root-owned mode 0600")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or opened.st_uid != 0 or stat.S_IMODE(opened.st_mode) != 0o600:
            os.close(fd)
            fail("transaction state changed during open or has insecure metadata")
        with os.fdopen(fd, "r", encoding="utf-8") as stream:
            value = json.load(stream)
    except (OSError, UnicodeError, json.JSONDecodeError):
        fail("transaction state is unreadable or corrupt")
    if not isinstance(value, dict) or value.get("schema") != 1:
        fail("unknown transaction state schema")
    if value.get("state") not in TRANSITIONS or value.get("direction") not in DIRECTIONS:
        fail("transaction state contains unsupported values")
    try:
        canonical_id = str(uuid.UUID(str(value.get("id"))))
    except (ValueError, AttributeError, TypeError):
        fail("transaction identity is not a valid UUID")
    if canonical_id != value.get("id") or path.name != f"{canonical_id}.json":
        fail("transaction identity does not match its filename")
    return value


def locked(directory: Path):
    lock_path = directory / ".lock"
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(lock_path, flags, 0o600)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or stat.S_IMODE(st.st_mode) != 0o600:
            fail("lock file must be root-owned mode 0600")
        fcntl.flock(fd, fcntl.LOCK_EX)
        return fd
    except OSError as exc:
        fail(f"cannot acquire transaction lock ({exc.__class__.__name__})")


def emit(value: dict) -> None:
    print(json.dumps(value, sort_keys=True))


def command_init(args: argparse.Namespace, directory: Path) -> None:
    if args.direction not in DIRECTIONS:
        fail("unsupported migration direction", 2)
    for candidate in directory.glob("*.json"):
        current = load_state(candidate)
        if current["state"] not in TERMINAL:
            fail("an unfinished migration transaction already exists")
    transaction_id = str(uuid.uuid4())
    value = {
        "schema": 1,
        "id": transaction_id,
        "direction": args.direction,
        "state": "created",
        "created_at": now(),
        "updated_at": now(),
    }
    atomic_write(directory / f"{transaction_id}.json",
                 (json.dumps(value, sort_keys=True, indent=2) + "\n").encode())
    emit(value)


def command_status(args: argparse.Namespace, directory: Path) -> None:
    if args.id:
        try:
            transaction_id = str(uuid.UUID(args.id))
        except ValueError:
            fail("--id must be a canonical transaction UUID", 2)
        if transaction_id != args.id:
            fail("--id must be a canonical transaction UUID", 2)
        emit(load_state(directory / f"{transaction_id}.json"))
        return
    states = [load_state(path) for path in sorted(directory.glob("*.json"))]
    emit({"transactions": states})


def command_advance(args: argparse.Namespace, directory: Path) -> None:
    if not args.id:
        fail("--id is required for advance", 2)
    try:
        transaction_id = str(uuid.UUID(args.id))
    except ValueError:
        fail("--id must be a canonical transaction UUID", 2)
    if transaction_id != args.id:
        fail("--id must be a canonical transaction UUID", 2)
    path = directory / f"{transaction_id}.json"
    value = load_state(path)
    current = value["state"]
    if args.to not in TRANSITIONS[current]:
        fail(f"illegal transition: {current} -> {args.to}")
    value["state"] = args.to
    value["updated_at"] = now()
    atomic_write(path, (json.dumps(value, sort_keys=True, indent=2) + "\n").encode())
    emit(value)


def main() -> None:
    if os.geteuid() != 0:
        fail("run as root; transaction metadata is privileged", 2)
    parser = argparse.ArgumentParser(
        description="Manage fail-closed Native/Compose migration transaction metadata only."
    )
    sub = parser.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init", help="create a new transaction record")
    init.add_argument("--direction", required=True)
    status = sub.add_parser("status", help="show transaction metadata")
    status.add_argument("--id")
    advance = sub.add_parser("advance", help="advance one permitted state")
    advance.add_argument("--id", required=True)
    advance.add_argument("--to", required=True)
    args = parser.parse_args()

    directory = secure_state_dir()
    lock_fd = locked(directory)
    try:
        if args.command == "init":
            command_init(args, directory)
        elif args.command == "status":
            command_status(args, directory)
        elif args.command == "advance":
            command_advance(args, directory)
    finally:
        os.close(lock_fd)


if __name__ == "__main__":
    main()
