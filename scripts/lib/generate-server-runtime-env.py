#!/usr/bin/env python3
"""Atomically render the native systemd runtime environment from config.env."""
import os
import re
import shlex
import stat
import sys
import tempfile
import urllib.parse

if len(sys.argv) != 4:
    raise SystemExit("usage: generate-server-runtime-env.py CONFIG_ENV RUNTIME_ENV BACKUP_DIR")

source, destination, backup_dir = map(os.path.abspath, sys.argv[1:])
for path, label in ((source, "configuration"), (destination, "runtime environment")):
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        if label == "configuration":
            raise SystemExit("configuration file does not exist")
        continue
    if not stat.S_ISREG(info.st_mode):
        raise SystemExit(f"{label} file must be a regular file, not a symlink")
    if label == "configuration" and info.st_uid not in (0, os.geteuid()):
        raise SystemExit("configuration file must be owned by root or the invoking installer user")
    if label == "runtime environment" and os.geteuid() == 0 and info.st_uid != 0:
        raise SystemExit("existing runtime environment must be owned by root")

parent = os.path.dirname(destination)
parent_info = os.lstat(parent)
if not stat.S_ISDIR(parent_info.st_mode):
    raise SystemExit("runtime environment parent must be a real directory")

values = {}
with open(source, encoding="utf-8") as stream:
    for number, raw in enumerate(stream, 1):
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip()
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            raise SystemExit(f"invalid configuration key on line {number}")
        if key in values:
            raise SystemExit(f"duplicate configuration key {key} on line {number}")
        try:
            parsed = shlex.split(value, comments=False, posix=True)
        except ValueError as exc:
            raise SystemExit(f"invalid quoted configuration value for {key} on line {number}: {exc}") from exc
        if len(parsed) > 1:
            raise SystemExit(f"configuration value for {key} on line {number} must be quoted when it contains whitespace")
        values[key] = parsed[0] if parsed else ""

required = ("S5M_ADMIN_USER", "S5M_ADMIN_PASSWORD", "S5M_JWT_SECRET",
            "S5M_DATABASE_PASSWORD", "S5M_DATABASE_ADMIN_PASSWORD")
for key in required:
    if not values.get(key) or "REPLACE_WITH" in values[key]:
        raise SystemExit(f"{key} is unset or still a placeholder")
if len(values["S5M_ADMIN_PASSWORD"]) < 12 or len(values["S5M_JWT_SECRET"]) < 64:
    raise SystemExit("administrator password must be at least 12 characters and JWT secret at least 64 characters")
for key in required[3:]:
    if not re.fullmatch(r"[0-9a-fA-F]{64}", values[key]):
        raise SystemExit(f"{key} must be 64 hexadecimal characters")
if values[required[3]] == values[required[4]]:
    raise SystemExit("application and maintenance database passwords must differ")

mihomo_secret = values.get("MIHOMO_SECRET", "")
if "REPLACE_WITH" in mihomo_secret:
    mihomo_secret = ""
if mihomo_secret and len(mihomo_secret) < 32:
    raise SystemExit("MIHOMO_SECRET must be at least 32 characters when set")

port = values.get("S5M_SERVER_PORT", "18086")
if not port.isdigit() or not 1 <= int(port) <= 65535:
    raise SystemExit("S5M_SERVER_PORT is invalid")

quote = lambda value: urllib.parse.quote(value, safe="")
app_url = ("postgres://s5m_agent_smartdns_app:" + quote(values["S5M_DATABASE_PASSWORD"])
           + "@127.0.0.1:5432/s5m_agent_smartdns?sslmode=disable")
maintenance_url = ("postgres://s5m_agent_smartdns_maintenance:"
                   + quote(values["S5M_DATABASE_ADMIN_PASSWORD"])
                   + "@127.0.0.1:5432/postgres?sslmode=disable")
runtime = {
    "S5M_ADDR": "127.0.0.1:" + port,
    "S5M_DATABASE_URL": app_url,
    "S5M_DATABASE_ADMIN_URL": maintenance_url,
    "S5M_BACKUP": backup_dir + "/database",
    "S5M_ADMIN_USER": values["S5M_ADMIN_USER"],
    "S5M_ADMIN_PASSWORD": values["S5M_ADMIN_PASSWORD"],
    "S5M_JWT_SECRET": values["S5M_JWT_SECRET"],
    "MIHOMO_SECRET": mihomo_secret,
}

lines = []
for key, value in runtime.items():
    if "\n" in value or "\r" in value:
        raise SystemExit(f"{key} contains a newline")
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    lines.append(f'{key}="{escaped}"\n')
payload = "".join(lines)

# Database credentials are coupled to PostgreSQL role state. Never silently
# rotate them by replacing the systemd DSN; require an explicit credential
# rotation procedure instead. Other runtime settings remain safely refreshable.
if os.path.exists(destination):
    previous = {}
    with open(destination, encoding="utf-8") as stream:
        for raw in stream:
            line = raw.rstrip("\n")
            if "=" in line:
                key, value = line.split("=", 1)
                previous[key] = value
    expected = {line.split("=", 1)[0]: line.split("=", 1)[1].rstrip("\n") for line in lines}
    for key in ("S5M_DATABASE_URL", "S5M_DATABASE_ADMIN_URL"):
        if previous.get(key) != expected.get(key):
            raise SystemExit("database credentials changed in config.env; explicit PostgreSQL credential rotation is required")

fd, temporary = tempfile.mkstemp(prefix=".runtime.env.", dir=parent)
try:
    if os.geteuid() == 0:
        os.fchown(fd, 0, 0)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, destination)
    if os.geteuid() == 0:
        os.chown(destination, 0, 0)
    os.chmod(destination, 0o600)
    directory_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
finally:
    if os.path.exists(temporary):
        os.unlink(temporary)
