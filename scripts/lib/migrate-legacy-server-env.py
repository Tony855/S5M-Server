#!/usr/bin/env python3
"""Convert the previous systemd EnvironmentFile into the new operator config."""
import os
import re
import shlex
import stat
import sys
import tempfile
from urllib.parse import unquote, urlsplit

if len(sys.argv) != 3:
    raise SystemExit("usage: migrate-legacy-server-env.py OLD_ENV NEW_CONFIG")
source, destination = map(os.path.abspath, sys.argv[1:])
st = os.lstat(source)
if not stat.S_ISREG(st.st_mode):
    raise SystemExit("legacy environment file must be a regular file")
if st.st_uid not in (0, os.geteuid()):
    raise SystemExit("legacy environment file must be owned by root or the invoking installer user")
if os.path.lexists(destination):
    raise SystemExit("destination config already exists; refusing to overwrite")

values = {}
with open(source, encoding="utf-8") as stream:
    for number, raw in enumerate(stream, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise SystemExit(f"invalid legacy environment line {number}")
        key, raw_value = line.split("=", 1)
        key = key.strip()
        if not re.fullmatch(r"[A-Z][A-Z0-9_]*", key):
            raise SystemExit(f"invalid legacy environment key on line {number}")
        try:
            parsed = shlex.split(raw_value, posix=True)
        except ValueError as exc:
            raise SystemExit(f"invalid legacy value for {key}: {exc}")
        if len(parsed) != 1:
            raise SystemExit(f"invalid legacy value for {key}")
        values[key] = parsed[0]

required = ("S5M_ADMIN_USER", "S5M_ADMIN_PASSWORD", "S5M_JWT_SECRET",
            "S5M_DATABASE_URL", "S5M_DATABASE_ADMIN_URL")
missing = [key for key in required if not values.get(key)]
if missing:
    raise SystemExit("legacy environment is missing required values: " + ", ".join(missing))

def database_password(key, expected_user, expected_database):
    parsed = urlsplit(values[key])
    if parsed.scheme not in ("postgres", "postgresql") or parsed.hostname not in ("127.0.0.1", "localhost"):
        raise SystemExit(f"{key} is not a local PostgreSQL URL")
    if parsed.username != expected_user or parsed.path.lstrip("/") != expected_database:
        raise SystemExit(f"{key} does not match the expected S5M database identity")
    password = unquote(parsed.password or "")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", password):
        raise SystemExit(f"{key} does not contain a valid 64-character database password")
    return password

app_password = database_password("S5M_DATABASE_URL", "s5m_agent_smartdns_app", "s5m_agent_smartdns")
maintenance_password = database_password("S5M_DATABASE_ADMIN_URL", "s5m_agent_smartdns_maintenance", "postgres")
if app_password == maintenance_password:
    raise SystemExit("legacy application and maintenance database passwords are not independent")
address = values.get("S5M_ADDR", "127.0.0.1:18086")
match = re.fullmatch(r"127\.0\.0\.1:([0-9]{1,5})", address)
if not match or not 1 <= int(match.group(1)) <= 65535:
    raise SystemExit("legacy Server address is not a safe loopback address")

config = {
    "S5M_SERVER_PORT": match.group(1),
    "S5M_ADMIN_USER": values["S5M_ADMIN_USER"],
    "S5M_ADMIN_PASSWORD": values["S5M_ADMIN_PASSWORD"],
    "S5M_JWT_SECRET": values["S5M_JWT_SECRET"],
    "S5M_DATABASE_PASSWORD": app_password,
    "S5M_DATABASE_ADMIN_PASSWORD": maintenance_password,
    "MIHOMO_SECRET": values.get("MIHOMO_SECRET", ""),
}
for key, value in config.items():
    if "\n" in value or "\r" in value:
        raise SystemExit(f"legacy value for {key} contains a newline")

os.makedirs(os.path.dirname(destination), mode=0o750, exist_ok=True)
fd, temporary = tempfile.mkstemp(prefix=".config.env.migrate.", dir=os.path.dirname(destination))
try:
    if os.geteuid() == 0:
        os.fchown(fd, 0, 0)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        for key, value in config.items():
            stream.write(f"{key}={value}\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, destination)
    if os.geteuid() == 0:
        os.chown(destination, 0, 0)
    os.chmod(destination, 0o600)
finally:
    if os.path.exists(temporary):
        os.unlink(temporary)
