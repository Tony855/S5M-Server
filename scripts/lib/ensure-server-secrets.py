#!/usr/bin/env python3
"""Generate missing S5M-Server credentials once, without rotating configured secrets."""
import os
import re
import secrets
import stat
import sys
import tempfile

if len(sys.argv) != 2:
    raise SystemExit("usage: ensure-server-secrets.py CONFIG_ENV")
path = os.path.abspath(sys.argv[1])
try:
    st = os.lstat(path)
except FileNotFoundError:
    raise SystemExit("configuration file does not exist")
if not stat.S_ISREG(st.st_mode):
    raise SystemExit("configuration file must be a regular file, not a symlink")
if st.st_uid not in (0, os.geteuid()):
    raise SystemExit("configuration file must be owned by root or the invoking installer user")

with open(path, encoding="utf-8") as stream:
    original = stream.readlines()

values = {}
managed_keys = {
    "S5M_ADMIN_USER", "S5M_ADMIN_PASSWORD", "S5M_JWT_SECRET",
    "S5M_DATABASE_PASSWORD", "S5M_DATABASE_ADMIN_PASSWORD",
    "S5M_DATABASE_BOOTSTRAP_PASSWORD", "MIHOMO_SECRET",
}
seen_managed = set()
seen_keys = set()
for number, raw in enumerate(original, 1):
    line = raw.strip()
    if not line or line.startswith("#") or "=" not in line:
        continue
    key, value = line.split("=", 1)
    key = key.strip()
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
        raise SystemExit(f"invalid configuration key on line {number}")
    if key in seen_keys:
        raise SystemExit(f"duplicate configuration key {key} on line {number}")
    seen_keys.add(key)
    if key in managed_keys:
        if key in seen_managed:
            raise SystemExit(f"duplicate managed configuration key {key} on line {number}")
        seen_managed.add(key)
    values[key] = value.strip().strip('"').strip("'")

defaults = {
    "S5M_ADMIN_USER": "admin",
    "S5M_ADMIN_PASSWORD": "hcd1008610086",
    "S5M_JWT_SECRET": secrets.token_hex(32),
    "S5M_DATABASE_PASSWORD": secrets.token_hex(32),
    "S5M_DATABASE_ADMIN_PASSWORD": secrets.token_hex(32),
    "S5M_DATABASE_BOOTSTRAP_PASSWORD": secrets.token_hex(32),
    "MIHOMO_SECRET": secrets.token_hex(32),
}
for key, generated in defaults.items():
    current = values.get(key, "")
    if not current or "REPLACE_WITH" in current:
        values[key] = generated



managed = set(defaults) | {"MIHOMO_SECRET"}
seen = set()
output = []
for line in original:
    stripped = line.strip()
    if stripped and not stripped.startswith("#") and "=" in stripped:
        key = stripped.split("=", 1)[0].strip()
        if key in managed:
            output.append(f"{key}={values.get(key, '')}\n")
            seen.add(key)
            continue
    output.append(line if line.endswith("\n") else line + "\n")
for key in sorted(managed - seen):
    output.append(f"{key}={values.get(key, '')}\n")

fd, temporary = tempfile.mkstemp(prefix=".config.env.", dir=os.path.dirname(path))
try:
    if os.geteuid() == 0:
        os.fchown(fd, 0, 0)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.writelines(output)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)
    if os.geteuid() == 0:
        os.chown(path, 0, 0)
    os.chmod(path, 0o600)
finally:
    if os.path.exists(temporary):
        os.unlink(temporary)
