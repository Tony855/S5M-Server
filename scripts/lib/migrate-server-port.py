#!/usr/bin/env python3
"""Migrate the historical default Server port to the current default atomically.

Only the known legacy default 18082 is changed. Explicit custom ports are kept.
"""
import os
import re
import stat
import sys
import tempfile

if len(sys.argv) != 2:
    raise SystemExit("usage: migrate-server-port.py CONFIG_ENV")
path = os.path.abspath(sys.argv[1])
info = os.lstat(path)
if not stat.S_ISREG(info.st_mode):
    raise SystemExit("configuration must be a regular file, not a symlink")
if os.geteuid() == 0 and info.st_uid != 0:
    raise SystemExit("configuration must be owned by root")
with open(path, encoding="utf-8") as stream:
    lines = stream.readlines()

matches = []
for index, line in enumerate(lines):
    match = re.fullmatch(r'(\s*S5M_SERVER_PORT\s*=\s*)(["\']?)([0-9]+)(\2\s*(?:#.*)?\n?)', line)
    if match:
        matches.append((index, match))
if len(matches) > 1:
    raise SystemExit("duplicate S5M_SERVER_PORT settings; refusing migration")
if not matches:
    lines.append("S5M_SERVER_PORT=18086\n")
else:
    index, match = matches[0]
    port = int(match.group(3))
    if not 1 <= port <= 65535:
        raise SystemExit("existing S5M_SERVER_PORT is invalid")
    if port == 18082:
        lines[index] = match.group(1) + match.group(2) + "18086" + match.group(4)

payload = "".join(lines)
directory = os.path.dirname(path)
fd, temporary = tempfile.mkstemp(prefix=".config.env.port-migrate.", dir=directory)
try:
    if os.geteuid() == 0:
        os.fchown(fd, info.st_uid, info.st_gid)
    os.fchmod(fd, stat.S_IMODE(info.st_mode))
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)
    directory_fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
finally:
    if os.path.exists(temporary):
        os.unlink(temporary)
