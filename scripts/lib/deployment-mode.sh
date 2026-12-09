#!/usr/bin/env bash
# Atomically persist the selected deployment mode without exposing a partial marker.
s5m_write_deployment_mode() {
  [[ $# -eq 2 ]] || { echo "usage: s5m_write_deployment_mode MODE_FILE native|docker" >&2; return 2; }
  local mode_file="$1" mode="$2"
  [[ "$mode" == native || "$mode" == docker || "$mode" == native-initializing ]] || {
    echo "invalid deployment mode" >&2
    return 2
  }
  python3 - "$mode_file" "$mode" <<'PY'
import os
import stat
import sys
import secrets

path, mode = sys.argv[1:]
directory, name = os.path.split(os.path.abspath(path))
if not name or name in (".", ".."):
    raise SystemExit("invalid deployment mode path")
dir_fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
temporary = None
try:
    try:
        current = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        current = None
    if current is not None and not stat.S_ISREG(current.st_mode):
        raise SystemExit("deployment mode marker must be a regular file")
    for _ in range(8):
        candidate = ".deployment-mode." + secrets.token_hex(8)
        try:
            fd = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=dir_fd)
            temporary = candidate
            break
        except FileExistsError:
            continue
    else:
        raise SystemExit("cannot allocate deployment mode temporary file")
    try:
        if os.geteuid() == 0:
            os.fchown(fd, 0, 0)
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "w", encoding="ascii") as stream:
            stream.write(mode + "\\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        temporary = None
        os.fsync(dir_fd)
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
finally:
    os.close(dir_fd)
PY
}
