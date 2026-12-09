#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
source "$ROOT/scripts/lib/native-first-install-rollback.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/systemd" "$tmp/backup" "$tmp/stubs"
binary="$tmp/bin/S5M-Server"
unit="$tmp/systemd/s5m-server.service"
printf 'failed-binary\n' >"$binary"
printf '[Service]\nExecStart=/usr/local/bin/S5M-Server\n' >"$unit"
cat >"$tmp/stubs/systemctl" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$SYSTEMCTL_LOG"
if [[ "${FAIL_SYSTEMCTL:-}" == "$1" ]]; then exit 1; fi
SH
chmod +x "$tmp/stubs/systemctl"
export SYSTEMCTL_LOG="$tmp/systemctl.log"
export PATH="$tmp/stubs:$PATH"
s5m_rollback_failed_first_install "$binary" "$unit" "$tmp/backup"
[[ ! -e "$binary" && ! -e "$unit" ]]
grep -Fxq 'failed-binary' "$tmp/backup/failed-first-install/S5M-Server.failed"
grep -Fxq '[Service]' "$tmp/backup/failed-first-install/s5m-server.service.failed"
[[ "$(stat -c '%a' "$tmp/backup/failed-first-install")" == 700 ]]
[[ "$(stat -c '%a' "$tmp/backup/failed-first-install/S5M-Server.failed")" == 700 ]]
grep -Fxq 'stop s5m-server' "$SYSTEMCTL_LOG"
grep -Fxq 'disable s5m-server' "$SYSTEMCTL_LOG"
grep -Fxq 'daemon-reload' "$SYSTEMCTL_LOG"

# If stopping the service fails, active artifacts remain untouched.
printf 'second-binary\n' >"$binary"
printf '[Service]\n' >"$unit"
: >"$SYSTEMCTL_LOG"
if FAIL_SYSTEMCTL=stop s5m_rollback_failed_first_install "$binary" "$unit" "$tmp/backup"; then
  echo "rollback unexpectedly succeeded when systemctl stop failed" >&2
  exit 1
fi
[[ -f "$binary" && -f "$unit" ]]
grep -Fxq 'second-binary' "$binary"

# If disabling fails after a successful stop, active artifacts also remain.
: >"$SYSTEMCTL_LOG"
if FAIL_SYSTEMCTL=disable s5m_rollback_failed_first_install "$binary" "$unit" "$tmp/backup"; then
  echo "rollback unexpectedly succeeded when systemctl disable failed" >&2
  exit 1
fi
[[ -f "$binary" && -f "$unit" ]]
grep -Fxq 'stop s5m-server' "$SYSTEMCTL_LOG"
grep -Fxq 'disable s5m-server' "$SYSTEMCTL_LOG"

echo "Native failed first-install rollback tests passed."
