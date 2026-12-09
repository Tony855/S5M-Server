#!/usr/bin/env bash
# Execute the real Native rollback function with isolated files and fault-injected
# systemctl/install commands. No host service, systemd unit, or production path is touched.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
native="$ROOT/scripts/install-server-native.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

rollback_source="$tmp/rollback-function.sh"
sed -n '/^restore_previous_binary() {/,/^}/p' "$native" >"$rollback_source"
[[ -s "$rollback_source" ]] || { echo "could not extract Native rollback function" >&2; exit 1; }
# shellcheck disable=SC1090
source "$rollback_source"

log() { printf '[rollback-test] %s\n' "$*" >&2; }
SYSTEMCTL_LOG="$tmp/systemctl.log"
: >"$SYSTEMCTL_LOG"
systemctl() {
  printf '%s\n' "$*" >>"$SYSTEMCTL_LOG"
  case "$*" in
    "daemon-reload") [[ "${FAIL_DAEMON_RELOAD:-0}" != 1 ]] ;;
    "restart s5m-server") [[ "${FAIL_RESTART:-0}" != 1 ]] ;;
    "stop s5m-server") [[ "${FAIL_STOP:-0}" != 1 ]] ;;
    "disable s5m-server") [[ "${FAIL_DISABLE:-0}" != 1 ]] ;;
    *) return 0 ;;
  esac
}
install() {
  local destination="${!#}"
  local -a args=()
  if [[ -n "${FAIL_INSTALL_DEST:-}" && "$destination" == "$FAIL_INSTALL_DEST" ]]; then
    return 1
  fi
  # GitHub-hosted runners are non-root. Keep real install/copy/mode semantics,
  # but omit ownership changes that require root; production installer remains
  # unchanged and its root ownership contract is covered by static assertions.
  while (($#)); do
    case "$1" in
      -o|-g) shift 2 ;;
      *) args+=("$1"); shift ;;
    esac
  done
  command install "${args[@]}"
}

setup_upgrade() {
  local name="$1"
  CASE_DIR="$tmp/$name"
  BIN_DIR="$CASE_DIR/bin"
  BACKUP_DIR="$CASE_DIR/releases"
  release_backup_dir="$BACKUP_DIR/release"
  old="$release_backup_dir/S5M-Server"
  old_unit="$release_backup_dir/s5m-server.service"
  unit="$CASE_DIR/s5m-server.service"
  ENV_FILE="$CASE_DIR/config.env"
  CONFIG_BACKUP="$CASE_DIR/config.env.backup"
  SYS_ENV="$CASE_DIR/runtime.env"
  RUNTIME_BACKUP="$CASE_DIR/runtime.env.backup"
  RUNTIME_WAS_PRESENT=1
  binary_was_present=1
  unit_was_present=1
  mkdir -p "$BIN_DIR" "$release_backup_dir"
  printf 'new-binary\n' >"$BIN_DIR/S5M-Server"
  printf 'old-binary\n' >"$old"
  printf 'new-unit\n' >"$unit"
  printf 'old-unit\n' >"$old_unit"
  printf 'new-config\n' >"$ENV_FILE"
  printf 'old-config\n' >"$CONFIG_BACKUP"
  printf 'new-runtime\n' >"$SYS_ENV"
  printf 'old-runtime\n' >"$RUNTIME_BACKUP"
  : >"$SYSTEMCTL_LOG"
  unset FAIL_DAEMON_RELOAD FAIL_RESTART FAIL_STOP FAIL_DISABLE FAIL_INSTALL_DEST
}

assert_restored() {
  [[ "$(cat "$BIN_DIR/S5M-Server")" == old-binary ]]
  [[ "$(cat "$unit")" == old-unit ]]
  [[ "$(cat "$ENV_FILE")" == old-config ]]
  [[ "$(cat "$SYS_ENV")" == old-runtime ]]
}

# Happy path: all prior release/config artifacts are restored and service restarts.
setup_upgrade success
restore_previous_binary
assert_restored
grep -Fxq 'daemon-reload' "$SYSTEMCTL_LOG"
grep -Fxq 'restart s5m-server' "$SYSTEMCTL_LOG"

# Missing binary backup: do not restart a mixed-version release.
setup_upgrade missing-binary
rm -f "$old"
if restore_previous_binary; then echo "missing binary backup unexpectedly succeeded" >&2; exit 1; fi
if grep -Fxq 'restart s5m-server' "$SYSTEMCTL_LOG"; then echo "service restarted with missing binary backup" >&2; exit 1; fi

# Failed binary restoration: report failure and do not restart.
setup_upgrade failed-binary-restore
FAIL_INSTALL_DEST="$BIN_DIR/S5M-Server"
export FAIL_INSTALL_DEST
if restore_previous_binary; then echo "failed binary restoration unexpectedly succeeded" >&2; exit 1; fi
if grep -Fxq 'restart s5m-server' "$SYSTEMCTL_LOG"; then echo "service restarted after failed binary restoration" >&2; exit 1; fi

# daemon-reload failure also blocks restart.
setup_upgrade daemon-reload-failure
FAIL_DAEMON_RELOAD=1
export FAIL_DAEMON_RELOAD
if restore_previous_binary; then echo "daemon-reload failure unexpectedly succeeded" >&2; exit 1; fi
if grep -Fxq 'restart s5m-server' "$SYSTEMCTL_LOG"; then echo "service restarted after daemon-reload failure" >&2; exit 1; fi

# Restart failure is returned to the installer caller.
setup_upgrade restart-failure
FAIL_RESTART=1
export FAIL_RESTART
if restore_previous_binary; then echo "restart failure unexpectedly succeeded" >&2; exit 1; fi

# First-install cleanup attempts both stop and disable, surfacing either failure.
setup_upgrade first-install-stop-failure
binary_was_present=0
unit_was_present=0
rm -f "$BIN_DIR/S5M-Server" "$unit"
FAIL_STOP=1
export FAIL_STOP
if restore_previous_binary; then echo "first-install stop failure unexpectedly succeeded" >&2; exit 1; fi
grep -Fxq 'stop s5m-server' "$SYSTEMCTL_LOG"
grep -Fxq 'disable s5m-server' "$SYSTEMCTL_LOG"

setup_upgrade first-install-disable-failure
binary_was_present=0
unit_was_present=0
rm -f "$BIN_DIR/S5M-Server" "$unit"
FAIL_DISABLE=1
export FAIL_DISABLE
if restore_previous_binary; then echo "first-install disable failure unexpectedly succeeded" >&2; exit 1; fi
grep -Fxq 'stop s5m-server' "$SYSTEMCTL_LOG"
grep -Fxq 'disable s5m-server' "$SYSTEMCTL_LOG"

echo "Native upgrade rollback fault-injection tests passed."
