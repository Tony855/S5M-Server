#!/usr/bin/env bash
# Verify migration backup artifacts without displaying their contents.
# This is an integrity precheck, not a substitute for an isolated restore rehearsal.
set -Eeuo pipefail
umask 077

DB_ARCHIVE=""
ROLES_FILE=""
CONFIG_FILE=""
RUNTIME_FILE=""
failures=0

usage() {
  cat <<'USAGE'
Usage:
  sudo bash scripts/s5m-migration-backup-verify.sh \
    --database-archive /secure/path/database.dump \
    --roles-file /secure/path/roles.sql \
    --config-file /secure/path/config.env \
    --runtime-file /secure/path/runtime.env

All supplied artifacts must be regular root:root files with mode 0600.
The PostgreSQL archive is checked with pg_restore --list; no restore is performed.
USAGE
}
fail() { printf '[FAIL] %s\n' "$*" >&2; failures=$((failures + 1)); }
pass() { printf '[ OK ] %s\n' "$*"; }

while (($#)); do
  case "$1" in
    --database-archive|--roles-file|--config-file|--runtime-file)
      (($# >= 2)) || { usage >&2; exit 2; }
      key="$1"; value="$2"; shift 2
      case "$key" in
        --database-archive) DB_ARCHIVE="$value" ;;
        --roles-file) ROLES_FILE="$value" ;;
        --config-file) CONFIG_FILE="$value" ;;
        --runtime-file) RUNTIME_FILE="$value" ;;
      esac
      ;;
    --help|-h) usage; exit 0 ;;
    *) printf 'Unknown argument: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ "$EUID" -eq 0 ]] || { printf 'Run as root to verify backup ownership and permissions.\n' >&2; exit 2; }
for pair in "database archive:$DB_ARCHIVE" "roles export:$ROLES_FILE" "config snapshot:$CONFIG_FILE" "runtime snapshot:$RUNTIME_FILE"; do
  label="${pair%%:*}"
  path="${pair#*:}"
  if [[ -z "$path" ]]; then
    fail "$label path was not supplied"
    continue
  fi
  if [[ -L "$path" || ! -f "$path" ]]; then
    fail "$label is missing, non-regular, or a symlink"
    continue
  fi
  read -r owner group mode size < <(stat -c '%U %G %a %s' "$path")
  if [[ "$owner" != root || "$group" != root || "$mode" != 600 || "$size" -le 0 ]]; then
    fail "$label must be non-empty root:root mode 0600"
  else
    pass "$label metadata is root:root 0600 and non-empty"
  fi
done

if [[ -n "$DB_ARCHIVE" && -f "$DB_ARCHIVE" && ! -L "$DB_ARCHIVE" ]]; then
  if command -v pg_restore >/dev/null 2>&1 && pg_restore --list "$DB_ARCHIVE" >/dev/null 2>&1; then
    pass "PostgreSQL custom-format archive catalog is readable"
  else
    fail "PostgreSQL archive catalog check failed (expected pg_dump -Fc output)"
  fi
else
  fail "PostgreSQL archive cannot be inspected"
fi

printf '\n'
if (( failures == 0 )); then
  printf '[RESULT] Backup artifact checks passed. An isolated PostgreSQL restore and application acceptance test are still mandatory.\n'
else
  printf '[RESULT] Backup artifact checks failed: %s issue(s). Do not begin migration.\n' "$failures" >&2
  exit 1
fi
