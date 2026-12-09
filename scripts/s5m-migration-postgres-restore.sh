#!/usr/bin/env bash
# Restore a protected PostgreSQL migration artifact set into a verified EMPTY target.
# Never drops databases/roles or attempts destructive rollback on failure.
set -Eeuo pipefail
umask 077

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
PREFLIGHT="$ROOT/scripts/s5m-migration-postgres-restore-preflight.py"
ARTIFACT_DIR=""
DATABASE=""
PGHOST="${PGHOST:-127.0.0.1}"
PGPORT="${PGPORT:-5432}"
PGUSER="${PGUSER:-postgres}"
PGPASSFILE="${PGPASSFILE:-}"

usage() {
  cat <<'USAGE'
Usage:
  sudo env PGHOST=127.0.0.1 PGPORT=5432 PGUSER=postgres \
    PGPASSFILE=/root/.pgpass \
    bash scripts/s5m-migration-postgres-restore.sh \
    --artifact-dir /var/backups/s5m-server/migration-<id> \
    --database s5m_agent_smartdns

The target database must not exist. The target PostgreSQL major version must
match the source. Target connection must be a superuser. Role/database conflicts
are rejected before changes begin.

This command imports global roles and restores the custom archive with
ownership/ACL metadata. A failure can leave imported roles or a partially
restored database; it NEVER drops them automatically. Failure logs are kept
in a root-only directory under /var/tmp for manual recovery.
USAGE
}

fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
while (($#)); do
  case "$1" in
    --artifact-dir|--database)
      (($# >= 2)) || { usage >&2; exit 2; }
      key="$1"; value="$2"; shift 2
      case "$key" in
        --artifact-dir) ARTIFACT_DIR="$value" ;;
        --database) DATABASE="$value" ;;
      esac
      ;;
    --help|-h) usage; exit 0 ;;
    *) printf 'Unknown argument: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ "$EUID" -eq 0 ]] || fail "run as root to protect role exports and restore logs"
[[ -n "$ARTIFACT_DIR" && "$ARTIFACT_DIR" == /* && "$ARTIFACT_DIR" != / ]] || fail "artifact directory must be an absolute non-root path"
[[ "$DATABASE" =~ ^[A-Za-z_][A-Za-z0-9_$-]{0,62}$ ]] || fail "database must be a plain PostgreSQL identifier"
[[ "$PGPORT" =~ ^[0-9]{1,5}$ ]] && ((10#$PGPORT >= 1 && 10#$PGPORT <= 65535)) || fail "PGPORT is invalid"
[[ "$PGUSER" =~ ^[A-Za-z_][A-Za-z0-9_.-]{0,62}$ ]] || fail "PGUSER contains unsupported characters"
[[ -n "$PGHOST" && "$PGHOST" != *$'\n'* && "$PGHOST" != *$'\r'* ]] || fail "PGHOST is invalid"
for tool in python3 psql pg_restore awk stat; do
  command -v "$tool" >/dev/null 2>&1 || fail "required utility is unavailable: $tool"
done
[[ -f "$PREFLIGHT" && ! -L "$PREFLIGHT" ]] || fail "restore preflight helper is missing or unsafe"
if [[ -n "$PGPASSFILE" ]]; then
  [[ "$PGPASSFILE" == /* ]] || fail "PGPASSFILE must be an absolute path"
  export PGPASSFILE
fi
export PGHOST PGPORT PGUSER

# Preflight is strictly read-only. It verifies artifact ownership/modes,
# archive catalog, source/target major version, superuser, absent DB and role names.
if ! python3 "$PREFLIGHT" --artifact-dir "$ARTIFACT_DIR" --database "$DATABASE" \
    --host "$PGHOST" --port "$PGPORT" --user "$PGUSER"; then
  fail "read-only target preflight failed; no restore changes were attempted"
fi

LOG_DIR="$(mktemp -d /var/tmp/s5m-postgres-restore.XXXXXX)"
chown root:root "$LOG_DIR"
chmod 0700 "$LOG_DIR"
ROLE_SQL="$LOG_DIR/roles.filtered.sql"
: >"$ROLE_SQL"
chmod 0600 "$ROLE_SQL"

# pg_dumpall includes the bootstrap postgres role. The target already owns
# this account; skip its CREATE/ALTER statements (quoted or unquoted) so source
# password/attribute changes cannot invalidate the active target credentials.
# All non-bootstrap roles, memberships, grants, and password verifiers remain.
if ! awk '$0 !~ /^CREATE ROLE "?postgres"?;/ && $0 !~ /^ALTER ROLE "?postgres"?([[:space:]]|;)/ { print }' "$ARTIFACT_DIR/roles.sql" >"$ROLE_SQL"; then
  fail "could not prepare protected role import; no target changes were attempted"
fi
chown root:root "$ROLE_SQL"
chmod 0600 "$ROLE_SQL"

if ! psql --no-password -w -X -v ON_ERROR_STOP=1 -h "$PGHOST" -p "$PGPORT" \
    -U "$PGUSER" -d postgres -f "$ROLE_SQL" >"$LOG_DIR/roles.log" 2>&1; then
  printf '[FAIL] Global role import failed. Some roles may already have been created.\n' >&2
  printf '[RECOVERY] No automatic role/database deletion was attempted. Protected logs: %s\n' "$LOG_DIR" >&2
  exit 1
fi

if ! pg_restore --no-password --exit-on-error --create -h "$PGHOST" -p "$PGPORT" \
    -U "$PGUSER" -d postgres "$ARTIFACT_DIR/database.dump" >"$LOG_DIR/restore.log" 2>&1; then
  printf '[FAIL] Database restore failed after global role import. Target may contain partial restore state.\n' >&2
  printf '[RECOVERY] No automatic DROP DATABASE or DROP ROLE was attempted. Protected logs: %s\n' "$LOG_DIR" >&2
  exit 1
fi

# Read-only post-restore verification: database exists, expected owner matches
# inventory, and a connection to the restored database succeeds.
expected_owner_sql="$(python3 - "$ARTIFACT_DIR/inventory.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as stream:
    value = json.load(stream)
owner = value.get("database_owner")
if not isinstance(owner, str) or not owner or "\\x00" in owner:
    raise SystemExit(1)
# Emit a SQL string literal with apostrophes doubled; do not interpolate
# untrusted inventory text directly into a query.
print("'" + owner.replace("'", "''") + "'")
PY
)" || fail "source inventory database owner is invalid; restore completed but verification is incomplete"

if ! psql --no-password -w -X -v ON_ERROR_STOP=1 -A -t -h "$PGHOST" -p "$PGPORT" \
    -U "$PGUSER" -d postgres -c "SELECT 1 FROM pg_database WHERE datname = '$DATABASE' AND pg_get_userbyid(datdba) = $expected_owner_sql" \
    >"$LOG_DIR/post-restore-check.log" 2>&1; then
  printf '[FAIL] Restore commands completed but post-restore database-owner verification failed.\n' >&2
  printf '[RECOVERY] Database and roles were not removed. Protected logs: %s\n' "$LOG_DIR" >&2
  exit 1
fi
if ! grep -qx '1' "$LOG_DIR/post-restore-check.log"; then
  printf '[FAIL] Restored database is missing or its owner differs from the source inventory.\n' >&2
  printf '[RECOVERY] Database and roles were not removed. Protected logs: %s\n' "$LOG_DIR" >&2
  exit 1
fi
if ! psql --no-password -w -X -v ON_ERROR_STOP=1 -h "$PGHOST" -p "$PGPORT" \
    -U "$PGUSER" -d "$DATABASE" -c 'SELECT 1' >"$LOG_DIR/connectivity-check.log" 2>&1; then
  printf '[FAIL] Database exists but post-restore connection check failed.\n' >&2
  printf '[RECOVERY] Database and roles were not removed. Protected logs: %s\n' "$LOG_DIR" >&2
  exit 1
fi

printf '[ OK ] Global roles imported; bootstrap postgres CREATE/ALTER statements were skipped; target credentials remain intact.\n'
printf '[ OK ] PostgreSQL custom archive restored with ownership and ACL metadata.\n'
printf '[ OK ] Restored database owner and database connectivity verified.\n'
printf '[RESULT] PostgreSQL restore completed. Protected logs: %s\n' "$LOG_DIR"
