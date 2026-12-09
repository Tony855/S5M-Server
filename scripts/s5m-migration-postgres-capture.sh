#!/usr/bin/env bash
# Capture a PostgreSQL custom archive, global roles, and a sanitized inventory.
# This is a backup primitive only: it never restores, stops, or switches services.
set -Eeuo pipefail
umask 077

DATABASE=""
OUTPUT_DIR=""
PGHOST="${PGHOST:-127.0.0.1}"
PGPORT="${PGPORT:-5432}"
PGUSER="${PGUSER:-postgres}"
PGPASSFILE="${PGPASSFILE:-}"

usage() {
  cat <<'USAGE'
Usage:
  sudo env PGHOST=127.0.0.1 PGUSER=postgres PGPASSFILE=/root/.pgpass \
    bash scripts/s5m-migration-postgres-capture.sh \
    --database s5m_agent_smartdns --output-dir /var/backups/s5m-server/migration-<id>

The output directory must not already exist. The script writes:
  database.dump       pg_dump custom archive (ownership and ACL metadata retained)
  roles.sql           pg_dumpall --globals-only (includes role password verifiers)
  inventory.json      sanitized server/database/extension/role metadata

Run as root. If PGPASSFILE is set it must be a regular root:root mode-0600 file.
No password is accepted on the command line or printed. Use a protected .pgpass
file or an approved local PostgreSQL authentication method.
USAGE
}

fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }

while (($#)); do
  case "$1" in
    --database|--output-dir)
      (($# >= 2)) || { usage >&2; exit 2; }
      key="$1"; value="$2"; shift 2
      case "$key" in
        --database) DATABASE="$value" ;;
        --output-dir) OUTPUT_DIR="$value" ;;
      esac
      ;;
    --help|-h) usage; exit 0 ;;
    *) printf 'Unknown argument: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ "$EUID" -eq 0 ]] || fail "run as root to protect migration artifacts"
[[ -n "$DATABASE" && -n "$OUTPUT_DIR" ]] || { usage >&2; exit 2; }
[[ "$DATABASE" =~ ^[A-Za-z_][A-Za-z0-9_$-]{0,62}$ ]] || fail "database must be a plain PostgreSQL database identifier; connection strings are not accepted"
[[ "$OUTPUT_DIR" == /* && "$OUTPUT_DIR" != / ]] || fail "output directory must be an absolute non-root path"
[[ "$PGPORT" =~ ^[0-9]{1,5}$ ]] && ((10#$PGPORT >= 1 && 10#$PGPORT <= 65535)) || fail "PGPORT is invalid"
[[ "$PGUSER" =~ ^[A-Za-z_][A-Za-z0-9_.-]{0,62}$ ]] || fail "PGUSER contains unsupported characters"
[[ "$PGHOST" != *$'\n'* && "$PGHOST" != *$'\r'* ]] || fail "PGHOST contains a line break"

for tool in pg_dump pg_dumpall pg_restore psql stat python3; do
  command -v "$tool" >/dev/null 2>&1 || fail "required PostgreSQL utility is unavailable: $tool"
done

if [[ -n "$PGPASSFILE" ]]; then
  [[ "$PGPASSFILE" == /* && ! -L "$PGPASSFILE" && -f "$PGPASSFILE" ]] || fail "PGPASSFILE must be an absolute regular non-symlink file"
  read -r pass_owner pass_group pass_mode < <(stat -c '%U %G %a' "$PGPASSFILE")
  [[ "$pass_owner" == root && "$pass_group" == root && "$pass_mode" == 600 ]] || fail "PGPASSFILE must be root:root mode 0600"
  export PGPASSFILE
fi
export PGHOST PGPORT PGUSER

parent="$(dirname -- "$OUTPUT_DIR")"
base="$(basename -- "$OUTPUT_DIR")"
[[ -d "$parent" && ! -L "$parent" ]] || fail "output parent must be an existing real directory"
read -r parent_owner parent_group parent_mode < <(stat -c '%U %G %a' "$parent")
[[ "$parent_owner" == root && "$parent_group" == root && "$parent_mode" == 700 ]] || fail "output parent must be root:root mode 0700"
if ! python3 - "$parent" <<'PY'
import os
import stat
import sys
from pathlib import Path
path = Path(os.path.abspath(sys.argv[1]))
for item in reversed((path, *path.parents)):
    info = item.lstat()
    if stat.S_ISLNK(info.st_mode):
        raise SystemExit(1)
PY
then
  fail "output path contains a symlink component"
fi
[[ "$base" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$ ]] || fail "output directory name is invalid"
[[ ! -e "$OUTPUT_DIR" && ! -L "$OUTPUT_DIR" ]] || fail "output directory already exists; refusing to overwrite"

mkdir -m 0700 -- "$OUTPUT_DIR"
created=1
cleanup() {
  status=$?
  if (( status != 0 )) && [[ "${created:-0}" == 1 ]]; then
    rm -f -- "$OUTPUT_DIR/database.dump" "$OUTPUT_DIR/roles.sql" "$OUTPUT_DIR/inventory.json"
    rmdir -- "$OUTPUT_DIR" 2>/dev/null || true
  fi
  exit "$status"
}
trap cleanup EXIT

# --no-password ensures CI/automation fails instead of prompting or hanging.
if ! pg_dump --no-password --format=custom --verbose --dbname="$DATABASE" \
    --file="$OUTPUT_DIR/database.dump" >/dev/null 2>&1; then
  fail "PostgreSQL database archive creation failed; inspect the protected server-side PostgreSQL logs"
fi
if ! pg_dumpall --no-password --globals-only >"$OUTPUT_DIR/roles.sql" 2>/dev/null; then
  fail "PostgreSQL global-role export failed; partial artifacts will be removed"
fi

inventory_sql=$(cat <<'SQL'
SELECT jsonb_pretty(jsonb_build_object(
  'schema', 1,
  'captured_at_utc', to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
  'server_version', current_setting('server_version'),
  'server_version_num', current_setting('server_version_num')::integer,
  'database', current_database(),
  'database_owner', pg_get_userbyid(d.datdba),
  'encoding', pg_encoding_to_char(d.encoding),
  'collation', d.datcollate,
  'ctype', d.datctype,
  'extensions', (SELECT coalesce(jsonb_agg(jsonb_build_object('name', e.extname, 'version', e.extversion) ORDER BY e.extname), '[]'::jsonb) FROM pg_extension e),
  'roles', (SELECT coalesce(jsonb_agg(jsonb_build_object(
      'name', r.rolname, 'can_login', r.rolcanlogin, 'superuser', r.rolsuper,
      'create_db', r.rolcreatedb, 'create_role', r.rolcreaterole,
      'replication', r.rolreplication, 'bypass_rls', r.rolbypassrls
    ) ORDER BY r.rolname), '[]'::jsonb) FROM pg_roles r)
))
FROM pg_database d
WHERE d.datname = current_database();
SQL
)
if ! psql --no-password -X --set=ON_ERROR_STOP=1 --tuples-only --no-align \
    --dbname="$DATABASE" --command="$inventory_sql" >"$OUTPUT_DIR/inventory.json" 2>/dev/null; then
  fail "PostgreSQL inventory capture failed; partial artifacts will be removed"
fi

[[ -s "$OUTPUT_DIR/database.dump" && -s "$OUTPUT_DIR/roles.sql" && -s "$OUTPUT_DIR/inventory.json" ]] || fail "one or more migration artifacts are empty"
if ! pg_restore --list "$OUTPUT_DIR/database.dump" >/dev/null 2>&1; then
  fail "custom-format database archive failed pg_restore catalog validation"
fi
if ! python3 - "$OUTPUT_DIR/inventory.json" "$DATABASE" <<'PY'
import json
import sys
from pathlib import Path
path = Path(sys.argv[1])
value = json.loads(path.read_text(encoding="utf-8"))
required = {"schema", "captured_at_utc", "server_version", "server_version_num",
            "database", "database_owner", "encoding", "collation", "ctype",
            "extensions", "roles"}
if not isinstance(value, dict) or not required.issubset(value):
    raise SystemExit(1)
if value["schema"] != 1 or value["database"] != sys.argv[2]:
    raise SystemExit(1)
if not isinstance(value["extensions"], list) or not isinstance(value["roles"], list):
    raise SystemExit(1)
PY
then
  fail "sanitized PostgreSQL inventory failed schema validation"
fi

chown root:root "$OUTPUT_DIR/database.dump" "$OUTPUT_DIR/roles.sql" "$OUTPUT_DIR/inventory.json"
chmod 0600 "$OUTPUT_DIR/database.dump" "$OUTPUT_DIR/roles.sql" "$OUTPUT_DIR/inventory.json"
chown root:root "$OUTPUT_DIR"
chmod 0700 "$OUTPUT_DIR"
created=0
trap - EXIT

printf '[ OK ] PostgreSQL custom archive created and pg_restore catalog verified\n'
printf '[ OK ] Global role export created (sensitive role verifiers; root-only)\n'
printf '[ OK ] Sanitized version, encoding, extension, owner, and role inventory created\n'
printf '[ OK ] Artifact directory is root:root 0700; files are root:root 0600\n'
printf '[RESULT] Backup capture complete. An isolated restore rehearsal is still mandatory.\n'
