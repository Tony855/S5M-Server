#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT="$ROOT/scripts/s5m-migration-postgres-capture.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
BIN="$TMP/bin"
mkdir -m 0700 "$BIN"
export CAPTURE_TEST_TMP="$TMP"

cat >"$BIN/pg_dump" <<'MOCK'
#!/usr/bin/env bash
set -Eeuo pipefail
[[ "${FAIL_PG_DUMP:-0}" != 1 ]] || exit 41
[[ " $* " == *" --no-password "* ]]
[[ " $* " == *" --format=custom "* ]]
[[ " $* " != *" --no-owner "* ]]
[[ " $* " != *" --no-privileges "* ]]
for arg in "$@"; do
  case "$arg" in --file=*) printf 'fake-custom-archive\n' >"${arg#--file=}" ;; esac
done
MOCK
cat >"$BIN/pg_dumpall" <<'MOCK'
#!/usr/bin/env bash
set -Eeuo pipefail
[[ " $* " == *" --globals-only "* ]]
[[ " $* " == *" --no-password "* ]]
printf '%s\n' "CREATE ROLE migration_test LOGIN PASSWORD 'SCRAM-SHA-256\$test-verifier';"
MOCK
cat >"$BIN/pg_restore" <<'MOCK'
#!/usr/bin/env bash
set -Eeuo pipefail
[[ "$1" == --list && -s "$2" ]]
MOCK
cat >"$BIN/psql" <<'MOCK'
#!/usr/bin/env bash
set -Eeuo pipefail
[[ " $* " == *" --no-password "* ]]
cat <<'JSON'
{
  "schema": 1,
  "captured_at_utc": "2026-12-09T00:00:00Z",
  "server_version": "17.2",
  "server_version_num": 170002,
  "database": "s5m_test",
  "database_owner": "s5m_owner",
  "encoding": "UTF8",
  "collation": "C.UTF-8",
  "ctype": "C.UTF-8",
  "extensions": [{"name": "plpgsql", "version": "1.0"}],
  "roles": [{"name": "s5m_owner", "can_login": true, "superuser": false,
             "create_db": false, "create_role": false, "replication": false,
             "bypass_rls": false}]
}
JSON
MOCK
chmod 0700 "$BIN"/*
export PATH="$BIN:$PATH"

[[ "$EUID" -eq 0 ]] || { echo "must run as root" >&2; exit 1; }

OUT="$TMP/capture-success"
output="$(bash "$SCRIPT" --database s5m_test --output-dir "$OUT")"
[[ -s "$OUT/database.dump" && -s "$OUT/roles.sql" && -s "$OUT/inventory.json" ]]
[[ "$(stat -c '%U:%G:%a' "$OUT")" == "root:root:700" ]]
for file in "$OUT"/*; do
  [[ "$(stat -c '%U:%G:%a' "$file")" == "root:root:600" ]]
done
! grep -Fq 'SCRAM-SHA-256$test-verifier' <<<"$output"
grep -Fq 'isolated restore rehearsal is still mandatory' <<<"$output"

if bash "$SCRIPT" --database s5m_test --output-dir "$OUT" >/dev/null 2>&1; then
  echo "expected existing output directory to be rejected" >&2
  exit 1
fi

BADPASS="$TMP/bad.pgpass"
printf 'localhost:5432:*:postgres:secret\n' >"$BADPASS"
chmod 0644 "$BADPASS"
if PGPASSFILE="$BADPASS" bash "$SCRIPT" --database s5m_test --output-dir "$TMP/bad-pass" >/dev/null 2>&1; then
  echo "expected insecure PGPASSFILE to be rejected" >&2
  exit 1
fi
[[ ! -e "$TMP/bad-pass" ]]

if FAIL_PG_DUMP=1 bash "$SCRIPT" --database s5m_test --output-dir "$TMP/fail-dump" >/dev/null 2>&1; then
  echo "expected pg_dump failure" >&2
  exit 1
fi
[[ ! -e "$TMP/fail-dump" ]]

echo "PostgreSQL migration artifact capture contract tests passed"
