#!/usr/bin/env bash
set -Eeuo pipefail
[[ "$EUID" -eq 0 ]] || { echo "root is required" >&2; exit 1; }
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
SCRIPT="$ROOT/scripts/s5m-migration-postgres-restore.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -m 0700 "$TMP/bin" "$TMP/artifacts"
export PATH="$TMP/bin:$PATH"
export MOCK_PSQL_MODE=ok
cat >"$TMP/bin/python3" <<'MOCK'
#!/usr/bin/env bash
set -Eeuo pipefail
if [[ "$1" == *s5m-migration-postgres-restore-preflight.py ]]; then
  [[ "${MOCK_PREFLIGHT_FAIL:-0}" != 1 ]]
  exit
fi
exec /usr/bin/python3 "$@"
MOCK
cat >"$TMP/bin/psql" <<'MOCK'
#!/usr/bin/env bash
set -Eeuo pipefail
args=" $* "
if [[ "$args" == *" -f "* ]]; then
  [[ "${MOCK_ROLE_FAIL:-0}" != 1 ]]
  role_file=""
  previous=""
  for arg in "$@"; do
    if [[ "$previous" == "-f" ]]; then role_file="$arg"; fi
    previous="$arg"
  done
  [[ -n "$role_file" ]]
  ! grep -Fxq 'CREATE ROLE postgres;' "$role_file"
  grep -Fxq 'CREATE ROLE app_role;' "$role_file"
  exit 0
fi
query=""
previous=""
for arg in "$@"; do
  if [[ "$previous" == "-c" ]]; then query="$arg"; break; fi
  previous="$arg"
done
if [[ "$query" == *"FROM pg_database"* ]]; then
  printf '1\n'
  exit 0
fi
if [[ "$query" == "SELECT 1" ]]; then
  exit 0
fi
exit 0
MOCK
cat >"$TMP/bin/pg_restore" <<'MOCK'
#!/usr/bin/env bash
set -Eeuo pipefail
[[ "${MOCK_RESTORE_FAIL:-0}" != 1 ]]
[[ " $* " == *" --create "* ]]
[[ " $* " == *" --exit-on-error "* ]]
MOCK
chmod 0700 "$TMP/bin/"*
printf 'archive\n' >"$TMP/artifacts/database.dump"
printf 'CREATE ROLE postgres;\nCREATE ROLE app_role;\nALTER ROLE postgres WITH SUPERUSER;\nALTER ROLE "postgres" WITH LOGIN;\n' >"$TMP/artifacts/roles.sql"
cat >"$TMP/artifacts/inventory.json" <<'JSON'
{"schema":1,"server_version_num":170005,"database":"restore_test","database_owner":"app_role","roles":[{"name":"postgres"},{"name":"app_role"}]}
JSON
chmod 0600 "$TMP/artifacts/"*
# Use the real preflight contract's interface but isolate target inspection.
cat >"$TMP/preflight-mock.py" <<'PY'
import sys
raise SystemExit(0)
PY
# Point the executor's preflight path to a harmless mock within this test tree.
sed "s|PREFLIGHT=.*|PREFLIGHT=\"$TMP/preflight-mock.py\"|" "$SCRIPT" >"$TMP/restore-test.sh"
chmod 0700 "$TMP/restore-test.sh"
# Its ROOT calculation now resolves relative to TMP, so provide a stub preflight and mock tools.
bash "$TMP/restore-test.sh" --artifact-dir "$TMP/artifacts" --database restore_test >"$TMP/success.log"
grep -Fq 'PostgreSQL restore completed' "$TMP/success.log"

# Role-import failure must stop before pg_restore and preserve the no-auto-drop contract.
if MOCK_ROLE_FAIL=1 bash "$TMP/restore-test.sh" --artifact-dir "$TMP/artifacts" --database restore_test >"$TMP/role-fail.log" 2>&1; then
  echo "expected role import failure" >&2; exit 1
fi
grep -Fq 'Some roles may already have been created' "$TMP/role-fail.log"
! grep -Fq 'DROP DATABASE' "$SCRIPT"
! grep -Fq 'DROP ROLE' "$SCRIPT"

# Archive restore failure must report possible partial target state, never auto-clean it.
if MOCK_RESTORE_FAIL=1 bash "$TMP/restore-test.sh" --artifact-dir "$TMP/artifacts" --database restore_test >"$TMP/restore-fail.log" 2>&1; then
  echo "expected archive restore failure" >&2; exit 1
fi
grep -Fq 'partial restore state' "$TMP/restore-fail.log"

echo "PostgreSQL restore executor contract tests passed."
