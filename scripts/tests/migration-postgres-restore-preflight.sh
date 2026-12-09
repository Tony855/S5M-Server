#!/usr/bin/env bash
set -Eeuo pipefail
[[ "$EUID" -eq 0 ]] || { echo "root is required" >&2; exit 1; }
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -m 0700 "$tmp/bin" "$tmp/artifacts"
export PATH="$tmp/bin:$PATH"
cat >"$tmp/bin/pg_restore" <<'MOCK'
#!/usr/bin/env bash
[[ "$1" == --list && -s "$2" ]]
MOCK
cat >"$tmp/bin/psql" <<'MOCK'
#!/usr/bin/env bash
printf '%s\n' "$MOCK_PSQL_JSON"
MOCK
chmod 0755 "$tmp/bin/pg_restore" "$tmp/bin/psql"
printf 'archive-fixture\n' >"$tmp/artifacts/database.dump"
printf 'CREATE ROLE app_role;\n' >"$tmp/artifacts/roles.sql"
cat >"$tmp/artifacts/inventory.json" <<'JSON'
{"schema":1,"server_version_num":170005,"database":"s5m_agent_smartdns","roles":[{"name":"postgres"},{"name":"pg_monitor"},{"name":"s5m_agent_smartdns_app"}]}
JSON
chmod 0600 "$tmp/artifacts/"*
export MOCK_PSQL_JSON='{"server_version_num":170005,"is_superuser":true,"database_exists":false,"roles":[]}'

python3 "$ROOT/scripts/s5m-migration-postgres-restore-preflight.py" \
  --artifact-dir "$tmp/artifacts" --database s5m_agent_smartdns --host 127.0.0.1 --port 5432 --user postgres \
  >"$tmp/pass.log"
grep -Fq 'Read-only restore preflight passed' "$tmp/pass.log"

export MOCK_PSQL_JSON='{"server_version_num":160005,"is_superuser":true,"database_exists":false,"roles":[]}'
if python3 "$ROOT/scripts/s5m-migration-postgres-restore-preflight.py" --artifact-dir "$tmp/artifacts" --database s5m_agent_smartdns >/dev/null 2>&1; then
  echo "expected PostgreSQL major-version mismatch to fail" >&2; exit 1
fi

export MOCK_PSQL_JSON='{"server_version_num":170005,"is_superuser":true,"database_exists":true,"roles":[]}'
if python3 "$ROOT/scripts/s5m-migration-postgres-restore-preflight.py" --artifact-dir "$tmp/artifacts" --database s5m_agent_smartdns >/dev/null 2>&1; then
  echo "expected existing target database to fail" >&2; exit 1
fi

export MOCK_PSQL_JSON='{"server_version_num":170005,"is_superuser":true,"database_exists":false,"roles":["s5m_agent_smartdns_app"]}'
if python3 "$ROOT/scripts/s5m-migration-postgres-restore-preflight.py" --artifact-dir "$tmp/artifacts" --database s5m_agent_smartdns >/dev/null 2>&1; then
  echo "expected custom-role collision to fail" >&2; exit 1
fi

export MOCK_PSQL_JSON='{"server_version_num":170005,"is_superuser":false,"database_exists":false,"roles":[]}'
if python3 "$ROOT/scripts/s5m-migration-postgres-restore-preflight.py" --artifact-dir "$tmp/artifacts" --database s5m_agent_smartdns >/dev/null 2>&1; then
  echo "expected non-superuser target to fail" >&2; exit 1
fi

chmod 0644 "$tmp/artifacts/roles.sql"
if python3 "$ROOT/scripts/s5m-migration-postgres-restore-preflight.py" --artifact-dir "$tmp/artifacts" --database s5m_agent_smartdns >/dev/null 2>&1; then
  echo "expected insecure artifact permissions to fail" >&2; exit 1
fi

echo "PostgreSQL restore target preflight contract tests passed."
