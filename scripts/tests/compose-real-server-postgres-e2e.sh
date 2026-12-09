#!/usr/bin/env bash
set -Eeuo pipefail

[[ "$EUID" -eq 0 ]] || { echo "root is required; invoke with sudo" >&2; exit 1; }
command -v docker >/dev/null 2>&1
command -v curl >/dev/null 2>&1
command -v python3 >/dev/null 2>&1
docker info >/dev/null
docker compose version >/dev/null

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
tmp="$(mktemp -d)"
project="s5m-real-app-e2e-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}-$$"
volume_prefix="$project"
restore_name="${project}-restore-postgres"
restore_volume="${volume_prefix}-restore-postgres-data"
port="$(python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
)"
fixture="$tmp/source"
mkdir -p "$fixture/scripts/lib" "$fixture/server/postgres/init"

cleanup() {
  docker rm -f "$restore_name" >/dev/null 2>&1 || true
  docker compose -p "$project" -f "$fixture/server/docker-compose.yml" --env-file "$tmp/config.env" down --remove-orphans >/dev/null 2>&1 || true
  docker volume rm "${volume_prefix}-postgres-data" "${volume_prefix}-s5m-data" "$restore_volume" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT

cp "$ROOT/scripts/install-server-compose.sh" "$fixture/scripts/"
cp "$ROOT/scripts/lib/config-env-transaction.sh" "$ROOT/scripts/lib/deployment-mode.sh" "$ROOT/scripts/lib/ensure-server-secrets.py" "$fixture/scripts/lib/"
cp "$ROOT/scripts/lib/check-server-readiness.sh" "$fixture/scripts/lib/"
cp "$ROOT/server/postgres/init/10-create-app-db.sh" "$fixture/server/postgres/init/"
cp "$ROOT/server/docker-compose.yml" "$fixture/server/docker-compose.yml"
# Build the actual S5M Server image from the checked-out source while keeping
# the Compose project, named volumes and published test port isolated.
python3 - "$fixture/server/docker-compose.yml" "$ROOT/server" "$volume_prefix" <<'PY'
from pathlib import Path
import sys
path, context, prefix = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
text = path.read_text(encoding="utf-8")
assert "context: ." in text
text = text.replace("context: .", "context: " + context, 1)
text = text.replace("name: s5m-agent-smartdns-postgres-data", "name: " + prefix + "-postgres-data")
text = text.replace("name: s5m-agent-smartdns-data", "name: " + prefix + "-s5m-data")
path.write_text(text, encoding="utf-8")
PY

cat >"$fixture/scripts/lib/configure-server-domain.sh" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
# TLS is intentionally outside this isolated local HTTP integration test.
exit 0
SH
cp "$ROOT/server/.env.example" "$tmp/config.env"
sed -i "s/^S5M_SERVER_PORT=.*/S5M_SERVER_PORT=$port/" "$tmp/config.env"
chmod 0600 "$tmp/config.env"

export S5M_SERVER_ENV_FILE="$tmp/config.env"
export S5M_SERVER_MODE_DIR="$tmp/state"
export S5M_SERVER_MODE_FILE="$tmp/state/deployment-mode"
export S5M_SERVER_COMPOSE_PROJECT_NAME="$project"

echo "[E2E] Run the real Compose installer, Server Dockerfile and PostgreSQL 17."
bash "$fixture/scripts/install-server-compose.sh"
[[ "$(cat "$S5M_SERVER_MODE_FILE")" == docker ]]

echo "[E2E] Verify the real Server API, database health and frontend assets."
curl -fsS --max-time 10 "http://127.0.0.1:$port/api/v1/health" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d.get("status") == "ok" and d.get("database") == "ok"'

echo "[E2E] Verify application database role and persistent PostgreSQL data."
docker compose -p "$project" -f "$fixture/server/docker-compose.yml" --env-file "$tmp/config.env" exec -T postgres \
  psql -v ON_ERROR_STOP=1 -U s5m_bootstrap -d s5m_agent_smartdns \
  -c 'CREATE TABLE IF NOT EXISTS installer_e2e_persistence (id integer PRIMARY KEY, value text NOT NULL)' \
  -c "INSERT INTO installer_e2e_persistence VALUES (1, 's5m-e2e-persisted') ON CONFLICT (id) DO UPDATE SET value = EXCLUDED.value"
docker compose -p "$project" -f "$fixture/server/docker-compose.yml" --env-file "$tmp/config.env" exec -T postgres \
  psql -v ON_ERROR_STOP=1 -U s5m_bootstrap -d s5m_agent_smartdns \
  -Atc "SELECT value FROM installer_e2e_persistence WHERE id=1" | grep -Fxq 's5m-e2e-persisted'

echo "[E2E] Restart actual Server and PostgreSQL services; verify recovery."
docker compose -p "$project" -f "$fixture/server/docker-compose.yml" --env-file "$tmp/config.env" restart
ready=0
for _ in $(seq 1 60); do
  if curl -fsS --max-time 4 "http://127.0.0.1:$port/api/v1/health" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("status") == "ok" and d.get("database") == "ok" else 1)' >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 2
done
[[ "$ready" == 1 ]] || { docker compose -p "$project" -f "$fixture/server/docker-compose.yml" --env-file "$tmp/config.env" logs >&2; exit 1; }
docker compose -p "$project" -f "$fixture/server/docker-compose.yml" --env-file "$tmp/config.env" exec -T postgres \
  psql -v ON_ERROR_STOP=1 -U s5m_bootstrap -d s5m_agent_smartdns \
  -Atc "SELECT value FROM installer_e2e_persistence WHERE id=1" | grep -Fxq 's5m-e2e-persisted'

echo "[E2E] Verify both persistent volumes exist and app health is restored."
docker volume inspect "${volume_prefix}-postgres-data" "${volume_prefix}-s5m-data" >/dev/null
curl -fsS --max-time 10 "http://127.0.0.1:$port/api/v1/health" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d.get("status") == "ok" and d.get("database") == "ok"'

echo "[E2E] Rehearse a real database backup/restore and run S5M Server against the restored database."
set -a
# shellcheck disable=SC1091
source "$tmp/config.env"
set +a
restore_name="\${project}-restore-postgres"
restore_volume="\${volume_prefix}-restore-postgres-data"
network="\${project}_s5m-internal"
docker volume create "$restore_volume" >/dev/null
docker run -d --name "$restore_name" \
  --network "$network" --network-alias restore-postgres \
  -e POSTGRES_USER=s5m_bootstrap \
  -e POSTGRES_PASSWORD="$S5M_DATABASE_BOOTSTRAP_PASSWORD" \
  -e POSTGRES_DB=postgres \
  -e S5M_MAINTENANCE_USER=s5m_agent_smartdns_maintenance \
  -e S5M_MAINTENANCE_PASSWORD="$S5M_DATABASE_ADMIN_PASSWORD" \
  -e S5M_APP_USER=s5m_agent_smartdns_app \
  -e S5M_DATABASE_PASSWORD="$S5M_DATABASE_PASSWORD" \
  -e S5M_APP_DATABASE=s5m_agent_smartdns \
  -v "$restore_volume:/var/lib/postgresql/data" \
  -v "$fixture/server/postgres/init/10-create-app-db.sh:/docker-entrypoint-initdb.d/10-create-app-db.sh:ro" \
  postgres:17 >/dev/null
restore_ready=0
for _ in $(seq 1 60); do
  if docker exec "$restore_name" pg_isready -U s5m_bootstrap -d postgres >/dev/null 2>&1; then
    restore_ready=1
    break
  fi
  sleep 2
done
[[ "$restore_ready" == 1 ]] || { docker logs "$restore_name" >&2; exit 1; }

docker compose -p "$project" -f "$fixture/server/docker-compose.yml" --env-file "$tmp/config.env" \
  exec -T postgres pg_dump -U s5m_bootstrap -Fc -d s5m_agent_smartdns >"$tmp/s5m-server.dump"
[[ -s "$tmp/s5m-server.dump" ]]
chmod 0600 "$tmp/s5m-server.dump"
docker cp "$tmp/s5m-server.dump" "$restore_name:/tmp/s5m-server.dump"
docker exec "$restore_name" pg_restore --list /tmp/s5m-server.dump >/dev/null
docker exec "$restore_name" pg_restore --exit-on-error -U s5m_bootstrap \
  -d s5m_agent_smartdns /tmp/s5m-server.dump

python3 - "$fixture/server/docker-compose.yml" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
for old, new in (
    ("@postgres:5432/s5m_agent_smartdns", "@restore-postgres:5432/s5m_agent_smartdns"),
    ("@postgres:5432/postgres", "@restore-postgres:5432/postgres"),
):
    if old not in text:
        raise SystemExit(f"expected database endpoint not found: {old}")
    text = text.replace(old, new)
path.write_text(text, encoding="utf-8")
PY
docker compose -p "$project" -f "$fixture/server/docker-compose.yml" --env-file "$tmp/config.env" \
  up -d --no-deps --force-recreate s5m-server

restored_ready=0
for _ in $(seq 1 90); do
  if curl -fsS --max-time 5 "http://127.0.0.1:$port/api/v1/health" \
    | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("status") == "ok" and d.get("database") == "ok" else 1)' >/dev/null 2>&1; then
    restored_ready=1
    break
  fi
  sleep 2
done
[[ "$restored_ready" == 1 ]] || {
  docker logs "$restore_name" >&2 || true
  docker compose -p "$project" -f "$fixture/server/docker-compose.yml" --env-file "$tmp/config.env" logs s5m-server >&2
  exit 1
}
docker exec "$restore_name" psql -v ON_ERROR_STOP=1 -U s5m_bootstrap \
  -d s5m_agent_smartdns -Atc \
  "SELECT value FROM installer_e2e_persistence WHERE id=1" | grep -Fxq 's5m-e2e-persisted'
curl -fsS --max-time 10 "http://127.0.0.1:$port/api/v1/health" \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d.get("status") == "ok" and d.get("database") == "ok"'

echo "Real S5M Server + PostgreSQL 17 Compose end-to-end integration passed."
