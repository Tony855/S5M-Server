#!/usr/bin/env bash
set -Eeuo pipefail

[[ "$EUID" -eq 0 ]] || { echo "root is required for the isolated Docker integration test" >&2; exit 1; }
command -v docker >/dev/null 2>&1
command -v curl >/dev/null 2>&1
docker info >/dev/null
docker compose version >/dev/null

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
tmp="$(mktemp -d)"
project="s5m-installer-e2e-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}-$$"
volume_prefix="$project"
port="$(python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
)"
fixture="$tmp/source"
mkdir -p "$fixture/scripts/lib" "$fixture/server"
cleanup() {
  docker compose -p "$project" -f "$fixture/server/docker-compose.yml" --env-file "$tmp/config.env" down --remove-orphans >/dev/null 2>&1 || true
  docker volume rm "${volume_prefix}-postgres-data" "${volume_prefix}-server-data" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT

cp "$ROOT/scripts/install-server-compose.sh" "$fixture/scripts/"
cp "$ROOT/scripts/lib/config-env-transaction.sh" "$ROOT/scripts/lib/deployment-mode.sh" "$ROOT/scripts/lib/ensure-server-secrets.py" "$fixture/scripts/lib/"
cp "$ROOT/server/.env.example" "$tmp/config.env"
sed -i "s/^S5M_SERVER_PORT=.*/S5M_SERVER_PORT=$port/" "$tmp/config.env"

# A small HTTP fixture replaces the application image while keeping the real
# installer, Docker daemon, Compose engine, networks, health checks and volumes.
write_compose() {
  local server_command="$1"
  cat >"$fixture/server/docker-compose.yml" <<YAML
services:
  postgres:
    image: alpine:3.20
    command: ["sh", "-c", "while :; do sleep 3600; done"]
    healthcheck:
      test: ["CMD", "true"]
      interval: 2s
      timeout: 1s
      retries: 5
    volumes:
      - postgres-data:/persistent
  s5m-server:
    image: alpine:3.20
    command: ["sh", "-c", "$server_command"]
    ports:
      - "127.0.0.1:${port}:8080"
    depends_on:
      postgres:
        condition: service_healthy
    volumes:
      - server-data:/data
    healthcheck:
      test: ["CMD-SHELL", "wget -q -O /dev/null http://127.0.0.1:8080/api/v1/health"]
      interval: 2s
      timeout: 1s
      retries: 5
YAML
  cat >>"$fixture/server/docker-compose.yml" <<YAML
volumes:
  postgres-data:
    name: ${volume_prefix}-postgres-data
  server-data:
    name: ${volume_prefix}-server-data
YAML
}

write_compose "mkdir -p /www/api/v1; printf '{\\"status\\":\\"ok\\",\\"database\\":\\"ok\\"}' >/www/api/v1/health; exec busybox httpd -f -p 8080 -h /www"
cat >"$fixture/scripts/lib/configure-server-domain.sh" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
exit 0
SH
cat >"$fixture/scripts/lib/check-server-readiness.sh" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
exit 0
SH

export S5M_SERVER_ENV_FILE="$tmp/config.env"
export S5M_SERVER_MODE_DIR="$tmp/state"
export S5M_SERVER_MODE_FILE="$tmp/state/deployment-mode"
export S5M_SERVER_COMPOSE_PROJECT_NAME="$project"
export S5M_TEST_VOLUME_PREFIX="$volume_prefix"
export TEST_VOLUME_PREFIX="$volume_prefix"

bash "$fixture/scripts/install-server-compose.sh"

[[ "$(cat "$S5M_SERVER_MODE_FILE")" == docker ]]
curl -fsS --max-time 4 "http://127.0.0.1:$port/api/v1/health" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d == {"status":"ok","database":"ok"}'
for volume in "${volume_prefix}-postgres-data" "${volume_prefix}-server-data"; do
  docker volume inspect "$volume" >/dev/null
  docker run --rm -v "$volume:/persistent" alpine:3.20 sh -c 'printf s5m-installer-sentinel >/persistent/sentinel'
done
echo "Real Compose installer success path passed."

# Force the actual Compose-managed service to exit after a previously healthy
# install. The installer must report failure but retain both named volumes and
# their data; it must not run destructive down/rm/volume cleanup.
write_compose "exit 17"
if bash "$fixture/scripts/install-server-compose.sh" >"$tmp/failure.log" 2>&1; then
  echo "expected the real-daemon failure scenario to fail" >&2
  exit 1
fi
grep -Fq "健康检查未通过" "$tmp/failure.log"
for volume in "${volume_prefix}-postgres-data" "${volume_prefix}-server-data"; do
  docker volume inspect "$volume" >/dev/null
  value="$(docker run --rm -v "$volume:/persistent" alpine:3.20 cat /persistent/sentinel)"
  [[ "$value" == s5m-installer-sentinel ]]
done
[[ "$(cat "$S5M_SERVER_MODE_FILE")" == docker ]]
echo "Real Compose installer failure path retained both named volumes and sentinel data."
echo "Compose installer real Docker-daemon integration tests passed."
