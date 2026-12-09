#!/usr/bin/env bash
set -Eeuo pipefail

[[ "$EUID" -eq 0 ]] || { echo "root is required; invoke with sudo" >&2; exit 1; }
command -v docker >/dev/null 2>&1
docker info >/dev/null

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
tmp="$(mktemp -d)"
name="s5m-native-e2e-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}-$$"
image="${name}:systemd"
cleanup() {
  status=$?
  if (( status != 0 )); then
    docker logs "$name" >&2 2>/dev/null || true
    docker exec "$name" journalctl -u s5m-server -n 120 --no-pager >&2 2>/dev/null || true
  fi
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker image rm "$image" >/dev/null 2>&1 || true
  rm -rf "$tmp"
  return "$status"
}
trap cleanup EXIT

cat >"$tmp/Dockerfile" <<'DOCKER'
FROM debian:trixie
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv dbus ca-certificates && rm -rf /var/lib/apt/lists/*
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
DOCKER

echo "[Native E2E] Build isolated Debian 13 systemd test image."
docker build -t "$image" "$tmp"
docker run -d --privileged --cgroupns=host --name "$name" \
  --tmpfs /run --tmpfs /run/lock \
  -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  "$image" >/dev/null

booted=0
for _ in $(seq 1 45); do
  if [[ "$(docker exec "$name" cat /proc/1/comm 2>/dev/null)" == systemd ]]; then
    booted=1
    break
  fi
  sleep 2
done
[[ "$booted" == 1 ]] || { echo "Debian 13 systemd PID 1 did not become ready" >&2; exit 1; }
docker exec "$name" systemctl show -p Version >/dev/null

echo "[Native E2E] Copy the actual repository into the isolated Debian 13 container."
docker exec "$name" install -d -o root -g root -m 0755 /usr/local/src
docker cp "$ROOT" "$name:/usr/local/src/"
docker exec "$name" bash -Eeuo pipefail -c 'cd /usr/local/src/S5M-Server && install -d -o root -g root -m 0750 /etc/s5m-server && install -o root -g root -m 0600 server/.env.example /etc/s5m-server/config.env'
cat >"$tmp/configure-server-domain.sh" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
exit 0
SH
docker cp "$tmp/configure-server-domain.sh" "$name:/usr/local/src/S5M-Server/scripts/lib/configure-server-domain.sh"
docker exec "$name" chmod 0755 /usr/local/src/S5M-Server/scripts/lib/configure-server-domain.sh

echo "[Native E2E] Run the actual Native installer on Debian 13."
docker exec "$name" bash -Eeuo pipefail -c 'cd /usr/local/src/S5M-Server && bash scripts/install-server.sh'

echo "[Native E2E] Verify systemd service, PostgreSQL roles, permissions and loopback health."
docker exec "$name" bash -Eeuo pipefail -c '
  systemctl is-active --quiet s5m-server
  systemctl is-enabled --quiet s5m-server
  [[ "$(cat /etc/s5m-server/deployment-mode)" == native ]]
  [[ "$(stat -c %a /etc/s5m-server/config.env)" == 600 ]]
  [[ "$(stat -c %a /etc/s5m-server/runtime.env)" == 600 ]]
  [[ "$(stat -c %U:%G /etc/s5m-server/runtime.env)" == root:root ]]
  ! command -v docker >/dev/null 2>&1
  ss -ltnH | grep -Fq "127.0.0.1:18086"
  curl -fsS --max-time 10 http://127.0.0.1:18086/api/v1/health | python3 -c "import json,sys; d=json.load(sys.stdin); assert d.get(\"status\")==\"ok\" and d.get(\"database\")==\"ok\""
  runuser -u postgres -- psql -X -Atq -v app_role=s5m_agent_smartdns_app -v maintenance_role=s5m_agent_smartdns_maintenance -c "SELECT count(*) FROM pg_roles WHERE rolname IN (:'app_role', :'maintenance_role')" | grep -Fx 2
  runuser -u postgres -- psql -X -Atq -v app_database=s5m_agent_smartdns -c "SELECT count(*) FROM pg_database WHERE datname=:'app_database'" | grep -Fx 1
'

echo "[Native E2E] Restart the real systemd unit and verify application/database recovery."
docker exec "$name" systemctl restart s5m-server
recovered=0
for _ in $(seq 1 45); do
  if docker exec "$name" curl -fsS --max-time 3 http://127.0.0.1:18086/api/v1/health 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("status") == "ok" and d.get("database") == "ok" else 1)' >/dev/null 2>&1; then
    recovered=1
    break
  fi
  sleep 2
done
[[ "$recovered" == 1 ]] || { echo "Native service did not recover after systemd restart" >&2; exit 1; }

docker exec "$name" bash -Eeuo pipefail -c '
  systemctl is-active --quiet s5m-server
  journalctl -u s5m-server -n 30 --no-pager >/dev/null
  test -x /opt/S5M-Server/bin/S5M-Server
  test -d /var/backups/s5m-server/database
  test -d /var/backups/s5m-server/releases
'
echo "Real Debian 13 Native installer + PostgreSQL 17 + systemd E2E passed."
