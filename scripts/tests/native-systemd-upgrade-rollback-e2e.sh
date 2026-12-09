#!/usr/bin/env bash
# Run the production rollback function against a real systemd manager in a
# disposable Debian 13 container. No host unit or production path is touched.
set -Eeuo pipefail

[[ "$EUID" -eq 0 ]] || { echo "root is required; invoke with sudo" >&2; exit 1; }
command -v docker >/dev/null 2>&1
docker info >/dev/null

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
tmp="$(mktemp -d)"
name="s5m-native-rollback-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}-$$"
image="${name}:systemd"
cleanup() {
  status=$?
  if (( status != 0 )); then
    docker logs "$name" >&2 2>/dev/null || true
    docker exec "$name" journalctl -u s5m-server -n 100 --no-pager >&2 2>/dev/null || true
  fi
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker image rm "$image" >/dev/null 2>&1 || true
  rm -rf "$tmp"
  return "$status"
}
trap cleanup EXIT

cat >"$tmp/Dockerfile" <<'DOCKER"
FROM debian:trixie
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv dbus bash coreutils sed grep && rm -rf /var/lib/apt/lists/*
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
DOCKER

echo "[Native rollback E2E] Build isolated Debian 13 systemd container."
docker build -t "$image" "$tmp"
docker run -d --privileged --cgroupns=host --name "$name" \
  --tmpfs /run --tmpfs /run/lock -v /sys/fs/cgroup:/sys/fs/cgroup:rw "$image" >/dev/null

booted=0
for _ in $(seq 1 45); do
  if [[ "$(docker exec "$name" cat /proc/1/comm 2>/dev/null)" == systemd ]]; then booted=1; break; fi
  sleep 2
done
[[ "$booted" == 1 ]] || { echo "Debian 13 systemd PID 1 did not become ready" >&2; exit 1; }
docker exec "$name" systemctl show -p Version >/dev/null
docker cp "$ROOT/scripts/install-server-native.sh" "$name:/tmp/install-server-native.sh"

cat >"$tmp/rollback-inner.sh" <<'INNER'
#!/usr/bin/env bash
set -Eeuo pipefail
[[ "$EUID" -eq 0 ]]
[[ "$(ps -p 1 -o comm= | tr -d ' ')" == systemd ]]
if systemctl list-unit-files s5m-server.service --no-legend 2>/dev/null | grep -q s5m-server; then
  echo "refusing to replace an existing s5m-server unit in the test container" >&2
  exit 1
fi

tmp="$(mktemp -d /tmp/s5m-native-rollback.XXXXXX)"
cleanup() {
  systemctl stop s5m-server >/dev/null 2>&1 || true
  systemctl disable s5m-server >/dev/null 2>&1 || true
  rm -f /run/systemd/system/s5m-server.service
  systemctl daemon-reload >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT

native=/tmp/install-server-native.sh
rollback_source="$tmp/rollback-function.sh"
sed -n '/^restore_previous_binary() {/,/^}/p' "$native" >"$rollback_source"
[[ -s "$rollback_source" ]]
# shellcheck disable=SC1090
source "$rollback_source"
log() { printf '[rollback-e2e] %s\n' "$*" >&2; }

BIN_DIR="$tmp/bin"
BACKUP_DIR="$tmp/releases"
release_backup_dir="$BACKUP_DIR/release"
old="$release_backup_dir/S5M-Server"
old_unit="$release_backup_dir/s5m-server.service"
unit=/run/systemd/system/s5m-server.service
ENV_FILE="$tmp/config.env"
CONFIG_BACKUP="$tmp/config.env.backup"
SYS_ENV="$tmp/runtime.env"
RUNTIME_BACKUP="$tmp/runtime.env.backup"
RUNTIME_WAS_PRESENT=1
binary_was_present=1
unit_was_present=1
mkdir -p "$BIN_DIR" "$release_backup_dir"

cat >"$old" <<'OLD'
#!/usr/bin/env bash
echo old-release > "${S5M_TEST_MARKER:?}"
exec /usr/bin/sleep 600
OLD
chmod 0755 "$old"
cat >"$BIN_DIR/S5M-Server" <<'BROKEN'
#!/usr/bin/env bash
exit 42
BROKEN
chmod 0755 "$BIN_DIR/S5M-Server"

printf 'old-config\n' >"$CONFIG_BACKUP"
printf 'new-config\n' >"$ENV_FILE"
printf 'old-runtime\n' >"$RUNTIME_BACKUP"
printf 'new-runtime\n' >"$SYS_ENV"
chmod 0600 "$CONFIG_BACKUP" "$ENV_FILE" "$RUNTIME_BACKUP" "$SYS_ENV"
cat >"$old_unit" <<UNIT
[Unit]
Description=S5M Native rollback E2E fixture
After=network.target
[Service]
Type=simple
ExecStart=$BIN_DIR/S5M-Server
Environment=S5M_TEST_MARKER=$tmp/started-release
Restart=no
TimeoutStopSec=3
UNIT
install -o root -g root -m 0644 "$old_unit" "$unit"
systemctl daemon-reload

# Simulate an upgraded binary that exits immediately and leaves the unit failed.
systemctl start s5m-server || true
failed=0
for _ in $(seq 1 10); do
  state="$(systemctl show s5m-server --property=ActiveState --value)"
  sub="$(systemctl show s5m-server --property=SubState --value)"
  if [[ "$state" == failed || "$sub" == failed ]]; then failed=1; break; fi
  sleep 1
done
[[ "$failed" == 1 ]] || { systemctl status s5m-server --no-pager >&2 || true; echo "broken candidate did not enter failed state" >&2; exit 1; }

# Execute the exact restore_previous_binary function with real install/systemctl.
restore_previous_binary
systemctl is-active --quiet s5m-server
for _ in $(seq 1 10); do
  [[ -f "$tmp/started-release" ]] && break
  sleep 1
done
[[ "$(cat "$tmp/started-release")" == old-release ]]
[[ "$(cat "$BIN_DIR/S5M-Server" | tail -n 1)" == 'exec /usr/bin/sleep 600' ]]
[[ "$(cat "$ENV_FILE")" == old-config ]]
[[ "$(cat "$SYS_ENV")" == old-runtime ]]
[[ "$(stat -c %a "$ENV_FILE")" == 600 ]]
[[ "$(stat -c %a "$SYS_ENV")" == 600 ]]
systemctl show s5m-server --property=ExecStart --value | grep -Fq "$BIN_DIR/S5M-Server"
echo "Real systemd Native upgrade rollback E2E passed."
INNER
docker cp "$tmp/rollback-inner.sh" "$name:/tmp/rollback-inner.sh"
docker exec "$name" chmod 0700 /tmp/rollback-inner.sh
echo "[Native rollback E2E] Execute production rollback function under real systemd."
docker exec "$name" bash -Eeuo pipefail /tmp/rollback-inner.sh
echo "Debian 13 real systemd upgrade rollback E2E passed."
