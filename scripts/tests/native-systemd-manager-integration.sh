#!/usr/bin/env bash
# Exercise the host systemd manager with an isolated transient-on-disk service.
# No S5M production unit, binary, account, database, or service is touched.
set -Eeuo pipefail

for binary in systemctl systemd-analyze; do
  command -v "$binary" >/dev/null 2>&1 || { echo "missing required command: $binary" >&2; exit 1; }
done
[[ "$(ps -p 1 -o comm= | tr -d ' ')" == systemd ]] || {
  echo "PID 1 is not systemd; refusing to substitute a mock manager." >&2
  exit 1
}
[[ "$EUID" -eq 0 ]] || { echo "systemd integration test must run as root" >&2; exit 1; }

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
tmp="$(mktemp -d /tmp/s5m-systemd-integration.XXXXXX)"
unit_name="s5m-systemd-integration-${GITHUB_RUN_ID:-local}-$$.service"
unit_path="/run/systemd/system/$unit_name"
counter="$tmp/start-count"
recovered="$tmp/recovered"
helper="$tmp/service-helper.sh"
cleanup() {
  systemctl stop "$unit_name" >/dev/null 2>&1 || true
  systemctl disable "$unit_name" >/dev/null 2>&1 || true
  rm -f "$unit_path"
  systemctl daemon-reload >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT

# Validate the real S5M unit's directives after replacing only deployment-bound
# identity/path values with isolated runner fixtures. The hardening directives
# and service semantics remain byte-for-byte unchanged.
sed \
  -e 's#^User=s5m-server$#User=root#' \
  -e 's#^Group=s5m-server$#Group=root#' \
  -e '/^SupplementaryGroups=/d' \
  -e "s#^EnvironmentFile=.*#EnvironmentFile=$tmp/runtime.env#" \
  -e "s#^ExecStart=.*#ExecStart=$helper#" \
  -e "s#^ReadWritePaths=.*#ReadWritePaths=$tmp#" \
  "$ROOT/server/systemd/s5m-server.service" >"$tmp/s5m-server-verified.service"
cat >"$tmp/config.env" <<'CONFIG'
S5M_SERVER_PORT=18086
S5M_ADMIN_USER=admin
S5M_ADMIN_PASSWORD="systemd test \"quoted\" value and backslash \\ marker"
S5M_JWT_SECRET=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
S5M_DATABASE_PASSWORD=1111111111111111111111111111111111111111111111111111111111111111
S5M_DATABASE_ADMIN_PASSWORD=2222222222222222222222222222222222222222222222222222222222222222
CONFIG
chmod 0600 "$tmp/config.env"
python3 "$ROOT/scripts/lib/generate-server-runtime-env.py" "$tmp/config.env" "$tmp/runtime.env" "$tmp/backups"
printf 'S5M_TEST_COUNTER="%s"\nS5M_TEST_RECOVERED="%s"\nS5M_TEST_ENV_MISMATCH="%s"\n' "$counter" "$recovered" "$tmp/env-mismatch" >>"$tmp/runtime.env"
cat >"$helper" <<'HELPER'
#!/usr/bin/env bash
set -Eeuo pipefail
if [[ "$S5M_ADMIN_PASSWORD" != 'systemd test "quoted" value and backslash \\ marker' ]]; then
  printf '%q\n' "$S5M_ADMIN_PASSWORD" >"$S5M_TEST_ENV_MISMATCH"
  exit 99
fi
count_file="$S5M_TEST_COUNTER"
count=0
[[ ! -f "$count_file" ]] || count="$(cat "$count_file")"
count=$((count + 1))
printf '%s\n' "$count" >"$count_file"
if (( count == 1 )); then
  exit 17
fi
touch "$S5M_TEST_RECOVERED"
exec /usr/bin/sleep 300
HELPER
chmod 0755 "$helper"
export S5M_TEST_COUNTER="$counter" S5M_TEST_RECOVERED="$recovered"
# systemd-analyze verifies the real service template with deployment paths
# redirected to disposable fixtures.
systemd-analyze verify "$tmp/s5m-server-verified.service"

cat >"$unit_path" <<UNIT
[Unit]
Description=S5M isolated systemd integration test
[Service]
Type=simple
ExecStart=$helper
EnvironmentFile=$tmp/runtime.env
Restart=on-failure
RestartSec=1s
TimeoutStopSec=5s
UNIT
systemctl daemon-reload
systemctl start "$unit_name"
deadline=$((SECONDS + 20))
while (( SECONDS < deadline )); do
  if [[ -f "$recovered" ]]; then break; fi
  sleep 1
done
if [[ -f "$tmp/env-mismatch" ]]; then
  echo "systemd EnvironmentFile parsed generated credentials unexpectedly: $(cat "$tmp/env-mismatch")" >&2
  exit 1
fi
[[ -f "$recovered" ]] || { systemctl status "$unit_name" --no-pager >&2 || true; echo "systemd Restart=on-failure recovery timed out" >&2; exit 1; }
[[ "$(cat "$counter")" -ge 2 ]] || { echo "service was not restarted by systemd" >&2; exit 1; }
systemctl stop "$unit_name"
[[ "$(systemctl show "$unit_name" --property=ActiveState --value)" == inactive ]]
echo "Native systemd manager integration tests passed."
