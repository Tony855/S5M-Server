#!/usr/bin/env bash
set -Eeuo pipefail
[[ "$EUID" -eq 0 ]] || { echo "root is required" >&2; exit 1; }
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/state"
: >"$tmp/state/compose.yml"
cat >"$tmp/bin/systemctl" <<'SH'
#!/usr/bin/env bash
[[ "$1" == is-active && "$2" == --quiet && ( "$3" == s5m-server || "$3" == postgresql ) ]]
SH
cat >"$tmp/bin/pg_lsclusters" <<'SH'
#!/usr/bin/env bash
printf '17 main 5432 online postgres /var/lib/postgresql/17/main /var/log/postgresql/postgresql-17-main.log\n'
SH
cat >"$tmp/bin/ss" <<'SH'
#!/usr/bin/env bash
printf 'LISTEN 0 4096 127.0.0.1:18086 0.0.0.0:*\n'
SH
cat >"$tmp/bin/curl" <<'SH'
#!/usr/bin/env bash
[[ "$*" == *"127.0.0.1:18086/api/v1/health" ]] || exit 2
printf '%s\n' "${FAKE_HEALTH_BODY:-{\"status\":\"ok\",\"database\":\"ok\"}}"
SH
cat >"$tmp/bin/docker" <<'SH'
#!/usr/bin/env bash
case "$*" in
  info|compose\ version) exit 0 ;;
  *"ps --format json"*)
    state="${FAKE_COMPOSE_STATE:-running}"
    health="${FAKE_COMPOSE_HEALTH:-healthy}"
    printf '[{"Service":"postgres","State":"%s","Health":"%s"},{"Service":"s5m-server","State":"%s","Health":"%s"}]\n' "$state" "$health" "$state" "$health"
    ;;
  *" port s5m-server 8080") printf '%s\n' "${FAKE_COMPOSE_BINDING:-127.0.0.1:18086}" ;;
  *) exit 1 ;;
esac
SH
chmod +x "$tmp/bin/"*
export PATH="$tmp/bin:/usr/bin:/bin"
export S5M_SERVER_COMPOSE_FILE="$tmp/state/compose.yml"
export S5M_SERVER_COMPOSE_PROJECT_NAME="migration-target-test"
tool="$ROOT/scripts/s5m-migration-target-validate.sh"

output="$(bash "$tool" --target native)"
grep -Fq 'Target runtime validation passed for native' <<<"$output"
output="$(bash "$tool" --target docker)"
grep -Fq 'Target runtime validation passed for docker' <<<"$output"

export FAKE_HEALTH_BODY='{"status":"ok","database":"unavailable"}'
if bash "$tool" --target native >"$tmp/health-fail.log" 2>&1; then
  echo "unhealthy API response unexpectedly passed" >&2; exit 1
fi
grep -Fq 'API health endpoint did not confirm' "$tmp/health-fail.log"

unset FAKE_HEALTH_BODY
export FAKE_COMPOSE_BINDING='0.0.0.0:18086'
if bash "$tool" --target docker >"$tmp/bind-fail.log" 2>&1; then
  echo "public Compose binding unexpectedly passed" >&2; exit 1
fi
grep -Fq 'binding must be exactly 127.0.0.1:18086' "$tmp/bind-fail.log"

export FAKE_COMPOSE_BINDING='127.0.0.1:18086'
export FAKE_COMPOSE_HEALTH='unhealthy'
if bash "$tool" --target docker >"$tmp/container-fail.log" 2>&1; then
  echo "unhealthy Compose services unexpectedly passed" >&2; exit 1
fi
grep -Fq 'must both be running and healthy' "$tmp/container-fail.log"

echo "Migration target runtime validation tests passed."
