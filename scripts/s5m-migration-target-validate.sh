#!/usr/bin/env bash
# Read-only acceptance of a restored Native or Compose migration target.
# Never changes deployment markers, services, containers, databases or files.
set -Eeuo pipefail
umask 077

TARGET=""
COMPOSE_FILE="${S5M_SERVER_COMPOSE_FILE:-/opt/S5M-Server/server/docker-compose.yml}"
PROJECT_NAME="${S5M_SERVER_COMPOSE_PROJECT_NAME:-s5m-agent-smartdns}"
HEALTH_URL="http://127.0.0.1:18086/api/v1/health"
failures=0

usage() {
  cat <<'USAGE'
Usage: sudo bash scripts/s5m-migration-target-validate.sh --target native|docker

Read-only validation of a restored migration target.
Requires PostgreSQL and S5M Server to be healthy and the API health endpoint
to report {"status":"ok","database":"ok"} at 127.0.0.1:18086.
This does not authorize cutover or change deployment state.
USAGE
}
fail() { printf '[FAIL] %s\n' "$*" >&2; failures=$((failures + 1)); }
pass() { printf '[ OK ] %s\n' "$*"; }

while (($#)); do
  case "$1" in
    --target)
      (($# >= 2)) || { usage >&2; exit 2; }
      TARGET="$2"; shift 2 ;;
    --help|-h) usage; exit 0 ;;
    *) printf 'Unknown argument: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done
[[ "$EUID" -eq 0 ]] || { printf 'Run as root to inspect service and container metadata.\n' >&2; exit 2; }
[[ "$TARGET" == native || "$TARGET" == docker ]] || { usage >&2; exit 2; }

case "$TARGET" in
  native)
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet s5m-server; then
      pass "Native S5M Server systemd unit is active"
    else
      fail "Native S5M Server systemd unit is not active"
    fi
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet postgresql; then
      pass "PostgreSQL systemd service is active"
    else
      fail "PostgreSQL systemd service is not active"
    fi
    if command -v pg_lsclusters >/dev/null 2>&1 &&
       pg_lsclusters --no-header | awk 'NF { found=1; if ($4 != "online") bad=1 } END { exit (!found || bad) }'; then
      pass "All discovered PostgreSQL clusters are online"
    else
      fail "PostgreSQL cluster inventory is empty or contains an offline cluster"
    fi
    if command -v ss >/dev/null 2>&1 &&
       ss -ltnH | awk '$4 == "127.0.0.1:18086" { found=1 } END { exit !found }'; then
      pass "Native API listens on 127.0.0.1:18086"
    else
      fail "Native API is not bound to 127.0.0.1:18086"
    fi
    ;;
  docker)
    if [[ -L "$COMPOSE_FILE" || ! -f "$COMPOSE_FILE" ]]; then
      fail "Compose file is missing, non-regular, or a symlink"
    elif ! [[ "$PROJECT_NAME" =~ ^[a-z0-9][a-z0-9_-]{0,62}$ ]]; then
      fail "Compose project name is invalid"
    elif ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1 ||
         ! docker compose version >/dev/null 2>&1; then
      fail "Docker daemon or Compose v2 is unavailable"
    else
      inventory="$(docker compose --project-directory "$(dirname "$COMPOSE_FILE")" -f "$COMPOSE_FILE" -p "$PROJECT_NAME" ps --format json 2>/dev/null)" || inventory=""
      if [[ -n "$inventory" ]] && printf '%s\n' "$inventory" | python3 -c '
import json, sys
raw = sys.stdin.read().strip()
try:
    rows = json.loads(raw)
except json.JSONDecodeError:
    rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
if isinstance(rows, dict):
    rows = [rows]
services = {row.get("Service"): row for row in rows if isinstance(row, dict)}
for name in ("postgres", "s5m-server"):
    row = services.get(name)
    if not row or str(row.get("State", "")).lower() != "running":
        raise SystemExit(1)
    if str(row.get("Health", "")).lower() != "healthy":
        raise SystemExit(1)
' >/dev/null 2>&1; then
        pass "Compose PostgreSQL and S5M Server are running and healthy"
      else
        fail "Compose PostgreSQL and S5M Server must both be running and healthy"
      fi
      published="$(docker compose --project-directory "$(dirname "$COMPOSE_FILE")" -f "$COMPOSE_FILE" -p "$PROJECT_NAME" port s5m-server 8080 2>/dev/null || true)"
      if [[ "$published" == "127.0.0.1:18086" ]]; then
        pass "Compose API is published only on 127.0.0.1:18086"
      else
        fail "Compose API binding must be exactly 127.0.0.1:18086"
      fi
    fi
    ;;
esac

if command -v curl >/dev/null 2>&1; then
  health="$(curl --noproxy '*' --fail --silent --show-error --max-time 5 --max-redirs 0 "$HEALTH_URL" 2>/dev/null)" || health=""
  if [[ -n "$health" ]] && printf '%s' "$health" | python3 -c '
import json, sys
try:
    body = json.load(sys.stdin)
except (json.JSONDecodeError, UnicodeError):
    raise SystemExit(1)
raise SystemExit(0 if body == {"status": "ok", "database": "ok"} else 1)
' >/dev/null 2>&1; then
    pass "API health endpoint confirms application and database readiness"
  else
    fail "API health endpoint did not confirm status=ok and database=ok"
  fi
else
  fail "curl is unavailable for API health validation"
fi

printf '\n'
if (( failures == 0 )); then
  printf '[RESULT] Target runtime validation passed for %s.\n' "$TARGET"
  printf '[RESULT] This is a readiness check only; it does not freeze writes or authorize cutover.\n'
else
  printf '[RESULT] Target runtime validation failed: %s issue(s). Do not cut over.\n' "$failures" >&2
  exit 1
fi
