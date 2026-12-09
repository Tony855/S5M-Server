#!/usr/bin/env bash
# Read-only deployment inventory for a planned Native <-> Compose migration.
# This script never edits files, starts/stops services, pulls images or touches DB data.
set -Eeuo pipefail
umask 077

MODE_DIR="${S5M_SERVER_MODE_DIR:-/etc/s5m-server}"
MODE_FILE="${S5M_SERVER_MODE_FILE:-$MODE_DIR/deployment-mode}"
ENV_FILE="${S5M_SERVER_ENV_FILE:-$MODE_DIR/config.env}"
COMPOSE_FILE="${S5M_SERVER_COMPOSE_FILE:-/opt/S5M-Server/server/docker-compose.yml}"
PROJECT_NAME="${S5M_SERVER_COMPOSE_PROJECT_NAME:-s5m-agent-smartdns}"
EXPECTED_SOURCE=""

usage() {
  cat <<'USAGE'
Usage: sudo bash scripts/s5m-migration-preflight.sh [--source native|docker]

Read-only inventory before planning a deployment-mode migration.
This command does not migrate data and does not authorize a mode switch.
USAGE
}
fail() { printf '[FAIL] %s\n' "$*" >&2; failures=$((failures + 1)); }
pass() { printf '[ OK ] %s\n' "$*"; }
note() { printf '[INFO] %s\n' "$*"; }
failures=0

while (($#)); do
  case "$1" in
    --source)
      (($# >= 2)) || { usage >&2; exit 2; }
      EXPECTED_SOURCE="$2"; shift 2 ;;
    --help|-h) usage; exit 0 ;;
    *) printf 'Unknown argument: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done
[[ -z "$EXPECTED_SOURCE" || "$EXPECTED_SOURCE" == native || "$EXPECTED_SOURCE" == docker ]] || {
  printf 'Invalid --source; expected native or docker.\n' >&2; exit 2;
}
[[ "$EUID" -eq 0 ]] || { printf 'Run as root to inspect service and file ownership metadata.\n' >&2; exit 2; }

note "Read-only migration preflight; no data or deployment state will be changed."
if [[ -L "$MODE_DIR" || -L "$MODE_FILE" ]]; then
  fail "deployment mode directory or marker is a symlink"
elif [[ ! -f "$MODE_FILE" ]]; then
  fail "deployment mode marker is missing or not a regular file"
else
  MODE="$(<"$MODE_FILE")"
  if [[ "$MODE" != native && "$MODE" != docker ]]; then
    fail "deployment mode marker contains an unsupported value"
  else
    pass "deployment marker is a regular file with a recognized mode"
  fi
fi

if [[ -L "$ENV_FILE" || ! -f "$ENV_FILE" ]]; then
  fail "config.env is missing, non-regular, or a symlink"
else
  read -r owner group mode < <(stat -c '%U %G %a' "$ENV_FILE")
  if [[ "$owner" != root || "$group" != root || "$mode" != 600 ]]; then
    fail "config.env ownership or permissions are not root:root 0600"
  else
    pass "config.env is root:root 0600 (contents are never displayed)"
  fi
fi

if [[ -n "$EXPECTED_SOURCE" && "${MODE:-}" != "$EXPECTED_SOURCE" ]]; then
  fail "requested source mode does not match the persisted deployment marker"
fi

case "${MODE:-unknown}" in
  native)
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet s5m-server; then
      pass "native s5m-server systemd unit is active"
    else
      fail "native s5m-server systemd unit is not active"
    fi
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet postgresql; then
      pass "PostgreSQL systemd service is active"
    else
      fail "PostgreSQL systemd service is not active"
    fi
    if command -v pg_lsclusters >/dev/null 2>&1; then
      pg_lsclusters --no-header | awk 'NF { found=1; if ($4 != "online") bad=1 } END { exit (!found || bad) }' &&
        pass "PostgreSQL cluster inventory reports online clusters" ||
        fail "PostgreSQL cluster inventory is empty or contains a non-online cluster"
    else
      fail "pg_lsclusters is unavailable"
    fi
    if command -v runuser >/dev/null 2>&1 && command -v psql >/dev/null 2>&1; then
      db_inventory="$(runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -Atqc "SELECT (SELECT count(*) FROM pg_database WHERE datname = 's5m_agent_smartdns') || '|' || (SELECT count(*) FROM pg_roles WHERE rolname IN ('s5m_agent_smartdns_app','s5m_agent_smartdns_maintenance'))" 2>/dev/null || true)"
      if [[ "$db_inventory" == "1|2" ]]; then
        pass "PostgreSQL application database and both application roles are present"
      else
        fail "PostgreSQL application database or required roles are missing/unavailable"
      fi
    else
      fail "runuser or psql is unavailable for a read-only database inventory"
    fi
    if command -v ss >/dev/null 2>&1 && ss -ltnH | awk '$4 == "127.0.0.1:18086" { found=1 } END { exit !found }'; then
      pass "S5M-Server loopback listener 127.0.0.1:18086 is present"
    else
      fail "expected loopback listener 127.0.0.1:18086 is absent"
    fi
    ;;
  docker)
    if [[ -L "$COMPOSE_FILE" || ! -f "$COMPOSE_FILE" ]]; then
      fail "Compose file is missing, non-regular, or a symlink"
    elif ! [[ "$PROJECT_NAME" =~ ^[a-z0-9][a-z0-9_-]{0,62}$ ]]; then
      fail "Compose project name is invalid"
    elif ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
      fail "Docker CLI or daemon is unavailable"
    elif ! docker compose version >/dev/null 2>&1; then
      fail "Docker Compose v2 is unavailable"
    else
      compose_inventory="$(docker compose --project-directory "$(dirname "$COMPOSE_FILE")" -f "$COMPOSE_FILE" -p "$PROJECT_NAME" ps --format json 2>/dev/null)" || compose_inventory=""
      if [[ -z "$compose_inventory" ]]; then
        fail "Compose project inventory query failed or no containers are running"
      elif printf '%s\n' "$compose_inventory" | python3 -c '
import json, sys
raw = sys.stdin.read().strip()
try:
    data = json.loads(raw)
except json.JSONDecodeError:
    data = [json.loads(line) for line in raw.splitlines() if line.strip()]
if isinstance(data, dict):
    data = [data]
services = {item.get("Service"): item for item in data if isinstance(item, dict)}
required = ("postgres", "s5m-server")
for service in required:
    item = services.get(service)
    if not item or str(item.get("State", "")).lower() != "running":
        raise SystemExit(1)
    if str(item.get("Health", "")).lower() != "healthy":
        raise SystemExit(1)
' >/dev/null 2>&1; then
        pass "Compose PostgreSQL and S5M Server containers are running and healthy"
      else
        fail "Compose PostgreSQL and S5M Server must both be running and healthy"
      fi
    fi
    ;;
  *)
    fail "cannot inspect runtime because deployment mode is unknown"
    ;;
esac

printf '\n'
if (( failures == 0 )); then
  printf '[RESULT] Preflight inventory passed for source mode: %s\n' "$MODE"
  printf '[RESULT] This is not a migration approval; backup/restore rehearsal and an approved cutover are still mandatory.\n'
else
  printf '[RESULT] Preflight inventory failed: %s issue(s). Do not begin migration.\n' "$failures" >&2
  exit 1
fi
