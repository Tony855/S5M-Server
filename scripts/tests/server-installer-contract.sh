#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
tmp="$(mktemp -d)"
trap 'sudo rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin"
cat >"$tmp/bin/docker" <<'MOCK'
#!/usr/bin/env bash
set -Eeuo pipefail
if [[ -n "${DOCKER_CALL_LOG:-}" ]]; then printf '%s\n' "$*" >> "$DOCKER_CALL_LOG"; fi
case "${1:-}" in
  info) exit 0 ;;
  compose)
    if [[ "${2:-}" == "version" ]]; then exit 0; fi
    case "${*: -2}" in
      "config --quiet") exit 0 ;;
    esac
    if [[ " $* " == *" up -d --build "* || " $* " == *" up -d --no-build "* ]]; then exit 0; fi
    if [[ " $* " == *" logs "* || " $* " == *" ps "* ]]; then exit 0; fi
    exit 0
    ;;
  *) exit 0 ;;
esac
MOCK
cat >"$tmp/bin/curl" <<'MOCK'
#!/usr/bin/env bash
printf '{"status":"ok","database":"ok"}\n'
MOCK
chmod +x "$tmp/bin/docker" "$tmp/bin/curl"

python3 - "$tmp/server.env" <<'PY'
import secrets, sys
p = sys.argv[1]
with open(p, "w", encoding="utf-8") as f:
    f.write("S5M_SERVER_PORT=18082\n")
    f.write("S5M_ADMIN_USER=admin\n")
    f.write("S5M_ADMIN_PASSWORD=" + secrets.token_hex(16) + "\n")
    f.write("S5M_JWT_SECRET=" + secrets.token_hex(32) + "\n")
    f.write("MIHOMO_SECRET=" + secrets.token_hex(32) + "\n")
    f.write("S5M_DATABASE_PASSWORD=" + secrets.token_hex(32) + "\n")
    f.write("S5M_DATABASE_ADMIN_PASSWORD=" + secrets.token_hex(32) + "\n")
    f.write("S5M_DATABASE_BOOTSTRAP_PASSWORD=" + secrets.token_hex(32) + "\n")
PY
chmod 0600 "$tmp/server.env"

sudo env PATH="$tmp/bin:$PATH" S5M_SERVER_MODE_DIR="$tmp/mode" S5M_SERVER_ENV_FILE="$tmp/server.env" DOCKER_CALL_LOG="$tmp/docker.calls" \
  bash "$ROOT/scripts/install-server-compose.sh"

printf 'S5M_SERVER_IMAGE=ghcr.io/tony855/s5m-server:1.2.0\n' | sudo tee -a "$tmp/server.env" >/dev/null
sudo env PATH="$tmp/bin:$PATH" S5M_SERVER_MODE_DIR="$tmp/mode" S5M_SERVER_ENV_FILE="$tmp/server.env" DOCKER_CALL_LOG="$tmp/docker.calls" \
  bash "$ROOT/scripts/install-server-compose.sh"
grep -Eq 'pull s5m-server' "$tmp/docker.calls"
grep -Eq 'up -d --no-build' "$tmp/docker.calls"

# The compatibility entry point must delegate to the same in-repository installer.
grep -Fq 'install-server.sh' "$ROOT/scripts/install.sh"
grep -Fq 'docker compose' "$ROOT/scripts/install-server-compose.sh"
if grep -Eq 'docker[[:space:]]+compose.*down[[:space:]]+-v' "$ROOT/scripts/install-server-compose.sh"; then
  echo "Installer must never remove named volumes." >&2
  exit 1
fi

echo "Unified Server installer contract and mocked healthy deployment passed."
