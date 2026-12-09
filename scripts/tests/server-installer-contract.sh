#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
tmp="$(mktemp -d)"
fixture_pid=""
cleanup() {
  if [[ -n "$fixture_pid" ]]; then kill "$fixture_pid" 2>/dev/null || true; wait "$fixture_pid" 2>/dev/null || true; fi
  sudo rm -rf "$tmp"
}
trap cleanup EXIT
mkdir -p "$tmp/bin"

# Compose is mocked, but readiness must exercise a real local HTTP endpoint.
port="$(python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
)"
cat >"$tmp/fixture.py" <<'PY'
import http.server, sys
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/api/v1/health":
            body = b'{"status":"ok","database":"ok"}'
            kind = "application/json"
        elif self.path == "/":
            body = (b'<html><div id="app" v-cloak></div>'
                    b'<script src="/vendor/vue.global.prod.js"></script>'
                    b'<script src="/vendor/element-plus.full.js"></script>'
                    b'<link rel="stylesheet" href="/vendor/element-plus.css">'
                    b'<script src="/app.js"></script><link rel="stylesheet" href="/app.css"></html>')
            kind = "text/html"
        elif self.path.endswith(".css"):
            body, kind = b"/* fixture */", "text/css"
        else:
            body, kind = b"/* fixture */", "text/javascript"
        self.send_response(200)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *_): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
PY
python3 "$tmp/fixture.py" "$port" >"$tmp/fixture.log" 2>&1 &
fixture_pid=$!
for _ in $(seq 1 50); do
  if python3 - "$port" <<'PY' >/dev/null 2>&1
import sys, urllib.request
urllib.request.urlopen(f"http://127.0.0.1:{sys.argv[1]}/api/v1/health", timeout=1).read()
PY
  then break; fi
  sleep 0.1
done

cat >"$tmp/bin/docker" <<'MOCK'
#!/usr/bin/env bash
set -Eeuo pipefail
if [[ -n "${DOCKER_CALL_LOG:-}" ]]; then printf '%s\n' "$*" >> "$DOCKER_CALL_LOG"; fi
case "${1:-}" in
  info) exit 0 ;;
  compose)
    if [[ "${2:-}" == "version" ]]; then exit 0; fi
    case "${*: -2}" in "config --quiet") exit 0 ;; esac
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

python3 - "$tmp/server.env" "$port" <<'PY'
import secrets, sys
p, port = sys.argv[1:]
with open(p, "w", encoding="utf-8") as f:
    f.write(f"S5M_SERVER_PORT={port}\n")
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
sudo grep -Eq 'pull s5m-server' "$tmp/docker.calls"
sudo grep -Eq 'up -d --no-build' "$tmp/docker.calls"

grep -Fq 'install-server.sh' "$ROOT/scripts/install.sh"
grep -Fq 'docker compose' "$ROOT/scripts/install-server-compose.sh"
if grep -Eq 'docker[[:space:]]+compose.*down[[:space:]]+-v' "$ROOT/scripts/install-server-compose.sh"; then
  echo "Installer must never remove named volumes." >&2
  exit 1
fi

echo "Unified Server installer contract and mocked Compose deployment with real readiness HTTP fixture passed."
