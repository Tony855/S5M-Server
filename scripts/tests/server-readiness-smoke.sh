#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
python3 - "$ROOT/scripts/lib/check-server-readiness.sh" <<'PY'
import http.server
import subprocess
import sys
import threading

checker = sys.argv[1]
mode = {"value": "ok"}

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path
        if path == "/api/v1/health":
            body = b'{"status":"ok","database":"ok"}'
            if mode["value"] == "bad-health":
                body = b'{"status":"ok","database":"unavailable"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
        elif path == "/":
            assets = [
                "/vendor/vue.global.prod.js",
                "/vendor/element-plus.full.js",
                "/vendor/element-plus.css",
                "/app.js",
                "/app.css",
            ]
            if mode["value"] == "bad-html":
                assets.remove("/app.js")
            tags = "".join(
                f'<script src="{item}"></script>' if item.endswith(".js")
                else f'<link rel="stylesheet" href="{item}">'
                for item in assets
            )
            body = f'<html><body><div id="app" v-cloak></div>{tags}</body></html>'.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
        else:
            if mode["value"] == "missing-app" and path == "/app.js":
                self.send_response(404)
                self.end_headers()
                return
            if path.endswith(".css"):
                content_type = "text/css; charset=utf-8"
            else:
                content_type = "text/javascript; charset=utf-8"
            if mode["value"] == "bad-mime" and path == "/app.js":
                content_type = "text/html; charset=utf-8"
            body = b"/* fixture asset */"
            self.send_response(200)
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass

server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()
url = f"http://127.0.0.1:{server.server_port}"

def run(expected, label):
    result = subprocess.run(
        ["bash", checker, url, label],
        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        check=False,
    )
    if (result.returncode == 0) != expected:
        raise SystemExit(f"{label}: unexpected exit {result.returncode}\\n{result.stdout}")
    return result.stdout

try:
    output = run(True, "fixture-pass")
    assert "[CHECK][PASS] /app.js" in output
    assert "[CHECK][SUMMARY]" in output
    for broken in ("bad-health", "bad-html", "missing-app", "bad-mime"):
        mode["value"] = broken
        run(False, f"fixture-{broken}")
finally:
    server.shutdown()
    server.server_close()

print("Server readiness smoke checks passed: healthy stack accepted; broken health, HTML, missing asset and MIME rejected.")
PY
