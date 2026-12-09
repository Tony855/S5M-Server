#!/usr/bin/env bash
set -Eeuo pipefail

BASE_URL="${1:-}"
LABEL="${2:-local}"
[[ -n "$BASE_URL" ]] || { echo "用法：$0 <base-url> [label]" >&2; exit 2; }
[[ "$BASE_URL" =~ ^https?://[^/]+/?$ ]] || { echo "[readiness][FAIL] URL 必须是无路径的 HTTP(S) 地址。" >&2; exit 2; }
BASE_URL="${BASE_URL%/}"
command -v python3 >/dev/null 2>&1 || { echo "[readiness][FAIL] 缺少 Python 3。" >&2; exit 2; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

pass() { printf '[S5M-Server][CHECK][PASS] %s (%s)\n' "$1" "$LABEL"; }
fail() { printf '[S5M-Server][CHECK][FAIL] %s (%s)\n' "$1" "$LABEL" >&2; exit 1; }

fetch_asset() {
  local path="$1" expected_type="$2" body="$TMP/body"
  local attempt
  local probe_error="$TMP/probe-error"
  for attempt in 1 2 3 4 5; do
    if python3 - "$BASE_URL$path" "$expected_type" "$body" 2>"$probe_error" <<'PY'
import sys
import urllib.error
import urllib.request

url, expected_type, output = sys.argv[1:]
try:
    request = urllib.request.Request(url, headers={"User-Agent": "S5M-Server-Readiness/1.0"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=15) as response:
        status = response.status
        content_type = response.headers.get("Content-Type", "")
        payload = response.read()
except urllib.error.HTTPError as error:
    raise SystemExit(f"HTTP 状态为 {error.code}（预期 200）")
except (urllib.error.URLError, TimeoutError, OSError) as error:
    raise SystemExit(f"请求失败：{error}")

if status != 200:
    raise SystemExit(f"HTTP 状态为 {status}（预期 200）")
if not content_type.lower().startswith(expected_type.lower()):
    raise SystemExit(f"Content-Type 为 '{content_type}'（预期 {expected_type}）")
if not payload:
    raise SystemExit("响应内容为空")
with open(output, "wb") as file:
    file.write(payload)
PY
    then
      pass "$path HTTP 200 / $expected_type / 非空内容"
      return 0
    fi
    if (( attempt < 5 )); then sleep 2; fi
  done
  cat "$probe_error" >&2 || true
  fail "$path 请求/状态/MIME/内容检查失败（已重试 5 次）"
}

fetch_asset "/api/v1/health" "application/json"
python3 - "$TMP/body" <<'PY' || fail "后端/数据库健康响应内容无效"
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    data = json.load(f)
if data.get("status") != "ok" or data.get("database") != "ok":
    raise SystemExit(1)
PY
pass "后端与数据库健康"

fetch_asset "/" "text/html"
python3 - "$TMP/body" <<'PY' || fail "首页缺少 Vue 挂载点或必需静态资源引用"
import sys
from html.parser import HTMLParser

class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.app = False
        self.assets = set()
    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "div" and attrs.get("id") == "app":
            self.app = True
        for key in ("src", "href"):
            value = attrs.get(key, "")
            if value.startswith("/"):
                self.assets.add(value)

page = Page()
with open(sys.argv[1], encoding="utf-8") as f:
    page.feed(f.read())
required = {
    "/vendor/vue.global.prod.js",
    "/vendor/element-plus.full.js",
    "/vendor/element-plus.css",
    "/app.js",
    "/app.css",
}
if not page.app or not required.issubset(page.assets):
    raise SystemExit(1)
PY
pass "首页 HTML / Vue 挂载点 / 前端依赖引用"

fetch_asset "/vendor/vue.global.prod.js" "text/javascript"
fetch_asset "/vendor/element-plus.full.js" "text/javascript"
fetch_asset "/vendor/element-plus.css" "text/css"
fetch_asset "/app.js" "text/javascript"
fetch_asset "/app.css" "text/css"

printf '[S5M-Server][CHECK][SUMMARY] 后端、数据库、首页及全部必需前端静态资源检查通过（%s）。\n' "$LABEL"
