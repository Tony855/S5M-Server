#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
old="$tmp/server.env"
new="$tmp/config.env"
cat >"$old" <<'EOF'
S5M_ADDR="127.0.0.1:18082"
S5M_ADMIN_USER="admin"
S5M_ADMIN_PASSWORD="legacy-strong-admin-password"
S5M_JWT_SECRET="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
S5M_DATABASE_URL="postgres://s5m_agent_smartdns_app:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa@127.0.0.1:5432/s5m_agent_smartdns?sslmode=disable"
S5M_DATABASE_ADMIN_URL="postgres://s5m_agent_smartdns_maintenance:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb@127.0.0.1:5432/postgres?sslmode=disable"
MIHOMO_SECRET="cccccccccccccccccccccccccccccccc"
EOF
python3 "$ROOT/scripts/lib/migrate-legacy-server-env.py" "$old" "$new"
python3 - "$new" <<'PY'
import sys
v=dict(line.rstrip("\n").split("=",1) for line in open(sys.argv[1]) if "=" in line)
assert v["S5M_SERVER_PORT"] == "18082"
assert v["S5M_ADMIN_PASSWORD"] == "legacy-strong-admin-password"
assert v["S5M_DATABASE_PASSWORD"] == "a"*64
assert v["S5M_DATABASE_ADMIN_PASSWORD"] == "b"*64
assert v["MIHOMO_SECRET"] == "c"*32
PY
[[ -f "$old" ]]
[[ "$(stat -c '%a' "$new")" == "600" ]]
if python3 "$ROOT/scripts/lib/migrate-legacy-server-env.py" "$old" "$new" >/dev/null 2>&1; then
  echo "legacy migration overwrote an existing config" >&2; exit 1
fi
# Backward compatibility: preserve explicit legacy ports, but use 18086 when S5M_ADDR is absent.
sed '/^S5M_ADDR=/d' "$old" >"$tmp/server-no-address.env"
fallback="$tmp/config-fallback.env"
python3 "$ROOT/scripts/lib/migrate-legacy-server-env.py" "$tmp/server-no-address.env" "$fallback"
python3 - "$fallback" <<'PY'
import sys
v=dict(line.rstrip("\n").split("=",1) for line in open(sys.argv[1]) if "=" in line)
assert v["S5M_SERVER_PORT"] == "18086"
PY
echo "Legacy Server environment migration tests passed."
