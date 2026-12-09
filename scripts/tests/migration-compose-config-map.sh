#!/usr/bin/env bash
set -Eeuo pipefail
[[ "$EUID" -eq 0 ]] || { echo "root is required" >&2; exit 1; }
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
SCRIPT="$ROOT/scripts/s5m-migration-compose-config-map.py"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -m 0700 "$TMP/out"
cat >"$TMP/compose.env" <<'ENV'
S5M_SERVER_PORT='18086'
S5M_SERVER_IMAGE=''
S5M_ADMIN_USER='admin'
S5M_ADMIN_PASSWORD='My P@ss word\'quoted'
S5M_JWT_SECRET='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
S5M_DATABASE_PASSWORD='1111111111111111111111111111111111111111111111111111111111111111'
S5M_DATABASE_ADMIN_PASSWORD='2222222222222222222222222222222222222222222222222222222222222222'
S5M_DATABASE_BOOTSTRAP_PASSWORD='3333333333333333333333333333333333333333333333333333333333333333'
MIHOMO_SECRET=''
ENV
chmod 0600 "$TMP/compose.env"
output="$(python3 "$SCRIPT" --compose-env "$TMP/compose.env" --output-file "$TMP/out/config.env")"
[[ -s "$TMP/out/config.env" ]]
[[ "$(stat -c '%U:%G:%a' "$TMP/out/config.env")" == "root:root:600" ]]
! grep -Fq 'My P@ss' <<<"$output"
python3 - "$TMP/out/config.env" <<'PY'
import shlex, sys
values={}
for raw in open(sys.argv[1], encoding="utf-8"):
    key, value=raw.rstrip("\n").split("=",1)
    values[key]=shlex.split(value)[0] if value else ""
assert values["S5M_SERVER_PORT"] == "18086"
assert values["S5M_ADMIN_PASSWORD"] == "My P@ss word'quoted"
assert len(values["S5M_JWT_SECRET"]) == 64
PY
if python3 "$SCRIPT" --compose-env "$TMP/compose.env" --output-file "$TMP/out/config.env" >/dev/null 2>&1; then
  echo "expected existing Native config.env to be rejected" >&2; exit 1
fi
cp "$TMP/compose.env" "$TMP/bad.env"
printf "S5M_DATABASE_URL='postgres://secret'\n" >>"$TMP/bad.env"
chmod 0600 "$TMP/bad.env"
mkdir -m 0700 "$TMP/bad-out"
if python3 "$SCRIPT" --compose-env "$TMP/bad.env" --output-file "$TMP/bad-out/config.env" >/dev/null 2>&1; then
  echo "expected unsupported key to be rejected" >&2; exit 1
fi
[[ ! -e "$TMP/bad-out/config.env" ]]
mkdir -m 0700 "$TMP/real"
cp "$TMP/compose.env" "$TMP/real/.env"
chmod 0600 "$TMP/real/.env"
ln -s "$TMP/real" "$TMP/source-link"
mkdir -m 0700 "$TMP/link-out"
if python3 "$SCRIPT" --compose-env "$TMP/source-link/.env" --output-file "$TMP/link-out/config.env" >/dev/null 2>&1; then
  echo "expected symlinked input ancestor to be rejected" >&2; exit 1
fi
[[ ! -e "$TMP/link-out/config.env" ]]
echo "Compose-to-Native config mapping contract tests passed"
