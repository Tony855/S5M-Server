#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
helper="$ROOT/scripts/lib/ensure-server-secrets.py"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
config="$tmp/config.env"
cat >"$config" <<'EOF'
S5M_ADMIN_USER=admin
S5M_ADMIN_PASSWORD=REPLACE_WITH_PASSWORD
S5M_JWT_SECRET=REPLACE_WITH_SECRET
S5M_DATABASE_PASSWORD=REPLACE_WITH_DB1
S5M_DATABASE_ADMIN_PASSWORD=REPLACE_WITH_DB2
S5M_DATABASE_BOOTSTRAP_PASSWORD=REPLACE_WITH_DB3
MIHOMO_SECRET=REPLACE_WITH_OPTIONAL
S5M_SERVER_PORT=18086
EOF
chmod 0600 "$config"
python3 "$helper" "$config"
python3 - "$config" <<'PY'
import re,sys
v={}
for line in open(sys.argv[1]):
 if "=" in line and not line.lstrip().startswith("#"):
  k,x=line.rstrip("\n").split("=",1);v[k]=x
assert v["S5M_ADMIN_PASSWORD"] == "hcd1008610086"
assert v["S5M_ADMIN_USER"] == "admin"
assert len(v["S5M_JWT_SECRET"]) == 64 and re.fullmatch(r"[0-9a-f]{64}",v["S5M_JWT_SECRET"])
db=[v[k] for k in ("S5M_DATABASE_PASSWORD","S5M_DATABASE_ADMIN_PASSWORD","S5M_DATABASE_BOOTSTRAP_PASSWORD")]
assert all(re.fullmatch(r"[0-9a-f]{64}",x) for x in db) and len(set(db)) == 3
assert len(v["MIHOMO_SECRET"]) == 64 and re.fullmatch(r"[0-9a-f]{64}",v["MIHOMO_SECRET"])
assert v["S5M_SERVER_PORT"] == "18086"
PY
before="$(sha256sum "$config" | cut -d' ' -f1)"
python3 "$helper" "$config"
after="$(sha256sum "$config" | cut -d' ' -f1)"
[[ "$before" == "$after" ]] || { echo "secrets changed on rerun" >&2; exit 1; }
[[ "$(stat -c '%a:%u:%g' "$config")" == "600:$(id -u):$(id -g)" ]]
# Duplicate keys are ambiguous for every consumer (including Compose).
cp "$config" "$tmp/duplicate.env"
printf '\nS5M_ADMIN_PASSWORD=another-value\n' >>"$tmp/duplicate.env"
if python3 "$helper" "$tmp/duplicate.env" >/dev/null 2>&1; then
  echo "secret helper accepted a duplicate managed key" >&2; exit 1
fi
cp "$config" "$tmp/duplicate.env"
printf '\\nCUSTOM_RUNTIME_FLAG=one\\nCUSTOM_RUNTIME_FLAG=two\\n' >>"$tmp/duplicate.env"
if python3 "$helper" "$tmp/duplicate.env" >/dev/null 2>&1; then
  echo "secret helper accepted a duplicate non-secret key" >&2; exit 1
fi
# Refuse symlinked configuration files.
ln -s "$config" "$tmp/symlink.env"
if python3 "$helper" "$tmp/symlink.env" >/dev/null 2>&1; then
  echo "secret helper accepted a symlink" >&2; exit 1
fi
echo "Installer secret generation tests passed."
