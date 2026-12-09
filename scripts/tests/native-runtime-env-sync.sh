#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
helper="$ROOT/scripts/lib/generate-server-runtime-env.py"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
config="$tmp/config.env"
runtime="$tmp/runtime.env"
backup="$tmp/backups"
mkdir -p "$backup"
cat >"$config" <<'EOF'
S5M_SERVER_PORT=18086
S5M_ADMIN_USER=admin
S5M_ADMIN_PASSWORD="initial admin password!"
S5M_JWT_SECRET=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
S5M_DATABASE_PASSWORD=1111111111111111111111111111111111111111111111111111111111111111
S5M_DATABASE_ADMIN_PASSWORD=2222222222222222222222222222222222222222222222222222222222222222
MIHOMO_SECRET=REPLACE_WITH_OPTIONAL
EOF
chmod 0600 "$config"

python3 "$helper" "$config" "$runtime" "$backup"
[[ "$(stat -c '%a' "$runtime")" == 600 ]]
# Duplicate keys must be rejected before any runtime file replacement.
cp "$config" "$tmp/duplicate.env"
printf '\\nS5M_SERVER_PORT=19091\\n' >>"$tmp/duplicate.env"
before="$(sha256sum "$runtime" | cut -d' ' -f1)"
if python3 "$helper" "$tmp/duplicate.env" "$runtime" "$backup" >/dev/null 2>&1; then
  echo "runtime renderer accepted duplicate configuration keys" >&2; exit 1
fi
after="$(sha256sum "$runtime" | cut -d' ' -f1)"
[[ "$before" == "$after" ]] || { echo "runtime changed after duplicate-key rejection" >&2; exit 1; }
python3 - "$runtime" <<'PY'
import shlex,sys
values={}
for line in open(sys.argv[1], encoding="utf-8"):
    key,value=line.rstrip("\n").split("=",1)
    values[key]=shlex.split(value)[0]
assert values["S5M_ADDR"] == "127.0.0.1:18086"
assert values["S5M_ADMIN_PASSWORD"] == "initial admin password!"
assert values["S5M_BACKUP"].endswith("/backups/database")
assert values["MIHOMO_SECRET"] == ""
assert "1111111111111111111111111111111111111111111111111111111111111111" in values["S5M_DATABASE_URL"]
PY

# A config change must refresh runtime values while preserving credentials not changed in config.
sed -i 's/S5M_SERVER_PORT=18086/S5M_SERVER_PORT=19090/' "$config"
sed -i 's/1111111111111111111111111111111111111111111111111111111111111111/3333333333333333333333333333333333333333333333333333333333333333/' "$config"
before="$(sha256sum "$runtime" | cut -d' ' -f1)"
if python3 "$helper" "$config" "$runtime" "$backup" >/dev/null 2>&1; then
  echo "runtime renderer silently accepted a PostgreSQL credential rotation" >&2; exit 1
fi
after="$(sha256sum "$runtime" | cut -d' ' -f1)"
[[ "$before" == "$after" ]] || { echo "runtime changed after rejected database credential rotation" >&2; exit 1; }

# Port changes are allowed once database credentials remain unchanged.
sed -i 's/3333333333333333333333333333333333333333333333333333333333333333/1111111111111111111111111111111111111111111111111111111111111111/' "$config"
python3 "$helper" "$config" "$runtime" "$backup"
python3 - "$runtime" <<'PY'
import shlex,sys
values={}
for line in open(sys.argv[1], encoding="utf-8"):
    key,value=line.rstrip("\n").split("=",1)
    values[key]=shlex.split(value)[0]
assert values["S5M_ADDR"] == "127.0.0.1:19090"
assert "1111111111111111111111111111111111111111111111111111111111111111" in values["S5M_DATABASE_URL"]
assert values["S5M_ADMIN_PASSWORD"] == "initial admin password!"
PY

# Invalid configuration must leave the previously valid runtime file byte-for-byte intact.
before="$(sha256sum "$runtime" | cut -d' ' -f1)"
sed -i 's/S5M_SERVER_PORT=19090/S5M_SERVER_PORT=70000/' "$config"
if python3 "$helper" "$config" "$runtime" "$backup" >/dev/null 2>&1; then
  echo "runtime renderer accepted an invalid port" >&2; exit 1
fi
after="$(sha256sum "$runtime" | cut -d' ' -f1)"
[[ "$before" == "$after" ]] || { echo "runtime changed after failed validation" >&2; exit 1; }

# A symlink destination must be rejected without touching its target.
printf 'sentinel\n' >"$tmp/sentinel"
ln -s "$tmp/sentinel" "$tmp/runtime-link"
if python3 "$helper" "$config" "$tmp/runtime-link" "$backup" >/dev/null 2>&1; then
  echo "runtime renderer accepted a symlink destination" >&2; exit 1
fi
[[ "$(cat "$tmp/sentinel")" == sentinel ]]
echo "Native runtime environment atomic sync tests passed."
