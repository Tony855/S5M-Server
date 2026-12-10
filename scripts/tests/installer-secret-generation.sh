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
assert len(v["S5M_ADMIN_PASSWORD"]) == 64 and re.fullmatch(r"[0-9a-f]{64}",v["S5M_ADMIN_PASSWORD"])
assert v["S5M_ADMIN_USER"] == "admin"
assert v["S5M_ADMIN_PASSWORD"] != "REPLACE_WITH_PASSWORD"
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

# A separate first-install config must receive a different random administrator password.
second="$tmp/second-config.env"
printf 'S5M_ADMIN_USER=admin\\nS5M_ADMIN_PASSWORD=REPLACE_WITH_PASSWORD\\n' >"$second"
chmod 0600 "$second"
python3 "$helper" "$second"
python3 - "$config" "$second" <<'PY'
import sys
def read(path):
    return dict(line.rstrip("\\n").split("=",1) for line in open(path) if "=" in line)
first, second = map(read, sys.argv[1:])
assert first["S5M_ADMIN_PASSWORD"] != second["S5M_ADMIN_PASSWORD"], "separate installs reused an administrator password"
assert len(second["S5M_ADMIN_PASSWORD"]) == 64
PY
# Duplicate keys are ambiguous for every consumer (including Compose).
cp "$config" "$tmp/duplicate.env"
printf '\nS5M_ADMIN_PASSWORD=another-value\n' >>"$tmp/duplicate.env"
if python3 "$helper" "$tmp/duplicate.env" >/dev/null 2>&1; then
  echo "secret helper accepted a duplicate managed key" >&2; exit 1
fi
cp "$config" "$tmp/duplicate.env"
printf '\nCUSTOM_RUNTIME_FLAG=one\nCUSTOM_RUNTIME_FLAG=two\n' >>"$tmp/duplicate.env"
if python3 "$helper" "$tmp/duplicate.env" >/dev/null 2>&1; then
  echo "secret helper accepted a duplicate non-secret key" >&2; exit 1
fi
# Refuse symlinked configuration files.
ln -s "$config" "$tmp/symlink.env"
if python3 "$helper" "$tmp/symlink.env" >/dev/null 2>&1; then
  echo "secret helper accepted a symlink" >&2; exit 1
fi

# Existing quoted values must survive secret generation byte-for-byte so the
# native renderer and Docker Compose see the same single logical value.
complex="$tmp/complex.env"
cat >"$complex" <<'EOF'
S5M_SERVER_PORT=18086
S5M_ADMIN_USER=admin
S5M_ADMIN_PASSWORD="quoted password with spaces, \"quotes\", and \\ backslash"
S5M_JWT_SECRET=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
S5M_DATABASE_PASSWORD=1111111111111111111111111111111111111111111111111111111111111111
S5M_DATABASE_ADMIN_PASSWORD=2222222222222222222222222222222222222222222222222222222222222222
EOF
chmod 0600 "$complex"
complex_line="$(grep '^S5M_ADMIN_PASSWORD=' "$complex")"
python3 "$helper" "$complex"
[[ "$(grep '^S5M_ADMIN_PASSWORD=' "$complex")" == "$complex_line" ]]
mkdir -p "$tmp/backups"
python3 "$ROOT/scripts/lib/generate-server-runtime-env.py" "$complex" "$tmp/complex-runtime.env" "$tmp/backups"
python3 - "$tmp/complex-runtime.env" <<'PY'
import shlex,sys
values={}
for line in open(sys.argv[1], encoding="utf-8"):
    key,value=line.rstrip("\n").split("=",1)
    parsed=shlex.split(value)
    assert len(parsed)==1
    values[key]=parsed[0]
assert values["S5M_ADMIN_PASSWORD"] == 'quoted password with spaces, "quotes", and \\ backslash'
PY

# Unquoted whitespace is ambiguous and must be rejected without rewriting the file.
cp "$complex" "$tmp/invalid.env"
sed -i 's/^S5M_ADMIN_PASSWORD=.*/S5M_ADMIN_PASSWORD=unquoted password value/' "$tmp/invalid.env"
before="$(sha256sum "$tmp/invalid.env" | cut -d' ' -f1)"
if python3 "$helper" "$tmp/invalid.env" >/dev/null 2>&1; then
  echo "secret helper accepted unquoted whitespace in a config value" >&2; exit 1
fi
after="$(sha256sum "$tmp/invalid.env" | cut -d' ' -f1)"
[[ "$before" == "$after" ]] || { echo "config changed after invalid quoted-value rejection" >&2; exit 1; }

echo "Installer secret generation tests passed."
