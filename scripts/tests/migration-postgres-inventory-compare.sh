#!/usr/bin/env bash
set -Eeuo pipefail
[[ "$EUID" -eq 0 ]] || { echo "root is required" >&2; exit 1; }
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
tool="$ROOT/scripts/s5m-migration-postgres-inventory-compare.py"
python3 - "$tmp" <<'PY'
import json, pathlib, sys
root=pathlib.Path(sys.argv[1])
base={
 "schema":1,"captured_at_utc":"2026-12-09T00:00:00Z","server_version":"17.2",
 "server_version_num":170002,"database":"s5m_agent_smartdns",
 "database_owner":"s5m_app","encoding":"UTF8","collation":"C.UTF-8","ctype":"C.UTF-8",
 "extensions":[{"name":"pgcrypto","version":"1.3"}],
 "roles":[{"name":"s5m_app","can_login":True,"superuser":False,"create_db":False,
           "create_role":False,"replication":False,"bypass_rls":False}]
}
for name, value in (("source",base),("target",{**base,"captured_at_utc":"2026-12-09T00:05:00Z"}),
                    ("version",{**base,"server_version_num":160009}),
                    ("extension",{**base,"extensions":[{"name":"pgcrypto","version":"1.2"}]}),
                    ("role",{**base,"roles":[{**base["roles"][0],"create_db":True}]}),
                    ("locale",{**base,"collation":"en_US.UTF-8"}),
                    ("owner",{**base,"database_owner":"postgres"}),
                    ("malformed",{"schema":1})):
 p=root/(name+".json"); p.write_text(json.dumps(value)+"\n"); p.chmod(0o600)
PY
chown root:root "$tmp"/*.json
python3 "$tool" --source "$tmp/source.json" --target "$tmp/target.json" >"$tmp/pass.log"
grep -Fq "Structural inventory parity passed" "$tmp/pass.log"
for name in version extension role locale owner; do
 if python3 "$tool" --source "$tmp/source.json" --target "$tmp/$name.json" >"$tmp/$name.log" 2>&1; then
   echo "inventory mismatch unexpectedly passed: $name" >&2; exit 1
 fi
 grep -Fq "inventory mismatch" "$tmp/$name.log"
done
if python3 "$tool" --source "$tmp/source.json" --target "$tmp/malformed.json" >"$tmp/malformed.log" 2>&1; then
 echo "malformed inventory unexpectedly passed" >&2; exit 1
fi
grep -Fq "missing required fields" "$tmp/malformed.log"
ln -s "$tmp/source.json" "$tmp/source-link.json"
if python3 "$tool" --source "$tmp/source-link.json" --target "$tmp/target.json" >"$tmp/symlink.log" 2>&1; then
 echo "symlink inventory unexpectedly passed" >&2; exit 1
fi
grep -Fq "symlink component" "$tmp/symlink.log"
mkdir -m 0700 "$tmp/real-parent"
cp "$tmp/source.json" "$tmp/real-parent/source.json"
chown root:root "$tmp/real-parent/source.json"
chmod 0600 "$tmp/real-parent/source.json"
ln -s "$tmp/real-parent" "$tmp/parent-link"
if python3 "$tool" --source "$tmp/parent-link/source.json" --target "$tmp/target.json" >"$tmp/parent-link.log" 2>&1; then
 echo "symlink ancestor inventory unexpectedly passed" >&2; exit 1
fi
grep -Fq "symlink component" "$tmp/parent-link.log"
chmod 0644 "$tmp/target.json"
if python3 "$tool" --source "$tmp/source.json" --target "$tmp/target.json" >"$tmp/mode.log" 2>&1; then
 echo "insecure inventory permissions unexpectedly passed" >&2; exit 1
fi
grep -Fq "mode 0600" "$tmp/mode.log"
echo "PostgreSQL inventory parity contract tests passed."
