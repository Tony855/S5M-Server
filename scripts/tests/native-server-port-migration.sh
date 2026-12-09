#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
helper="$ROOT/scripts/lib/migrate-server-port.py"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

write_config() {
  cat >"$1" <<'EOF'
S5M_SERVER_PORT=18082
S5M_ADMIN_USER=admin
EOF
  chmod 0600 "$1"
}
config="$tmp/config.env"
write_config "$config"
python3 "$helper" "$config"
grep -Fxq 'S5M_SERVER_PORT=18086' "$config"
grep -Fxq 'S5M_ADMIN_USER=admin' "$config"
[[ "$(stat -c '%a' "$config")" == 600 ]]

# Idempotent: rerunning does not alter the standardized config.
before="$(sha256sum "$config" | cut -d' ' -f1)"
python3 "$helper" "$config"
after="$(sha256sum "$config" | cut -d' ' -f1)"
[[ "$before" == "$after" ]]

# Explicit custom ports must remain untouched.
printf 'S5M_SERVER_PORT=19090\n' >"$tmp/custom.env"
chmod 0600 "$tmp/custom.env"
python3 "$helper" "$tmp/custom.env"
grep -Fxq 'S5M_SERVER_PORT=19090' "$tmp/custom.env"

# Missing port gets the current default.
printf 'S5M_ADMIN_USER=admin\n' >"$tmp/missing.env"
chmod 0600 "$tmp/missing.env"
python3 "$helper" "$tmp/missing.env"
grep -Fxq 'S5M_SERVER_PORT=18086' "$tmp/missing.env"

# Invalid and duplicate ports fail without changing the original bytes.
printf 'S5M_SERVER_PORT=70000\n' >"$tmp/invalid.env"
chmod 0600 "$tmp/invalid.env"
before="$(sha256sum "$tmp/invalid.env" | cut -d' ' -f1)"
if python3 "$helper" "$tmp/invalid.env" >/dev/null 2>&1; then
  echo "invalid port was accepted" >&2; exit 1
fi
after="$(sha256sum "$tmp/invalid.env" | cut -d' ' -f1)"
[[ "$before" == "$after" ]]

printf 'S5M_SERVER_PORT=18082\nS5M_SERVER_PORT=18086\n' >"$tmp/duplicate.env"
chmod 0600 "$tmp/duplicate.env"
if python3 "$helper" "$tmp/duplicate.env" >/dev/null 2>&1; then
  echo "duplicate port settings were accepted" >&2; exit 1
fi

# Symlink config must be rejected.
ln -s "$config" "$tmp/config-link.env"
if python3 "$helper" "$tmp/config-link.env" >/dev/null 2>&1; then
  echo "symlink config was accepted" >&2; exit 1
fi

# Native installer must back up and restore config.env with runtime.env.
grep -Fq 'migrate-server-port.py' "$ROOT/scripts/install-server-native.sh"
grep -Fq 'CONFIG_BACKUP' "$ROOT/scripts/install-server-native.sh"
# Rollback reports restore failures instead of returning early and hiding them.
grep -Fq 'install -o root -g root -m 0600 "$CONFIG_BACKUP" "$ENV_FILE" || rollback_failed=1' "$ROOT/scripts/install-server-native.sh"
grep -Fq 'CONFIG_COMMITTED=1' "$ROOT/scripts/install-server-native.sh"

echo "Native Server port migration tests passed."
