#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
TLS="$ROOT/scripts/lib/configure-server-domain.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# Non-interactive mode must accept fully specified settings and persist normalized values.
cat >"$tmp/config.env" <<'EOF'
S5M_SERVER_DOMAIN=Control.Example.COM
S5M_SERVER_TLS_MODE=letsencrypt
S5M_SERVER_CERT_EMAIL=ops@example.com
EOF
chmod 0600 "$tmp/config.env"
bash "$TLS" --prepare "$tmp/config.env"
grep -Fxq 'S5M_SERVER_DOMAIN=control.example.com' "$tmp/config.env"
grep -Fxq 'S5M_SERVER_TLS_MODE=letsencrypt' "$tmp/config.env"
grep -Fxq 'S5M_SERVER_CERT_EMAIL=ops@example.com' "$tmp/config.env"
# Explicitly disabled TLS is a safe, repeatable no-op in both phases.
cat >"$tmp/disabled.env" <<'EOF'
S5M_SERVER_TLS_MODE=disabled
EOF
chmod 0600 "$tmp/disabled.env"
bash "$TLS" --prepare "$tmp/disabled.env"
grep -Fxq 'S5M_SERVER_TLS_MODE=disabled' "$tmp/disabled.env"
bash "$TLS" --apply 18086 "$tmp/disabled.env"

# With no domain and no TTY, preflight records the safe no-TLS choice.
cat >"$tmp/no-domain.env" <<'EOF'
S5M_ADMIN_USER=admin
EOF
chmod 0600 "$tmp/no-domain.env"
bash "$TLS" --prepare "$tmp/no-domain.env"
grep -Fxq 'S5M_SERVER_TLS_MODE=disabled' "$tmp/no-domain.env"
bash "$TLS" --apply 18086 "$tmp/no-domain.env"

# Custom certificates are validated before package installation and canonicalized.
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$tmp/custom.key" -out "$tmp/custom.crt" \
  -subj "/CN=custom.example.com" -addext "subjectAltName=DNS:custom.example.com" -days 2 >/dev/null 2>&1
cat >"$tmp/custom.env" <<EOF
S5M_SERVER_DOMAIN=custom.example.com
S5M_SERVER_TLS_MODE=custom
S5M_SERVER_CERT_FILE=$tmp/custom.crt
S5M_SERVER_KEY_FILE=$tmp/custom.key
EOF
chmod 0600 "$tmp/custom.env"
bash "$TLS" --prepare "$tmp/custom.env"
grep -Fxq "S5M_SERVER_CERT_FILE=$tmp/custom.crt" "$tmp/custom.env"
grep -Fxq "S5M_SERVER_KEY_FILE=$tmp/custom.key" "$tmp/custom.env"

# Invalid non-interactive TLS settings must fail before deployment work.
cat >"$tmp/invalid.env" <<'EOF'
S5M_SERVER_DOMAIN=not a domain
S5M_SERVER_TLS_MODE=letsencrypt
S5M_SERVER_CERT_EMAIL=ops@example.com
EOF
chmod 0600 "$tmp/invalid.env"
if bash "$TLS" --prepare "$tmp/invalid.env" >/dev/null 2>&1; then
  echo "invalid domain accepted" >&2
  exit 1
fi

# Updating multiple settings must deduplicate existing keys and preserve unrelated lines.
cat >"$tmp/duplicate.env" <<'EOF'
# preserve this comment
S5M_SERVER_DOMAIN=old.example.com
KEEP_THIS=value
S5M_SERVER_TLS_MODE=disabled
S5M_SERVER_DOMAIN=duplicate.example.com
EOF
chmod 0600 "$tmp/duplicate.env"
bash "$TLS" --prepare "$tmp/duplicate.env"
[[ "$(grep -c '^S5M_SERVER_DOMAIN=' "$tmp/duplicate.env")" == 1 ]]
[[ "$(grep -c '^S5M_SERVER_TLS_MODE=' "$tmp/duplicate.env")" == 1 ]]
grep -Fxq '# preserve this comment' "$tmp/duplicate.env"
grep -Fxq 'KEEP_THIS=value' "$tmp/duplicate.env"
grep -Fxq 'S5M_SERVER_DOMAIN=duplicate.example.com' "$tmp/duplicate.env"

echo "Server domain/TLS preflight tests passed."
