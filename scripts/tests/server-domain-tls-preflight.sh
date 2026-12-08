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
bash "$TLS" --apply 18086 "$tmp/config.env" >/dev/null 2>&1 && {
  echo "apply unexpectedly succeeded without running Nginx prerequisites" >&2
  exit 1
} || true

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

echo "Server domain/TLS preflight tests passed."
