#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT="$ROOT/scripts/s5m-migration-config-map.py"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

[[ "$EUID" -eq 0 ]] || { echo "must run as root" >&2; exit 1; }
CONFIG="$TMP/config.env"
cat >"$CONFIG" <<'CONFIG'
S5M_SERVER_PORT=18086
S5M_SERVER_IMAGE=
S5M_ADMIN_USER=admin
S5M_ADMIN_PASSWORD="My P@ss word'quote"
S5M_JWT_SECRET=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
S5M_DATABASE_PASSWORD=1111111111111111111111111111111111111111111111111111111111111111
S5M_DATABASE_ADMIN_PASSWORD=2222222222222222222222222222222222222222222222222222222222222222
S5M_DATABASE_BOOTSTRAP_PASSWORD=3333333333333333333333333333333333333333333333333333333333333333
MIHOMO_SECRET=
S5M_DATABASE_URL=postgres://runtime-only-secret
CONFIG
chmod 0600 "$CONFIG"
mkdir -m 0700 "$TMP/out"

RUNTIME="$TMP/runtime.env"
printf 'DO_NOT_COPY=runtime-only-secret\n' >"$RUNTIME"
chmod 0600 "$RUNTIME"

output="$(python3 "$SCRIPT" --config-file "$CONFIG" --output-file "$TMP/out/.env")"
[[ -s "$TMP/out/.env" ]]
[[ "$(stat -c '%U:%G:%a' "$TMP/out/.env")" == "root:root:600" ]]
! grep -Fq 'runtime-only-secret' "$TMP/out/.env"
grep -Fq "S5M_ADMIN_PASSWORD='My P@ss word\\'quote'" "$TMP/out/.env"
grep -Fq "S5M_SERVER_PORT='18086'" "$TMP/out/.env"
! grep -Fq 'S5M_DATABASE_URL' "$TMP/out/.env"
! grep -Fq 'My P@ss' <<<"$output"

if python3 "$SCRIPT" --config-file "$CONFIG" --output-file "$TMP/out/.env" >/dev/null 2>&1; then
  echo "expected existing output file to be rejected" >&2
  exit 1
fi

BAD="$TMP/bad.env"
cp "$CONFIG" "$BAD"
chmod 0644 "$BAD"
mkdir -m 0700 "$TMP/bad-out"
if python3 "$SCRIPT" --config-file "$BAD" --output-file "$TMP/bad-out/.env" >/dev/null 2>&1; then
  echo "expected insecure source permissions to be rejected" >&2
  exit 1
fi
[[ ! -e "$TMP/bad-out/.env" ]]

# A protected final file must not be reachable through a symlinked parent.
mkdir -m 0700 "$TMP/input-real"
cp "$CONFIG" "$TMP/input-real/config.env"
chmod 0600 "$TMP/input-real/config.env"
ln -s "$TMP/input-real" "$TMP/input-link"
mkdir -m 0700 "$TMP/input-link-out"
if python3 "$SCRIPT" --config-file "$TMP/input-link/config.env" --output-file "$TMP/input-link-out/.env" >/dev/null 2>&1; then
  echo "expected symlink ancestor in config input path to be rejected" >&2
  exit 1
fi
[[ ! -e "$TMP/input-link-out/.env" ]]

DUP="$TMP/duplicate.env"
cat "$CONFIG" >"$DUP"
printf 'S5M_ADMIN_USER=duplicate\n' >>"$DUP"
chmod 0600 "$DUP"
mkdir -m 0700 "$TMP/dup-out"
if python3 "$SCRIPT" --config-file "$DUP" --output-file "$TMP/dup-out/.env" >/dev/null 2>&1; then
  echo "expected duplicate config key to be rejected" >&2
  exit 1
fi
[[ ! -e "$TMP/dup-out/.env" ]]

# Reject an output path whose final parent is safe but an earlier component
# is a symlink that redirects into another directory tree.
mkdir -m 0700 "$TMP/real-root"
mkdir -m 0700 "$TMP/real-root/out"
ln -s "$TMP/real-root" "$TMP/ancestor-link"
if python3 "$SCRIPT" --config-file "$CONFIG" --output-file "$TMP/ancestor-link/out/.env" >/dev/null 2>&1; then
  echo "expected symlink ancestor in output path to be rejected" >&2
  exit 1
fi
[[ ! -e "$TMP/real-root/out/.env" ]]

echo "Native-to-Compose config mapping contract tests passed"
