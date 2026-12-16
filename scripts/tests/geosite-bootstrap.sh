#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BOOTSTRAP="$ROOT/s5m-agent/cont-init.d/17-geosite-bootstrap"
COMMIT=58e9d88210c19388870c70ec83ca00980492761e
PIN=346e6ea9fe56ad1d72d5b1b9a91cd849fdfae705c09c4c2619e283d53e7fbf4d
sh -n "$BOOTSTRAP"
bash -n "${BASH_SOURCE[0]}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

source="$tmp/GeoSite.dat"
printf 'pinned geosite fixture\n' >"$source"
fixture_sha="$(sha256sum "$source" | awk '{print $1}')"
test_bootstrap="$tmp/geosite-bootstrap"
sed "s/$PIN/$fixture_sha/" "$BOOTSTRAP" >"$test_bootstrap"
chmod 0755 "$test_bootstrap"

run_bootstrap() {
  local home="$1"
  local source_path="${2:-$source}"
  MIHOMO_HOME="$home" S5M_GEOSITE_SOURCE="$source_path" sh "$test_bootstrap"
}

assert_state() {
  grep -Fxq "state=$2" "$1/geosite-bootstrap.status" || {
    echo "expected GeoSite state $2 in $1" >&2
    cat "$1/geosite-bootstrap.status" >&2 || true
    exit 1
  }
}

fresh="$tmp/fresh"
mkdir -p "$fresh"
run_bootstrap "$fresh"
assert_state "$fresh" ready
grep -Fxq "source_commit=$COMMIT" "$fresh/geosite-bootstrap.status"
[[ "$(cat "$fresh/GeoSite.dat")" == "pinned geosite fixture" ]]
[[ "$(stat -c '%a' "$fresh/GeoSite.dat")" == 600 ]]

# A second start is idempotent and leaves the already-pinned bytes intact.
before="$(stat -c '%i:%s:%Y' "$fresh/GeoSite.dat")"
run_bootstrap "$fresh"
after="$(stat -c '%i:%s:%Y' "$fresh/GeoSite.dat")"
[[ "$before" == "$after" ]]
grep -Fxq 'reason=already_current' "$fresh/geosite-bootstrap.status"

# An older/unmanaged database is atomically replaced with the image-pinned file.
stale="$tmp/stale"
mkdir -p "$stale"
printf 'old-geosite\n' >"$stale/GeoSite.dat"
run_bootstrap "$stale"
assert_state "$stale" ready
grep -Fxq 'reason=installed_from_image' "$stale/geosite-bootstrap.status"
[[ "$(cat "$stale/GeoSite.dat")" == "pinned geosite fixture" ]]

# A bad embedded source fails closed and never replaces existing data.
bad_source="$tmp/bad-GeoSite.dat"
printf 'tampered geosite\n' >"$bad_source"
if run_bootstrap "$stale" "$bad_source"; then
  echo "tampered GeoSite source unexpectedly passed" >&2
  exit 1
fi
assert_state "$stale" failed
[[ "$(cat "$stale/GeoSite.dat")" == "pinned geosite fixture" ]]
grep -Fxq 'reason=image_asset_sha256_mismatch' "$stale/geosite-bootstrap.status"

# Symlink targets and source assets are rejected without following them.
symlink_home="$tmp/symlink"
mkdir -p "$symlink_home"
printf 'outside\n' >"$tmp/outside"
ln -s "$tmp/outside" "$symlink_home/GeoSite.dat"
if run_bootstrap "$symlink_home"; then
  echo "symlink GeoSite target unexpectedly passed" >&2
  exit 1
fi
[[ "$(cat "$tmp/outside")" == outside ]]

if run_bootstrap "$fresh" "$tmp/outside"; then
  echo "untrusted source unexpectedly passed" >&2
  exit 1
fi
[[ "$(cat "$fresh/GeoSite.dat")" == "pinned geosite fixture" ]]

# Concurrent cold starts may race to rename, but never expose partial bytes.
concurrent="$tmp/concurrent"
mkdir -p "$concurrent"
run_bootstrap "$concurrent" &
pid1=$!
run_bootstrap "$concurrent" &
pid2=$!
wait "$pid1"
wait "$pid2"
assert_state "$concurrent" ready
[[ "$(cat "$concurrent/GeoSite.dat")" == "pinned geosite fixture" ]]
! compgen -G "$concurrent/.GeoSite.dat.tmp.*" >/dev/null
! compgen -G "$concurrent/.geosite-bootstrap.status.*" >/dev/null

# Every shipped image embeds the same immutable artifact and runs the bootstrap.
for dockerfile in Dockerfile Dockerfile.smartdns Dockerfile.routeros; do
  path="$ROOT/s5m-agent/$dockerfile"
  grep -Fq "ARG GEOSITE_COMMIT=$COMMIT" "$path"
  grep -Fq "ARG GEOSITE_SHA256=$PIN" "$path"
  grep -Fq 'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/${GEOSITE_COMMIT}/geosite.dat' "$path"
  grep -Fq 'COPY --from=geosite-fetch /out/GeoSite.dat /app/GeoSite.dat' "$path"
  grep -Fq '17-geosite-bootstrap' "$path"
done
grep -Fq "COPY s5m-agent/cont-init.d/17-geosite-bootstrap /etc/cont-init.d/17-geosite-bootstrap" "$ROOT/s5m-agent/Dockerfile.routeros"
grep -Fq "/etc/cont-init.d/17-geosite-bootstrap" "$ROOT/s5m-agent/Dockerfile.routeros"

for config in \
  "$ROOT/s5m-agent/default-config.yaml" \
  "$ROOT/s5m-agent/default-config-no-smartdns.yaml" \
  "$ROOT/s5m-agent/default-config-routeros.yaml" \
  "$ROOT/s5m-agent/smartdns/default-config-smartdns.yaml"; do
  grep -Fqx 'geodata-mode: false' "$config"
  grep -Fqx 'geo-auto-update: false' "$config"
  ! grep -Eq '^geox-url:' "$config"
done


for healthcheck in healthcheck.sh smartdns/healthcheck.sh healthcheck-no-smartdns.sh healthcheck-routeros.sh; do
  path="$ROOT/s5m-agent/$healthcheck"
  grep -Fq 'verify_geosite()' "$path"
  grep -Fq 'geosite-bootstrap.status' "$path"
  grep -Fq 'actual_sha256=$expected_sha256' "$path"
done


# The Docker healthchecks independently validate the persistent GeoSite file.
health_data="$tmp/health-data"
mkdir -p "$health_data" "$tmp/health-bin"
printf 'health fixture\\n' >"$health_data/GeoSite.dat"
cat >"$tmp/health-bin/sha256sum" <<'SH'
#!/bin/sh
case "${MOCK_GEOSITE_HASH_MODE:-valid}" in
  mismatch) printf '0000000000000000000000000000000000000000000000000000000000000000  %s\\n' "$1" ;;
  *) printf '346e6ea9fe56ad1d72d5b1b9a91cd849fdfae705c09c4c2619e283d53e7fbf4d  %s\\n' "$1" ;;
esac
SH
chmod +x "$tmp/health-bin/sha256sum"
for healthcheck in healthcheck.sh smartdns/healthcheck.sh healthcheck-no-smartdns.sh healthcheck-routeros.sh; do
  path="$ROOT/s5m-agent/$healthcheck"
  func_file="$tmp/verify-geosite.sh"
  awk '/^verify_geosite[(][)]/ { copy=1 } copy && (/^verify_geosite$/ || /^verify_mmdb$/) { exit } copy { print }' "$path" >"$func_file"
  test -s "$func_file"
  cat >"$health_data/geosite-bootstrap.status" <<EOF
schema=1
state=ready
expected_sha256=$PIN
actual_sha256=$PIN
source_commit=$COMMIT
reason=already_current
EOF
  FUNC_FILE="$func_file" MIHOMO_HOME="$health_data" PATH="$tmp/health-bin:$PATH" bash -c '
    set -eu
    fail() { echo "unexpected GeoSite healthcheck failure: $*" >&2; exit 1; }
    . "$FUNC_FILE"
    verify_geosite
  '
  if FUNC_FILE="$func_file" MIHOMO_HOME="$health_data" MOCK_GEOSITE_HASH_MODE=mismatch PATH="$tmp/health-bin:$PATH" bash -c '
    set -eu
    fail() { exit 1; }
    . "$FUNC_FILE"
    verify_geosite
  '; then
    echo "tampered GeoSite database unexpectedly passed: $healthcheck" >&2
    exit 1
  fi
  sed -i 's/^state=ready$/state=failed/' "$health_data/geosite-bootstrap.status"
  if FUNC_FILE="$func_file" MIHOMO_HOME="$health_data" PATH="$tmp/health-bin:$PATH" bash -c '
    set -eu
    fail() { exit 1; }
    . "$FUNC_FILE"
    verify_geosite
  '; then
    echo "unready GeoSite status unexpectedly passed: $healthcheck" >&2
    exit 1
  fi
  rm -f "$health_data/geosite-bootstrap.status"
  if FUNC_FILE="$func_file" MIHOMO_HOME="$health_data" PATH="$tmp/health-bin:$PATH" bash -c '
    set -eu
    fail() { exit 1; }
    . "$FUNC_FILE"
    verify_geosite
  '; then
    echo "missing GeoSite status unexpectedly passed: $healthcheck" >&2
    exit 1
  fi
done


audit_doc="$ROOT/docs/dns/egress/DNS-EGRESS-ALLOWLIST-AUDIT-CN.md"
grep -Fq '58e9d88210c19388870c70ec83ca00980492761e' "$audit_doc"
grep -Fq '346e6ea9fe56ad1d72d5b1b9a91cd849fdfae705c09c4c2619e283d53e7fbf4d' "$audit_doc"
grep -Fq 'GeoSite' "$audit_doc"

echo "Pinned GeoSite bootstrap runtime and image contracts passed"
