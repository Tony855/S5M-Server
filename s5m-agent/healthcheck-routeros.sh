#!/bin/sh
set -eu

fail() {
  printf 'RouterOS Agent healthcheck failed: %s\n' "$*" >&2
  exit 1
}

verify_mmdb() {
  expected_sha256=4d6e48b9e08fc4e7c5caa7dcda5f12d56648e515dcfc9303954b27c28963dfd9
  mihomo_home="${MIHOMO_HOME:-/data}"
  database="$mihomo_home/Country.mmdb"
  status_file="$mihomo_home/mmdb-bootstrap.status"
  [ -f "$status_file" ] && [ ! -L "$status_file" ] || fail "GeoIP MMDB readiness status is missing or unsafe"
  grep -Fxq 'state=ready' "$status_file" || {
    cat "$status_file" >&2 || true
    fail "GeoIP MMDB bootstrap is not ready"
  }
  grep -Fxq "expected_sha256=$expected_sha256" "$status_file" || fail "GeoIP MMDB status pin does not match this image"
  grep -Fxq "actual_sha256=$expected_sha256" "$status_file" || fail "GeoIP MMDB status does not attest the expected digest"
  [ -f "$database" ] && [ ! -L "$database" ] || fail "GeoIP MMDB database is missing or unsafe"
  actual_sha256="$(sha256sum "$database" | awk '{print $1}')" || fail "cannot calculate GeoIP MMDB digest"
  [ "$actual_sha256" = "$expected_sha256" ] || fail "GeoIP MMDB digest mismatch"
}


verify_geosite() {
  expected_sha256=346e6ea9fe56ad1d72d5b1b9a91cd849fdfae705c09c4c2619e283d53e7fbf4d
  mihomo_home="${MIHOMO_HOME:-/data}"
  database="$mihomo_home/GeoSite.dat"
  status_file="$mihomo_home/geosite-bootstrap.status"
  [ -f "$status_file" ] && [ ! -L "$status_file" ] || fail "GeoSite readiness status is missing or unsafe"
  grep -Fxq 'state=ready' "$status_file" || {
    cat "$status_file" >&2 || true
    fail "GeoSite bootstrap is not ready"
  }
  grep -Fxq "expected_sha256=$expected_sha256" "$status_file" || fail "GeoSite status pin does not match this image"
  grep -Fxq "actual_sha256=$expected_sha256" "$status_file" || fail "GeoSite status does not attest the expected digest"
  [ -f "$database" ] && [ ! -L "$database" ] || fail "GeoSite database is missing or unsafe"
  actual_sha256="$(sha256sum "$database" | awk '{print $1}')" || fail "cannot calculate GeoSite digest"
  [ "$actual_sha256" = "$expected_sha256" ] || fail "GeoSite digest mismatch"
}

verify_mmdb
verify_geosite

# RouterOS image intentionally excludes SmartDNS. Keep the registration
# page available while unbound, but do not report the container as ready.
agent_state="$(wget -T 3 -O - http://127.0.0.1:80/api/config 2>&1)" \
  || fail "target=http://127.0.0.1:80/api/config protocol=HTTP method=GET: $agent_state"
if printf '%s' "$agent_state" | grep -Eq '"config_exists"[[:space:]]*:[[:space:]]*false' &&
   printf '%s' "$agent_state" | grep -Eq '"config_readable"[[:space:]]*:[[:space:]]*true' &&
   printf '%s' "$agent_state" | grep -Eq '"config_valid"[[:space:]]*:[[:space:]]*true' &&
   printf '%s' "$agent_state" | grep -Eq '"has_token"[[:space:]]*:[[:space:]]*false'; then
  printf 'Registration pending: Agent is not bound; DNS is NOT ready\n' >&2
  exit 1
fi
pidof mihomo >/dev/null 2>&1 \
  || fail "Mihomo process is not running"

exit 0
