#!/bin/sh
set -eu

MIHOMO_HOME="${MIHOMO_HOME:-/data}"
SMARTDNS_CONFIG_PATH="${SMARTDNS_CONFIG_PATH:-$MIHOMO_HOME/smartdns.conf}"
SMARTDNS_DISABLED_PATH="${SMARTDNS_DISABLED_PATH:-$(dirname "$SMARTDNS_CONFIG_PATH")/smartdns.disabled}"
MIHOMO_CONFIG_PATH="$MIHOMO_HOME/config.yaml"

fail() {
  printf 'SmartDNS healthcheck failed: %s\n' "$*" >&2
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

run_dns_probe() {
  label="$1"
  pattern="$2"
  shift 2
  if ! output="$("$@" 2>&1)"; then
    fail "$label command failed: $output"
  fi
  if ! printf '%s\n' "$output" | grep -Eq "$pattern"; then
    fail "$label returned no valid address: $output"
  fi
}

run_dns_noerror_probe() {
  label="$1"
  shift
  if ! output="$("$@" 2>&1)"; then
    fail "$label command failed: $output"
  fi
  if ! printf '%s\n' "$output" | grep -Eq 'status: NOERROR'; then
    fail "$label returned no NOERROR DNS response: $output"
  fi
}

agent_state="$(wget -T 3 -O - http://127.0.0.1:80/api/config 2>&1)" || fail "target=http://127.0.0.1:80/api/config protocol=HTTP method=GET: $agent_state"

# A clean data volume has no registration credentials yet. Keep the
# container available for first-time binding, but do not claim DNS readiness:
# SmartDNS upstream traffic remains fail-closed until the Master sends a route.
if printf '%s\n' "$agent_state" | grep -Eq '"config_exists"[[:space:]]*:[[:space:]]*false' &&
   printf '%s\n' "$agent_state" | grep -Eq '"config_readable"[[:space:]]*:[[:space:]]*true' &&
   printf '%s\n' "$agent_state" | grep -Eq '"config_valid"[[:space:]]*:[[:space:]]*true' &&
   printf '%s\n' "$agent_state" | grep -Eq '"has_token"[[:space:]]*:[[:space:]]*false'; then
  # SmartDNS intentionally stays stopped until the host restores a fresh ingress proof.
  printf 'Registration pending: Agent is not bound; registration page remains available but DNS is NOT ready\n'
  # Keep the container running, but report Docker health as unhealthy until binding
  # completes the proxy-route guard and full DNS probes.
  exit 1
fi


pidof mihomo >/dev/null 2>&1 || fail "Mihomo process is not running"

# A deliberate disable is healthy only after SmartDNS has fully stopped.
# Do not hide a stuck SmartDNS process behind a successful Mihomo fallback probe.
if [ -f "$SMARTDNS_DISABLED_PATH" ]; then
  pidof smartdns >/dev/null 2>&1 && fail "SmartDNS is still running while disabled"
  dns_listener="$(awk '
    /^dns:[[:space:]]*$/ { in_dns=1; next }
    in_dns && /^[^[:space:]]/ { in_dns=0 }
    in_dns && /^[[:space:]]*listen:[[:space:]]*/ {
      sub(/^[[:space:]]*listen:[[:space:]]*/, "")
      gsub(/"/, "")
      print
      exit
    }
  ' "$MIHOMO_CONFIG_PATH")"
  dns_port="${dns_listener##*:}"
  case "$dns_port" in
    ""|*[!0-9]*) fail "Mihomo DNS listen port is missing or invalid" ;;
  esac
  run_dns_probe "fallback UDP A" '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' dig +time=3 +tries=1 +short @127.0.0.1 -p "$dns_port" example.com A
  run_dns_probe "fallback TCP A" '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' dig +tcp +time=3 +tries=1 +short @127.0.0.1 -p "$dns_port" example.com A
  run_dns_probe "fallback domestic UDP A" '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' dig +time=3 +tries=1 +short @127.0.0.1 -p "$dns_port" www.baidu.com A
  run_dns_probe "fallback domestic TCP A" '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' dig +tcp +time=3 +tries=1 +short @127.0.0.1 -p "$dns_port" www.baidu.com A
  if grep -Eq '^  ipv6:[[:space:]]*true$' "$MIHOMO_CONFIG_PATH"; then
    run_dns_noerror_probe "fallback UDP AAAA" dig +time=3 +tries=1 +noall +comments +answer @127.0.0.1 -p "$dns_port" cloudflare.com AAAA
    run_dns_noerror_probe "fallback TCP AAAA" dig +tcp +time=3 +tries=1 +noall +comments +answer @127.0.0.1 -p "$dns_port" cloudflare.com AAAA
  fi
  exit 0
fi

# Once registration is committed, every Docker healthcheck revalidates the
# SmartDNS proxy route before probing DNS. This promotes the same container
# from registration-pending to production-ready without a redeploy.
if ! route_diagnostic="$(/app/s5m-agent --validate-smartdns-upstream-for-deployment 2>&1)"; then
  fail "check=smartdns-proxy-egress target=Mihomo external-controller protocol=HTTP method=GET: $route_diagnostic"
fi
pidof smartdns >/dev/null 2>&1 || fail "SmartDNS process is not running"

# Require real A and AAAA address records over both transports.
run_dns_probe "primary UDP A" '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' dig +time=2 +tries=1 +short @127.0.0.1 -p 6053 example.com A
run_dns_probe "primary UDP AAAA" '^[0-9a-fA-F:]+$' dig +time=2 +tries=1 +short @127.0.0.1 -p 6053 cloudflare.com AAAA
run_dns_probe "primary TCP A" '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' dig +tcp +time=2 +tries=1 +short @127.0.0.1 -p 6053 example.com A
run_dns_probe "primary TCP AAAA" '^[0-9a-fA-F:]+$' dig +tcp +time=2 +tries=1 +short @127.0.0.1 -p 6053 cloudflare.com AAAA

# The domestic listener must be tested with a domain covered by the china-dot policy.
if grep -Fqx 'bind 127.0.0.1:6054 -group china-dot' "$SMARTDNS_CONFIG_PATH"; then
  grep -Fqx 'bind-tcp 127.0.0.1:6054 -group china-dot' "$SMARTDNS_CONFIG_PATH" || fail "domestic TCP listener is missing"
  run_dns_probe "domestic UDP A" '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' dig +time=2 +tries=1 +short @127.0.0.1 -p 6054 www.baidu.com A
  run_dns_probe "domestic UDP AAAA" '^[0-9a-fA-F:]+$' dig +time=2 +tries=1 +short @127.0.0.1 -p 6054 www.qq.com AAAA
  run_dns_probe "domestic TCP A" '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' dig +tcp +time=2 +tries=1 +short @127.0.0.1 -p 6054 www.baidu.com A
  run_dns_probe "domestic TCP AAAA" '^[0-9a-fA-F:]+$' dig +tcp +time=2 +tries=1 +short @127.0.0.1 -p 6054 www.qq.com AAAA
fi
