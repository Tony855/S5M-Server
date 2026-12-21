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

# Validate Mihomo's DNS response path separately from SmartDNS's raw listeners.
# Fake-IP AAAA may be synthesized or NODATA on IPv4-only upstreams, so protocol
# status is the correct health signal for Mihomo; SmartDNS itself is tested for
# real A/AAAA records on 6053/6054 above.
run_dns_response_probe() {
  label="$1"
  shift
  if ! output="$("$@" 2>&1)"; then
    fail "$label command failed: $output"
  fi
  # dig normally prints a DNS header status; accept a valid AAAA answer too
  # because compatible dig wrappers may return answer-only output.
  if ! printf '%s\n' "$output" | grep -Eq 'status: NOERROR|^[[:space:]]*[0-9a-fA-F]*:[0-9a-fA-F:]+([[:space:]]|$)'; then
    fail "$label returned no valid DNS response: $output"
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
  # Registration remains available, but Docker must report not-ready until binding.
  pidof smartdns >/dev/null 2>&1 && fail "SmartDNS is running while Agent is unbound"
  printf 'Registration pending: Agent is not bound; DNS is NOT ready until Master configuration arrives\n' >&2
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
    run_dns_response_probe "fallback UDP AAAA" dig +time=3 +tries=1 +noall +comments @127.0.0.1 -p "$dns_port" cloudflare.com AAAA
    run_dns_response_probe "fallback TCP AAAA" dig +tcp +time=3 +tries=1 +noall +comments @127.0.0.1 -p "$dns_port" cloudflare.com AAAA
  fi
  exit 0
fi

# Keep the registration UI healthy during first-time binding or rejected
# credentials, but never claim DNS readiness before a safe egress route exists.
if route_diagnostic="$(/app/s5m-agent --validate-smartdns-upstream-before-service 2>&1)"; then
  :
else
  status=$?
  if [ "$status" -eq 2 ]; then
    pidof smartdns >/dev/null 2>&1 && fail "target=smartdns protocol=process: SmartDNS is running without a usable proxy egress route; $route_diagnostic"
    printf 'Registration pending: no usable SmartDNS proxy egress; DNS is NOT ready; %s\\n' "$route_diagnostic" >&2
    exit 1
  fi
  fail "check=smartdns-proxy-egress target=Mihomo external-controller protocol=HTTP method=GET: $route_diagnostic"
fi

pidof smartdns >/dev/null 2>&1 || fail "SmartDNS process is not running"

# Require real A records; AAAA accepts NOERROR/NODATA or a valid IPv6 answer over both transports.
run_dns_probe "primary UDP A" '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' dig +time=2 +tries=1 +short @127.0.0.1 -p 6053 example.com A
run_dns_response_probe "primary UDP AAAA" dig +time=2 +tries=1 +noall +comments @127.0.0.1 -p 6053 cloudflare.com AAAA
run_dns_probe "primary TCP A" '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' dig +tcp +time=2 +tries=1 +short @127.0.0.1 -p 6053 example.com A
run_dns_response_probe "primary TCP AAAA" dig +tcp +time=2 +tries=1 +noall +comments @127.0.0.1 -p 6053 cloudflare.com AAAA

# A configured domestic group or either 6054 listener enables this path.
# Once enabled, require the complete UDP/TCP listener pair and at least one
# china-dot upstream; never silently skip a partially missing domestic path.
if grep -Eq '^[[:space:]]*server-https[[:space:]].*-group[[:space:]]+china-dot([[:space:]]|$)' "$SMARTDNS_CONFIG_PATH" ||
   grep -Eq '^[[:space:]]*bind(-tcp)?[[:space:]]+127\.0\.0\.1:6054([[:space:]]|$)' "$SMARTDNS_CONFIG_PATH"; then
  grep -Fqx 'bind 127.0.0.1:6054 -group china-dot' "$SMARTDNS_CONFIG_PATH" || fail "domestic UDP listener is missing or misconfigured"
  grep -Fqx 'bind-tcp 127.0.0.1:6054 -group china-dot' "$SMARTDNS_CONFIG_PATH" || fail "domestic TCP listener is missing or misconfigured"
  grep -Eq '^[[:space:]]*server-https[[:space:]].*-group[[:space:]]+china-dot([[:space:]]|$)' "$SMARTDNS_CONFIG_PATH" || fail "domestic china-dot upstream group is missing"
  run_dns_probe "domestic UDP A" '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' dig +time=2 +tries=1 +short @127.0.0.1 -p 6054 www.baidu.com A
  run_dns_response_probe "domestic UDP AAAA" dig +time=2 +tries=1 +noall +comments @127.0.0.1 -p 6054 www.qq.com AAAA
  run_dns_probe "domestic TCP A" '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' dig +tcp +time=2 +tries=1 +short @127.0.0.1 -p 6054 www.baidu.com A
  run_dns_response_probe "domestic TCP AAAA" dig +tcp +time=2 +tries=1 +noall +comments @127.0.0.1 -p 6054 www.qq.com AAAA
fi

# This healthcheck validates local listeners and the client DNS path only.
# It does not attest fresh external DoH/443 reachability. The manual
# diagnose-doh-upstreams.sh probe is separate from this local listener healthcheck.
# A healthy daemon alone does not prove upstream reachability or DNS-hijack behavior.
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

run_dns_probe "Mihomo UDP A" '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' dig +time=3 +tries=1 +short @127.0.0.1 -p "$dns_port" example.com A
run_dns_probe "Mihomo TCP A" '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' dig +tcp +time=3 +tries=1 +short @127.0.0.1 -p "$dns_port" example.com A
run_dns_probe "Mihomo domestic UDP A" '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' dig +time=3 +tries=1 +short @127.0.0.1 -p "$dns_port" www.baidu.com A
run_dns_probe "Mihomo domestic TCP A" '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' dig +tcp +time=3 +tries=1 +short @127.0.0.1 -p "$dns_port" www.baidu.com A
if grep -Eq '^  ipv6:[[:space:]]*true$' "$MIHOMO_CONFIG_PATH"; then
  run_dns_response_probe "Mihomo UDP AAAA" dig +time=3 +tries=1 +noall +comments @127.0.0.1 -p "$dns_port" cloudflare.com AAAA
  run_dns_response_probe "Mihomo TCP AAAA" dig +tcp +time=3 +tries=1 +noall +comments @127.0.0.1 -p "$dns_port" cloudflare.com AAAA
fi
