#!/bin/sh
set -eu

ROOT="$(CDPATH= cd -- "$(dirname "$0")/../../.." && pwd)"
DIAGNOSTIC="$ROOT/s5m-agent/smartdns/diagnose-doh-upstreams.sh"
TMP="$(mktemp -d)"
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT HUP INT TERM

sh -n "$DIAGNOSTIC"
mkdir -p "$TMP/bin" "$TMP/captured"

cat > "$TMP/bin/smartdns" <<'FAKE_SMARTDNS'
#!/bin/sh
set -eu
config=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -c) config="$2"; shift 2 ;;
    *) shift ;;
  esac
done
[ -n "$config" ]
cp "$config" "$CAPTURE_DIR/$(basename "$config")"
if [ -n "${FAKE_SMARTDNS_LOG:-}" ]; then printf '%s\n' "$FAKE_SMARTDNS_LOG" >&2; fi
exec sleep 30
FAKE_SMARTDNS

cat > "$TMP/bin/dig" <<'FAKE_DIG'
#!/bin/sh
set -eu
port=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -p) port="$2"; shift 2 ;;
    *) shift ;;
  esac
done
[ -n "$port" ]
if [ -n "${FAKE_DIG_ERROR:-}" ]; then printf '%s\n' "$FAKE_DIG_ERROR" >&2; fi
if [ "${FAKE_DOH_FAIL_ALL:-0}" = 1 ]; then exit 1; fi
case "$port" in
  30001) printf '203.0.113.53\n' ;;
  *) exit 1 ;;
esac
FAKE_DIG
chmod 0755 "$TMP/bin/smartdns" "$TMP/bin/dig"

cat > "$TMP/smartdns.conf" <<'CONFIG'
proxy-server socks5://127.0.0.1:16000 -name test-proxy
server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -proxy test-proxy
server-https https://cloudflare-dns.com/dns-query -host-ip 2606:4700:4700::1111 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com
CONFIG

output="$(
  CAPTURE_DIR="$TMP/captured" \
  SMARTDNS_BIN="$TMP/bin/smartdns" \
  DIG_BIN="$TMP/bin/dig" \
  sh "$DIAGNOSTIC" "$TMP/smartdns.conf"
)"
printf '%s\n' "$output" | grep -Fq 'IPv4 OK https://cloudflare-dns.com/dns-query'
printf '%s\n' "$output" | grep -Fq 'IPv6 FAIL https://cloudflare-dns.com/dns-query'
printf '%s\n' "$output" | grep -Fq 'IPv4 1/1 healthy; IPv6 0/1 healthy'
printf '%s\n' "$output" | grep -Fq 'DoH/443 group summary: default 1/2 healthy'

captured="$(find "$TMP/captured" -type f -name 'probe-1.conf' -print -quit)"
[ -n "$captured" ]
grep -Fq 'proxy-server socks5://127.0.0.1:16000 -name test-proxy' "$captured"
grep -Fq 'server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -proxy test-proxy' "$captured"
grep -Fq 'log-level debug' "$captured"
grep -Eq '^pid-file /.+/probe-1[.]pid$' "$captured"
grep -Eq '^cache-file /.+/probe-1[.]cache$' "$captured"
pid_path="$(sed -n 's/^pid-file //p' "$captured")"
cache_path="$(sed -n 's/^cache-file //p' "$captured")"
[ -n "$pid_path" ] && [ "${pid_path%/*}" = "${cache_path%/*}" ]
! grep -q -- '-group' "$captured"
! grep -q -- '-exclude-default-group' "$captured"

failure_output="$(
  CAPTURE_DIR="$TMP/captured" \
  SMARTDNS_BIN="$TMP/bin/smartdns" \
  DIG_BIN="$TMP/bin/dig" \
  FAKE_DOH_FAIL_ALL=1 \
  FAKE_SMARTDNS_LOG='TLS handshake failed: certificate verify failed (unknown ca)' \
  sh "$DIAGNOSTIC" "$TMP/smartdns.conf" 2>&1 || true
)"
printf '%s\n' "$failure_output" | grep -Fq 'reason=TLS_CERTIFICATE'

# A refused connection from dig is the temporary local probe listener, not
# proof that the remote HTTPS/443 endpoint refused the DNS query.
listener_failure_output="$(
  CAPTURE_DIR="$TMP/captured" SMARTDNS_BIN="$TMP/bin/smartdns" DIG_BIN="$TMP/bin/dig" \
  FAKE_DOH_FAIL_ALL=1 FAKE_DIG_ERROR='communications error to 127.0.0.1#30001: connection refused' \
  sh "$DIAGNOSTIC" "$TMP/smartdns.conf" 2>&1 || true
)"
printf '%s\n' "$listener_failure_output" | grep -Fq 'reason=LOCAL_PROBE_LISTENER_FAILED'

# Unknown SmartDNS diagnostics remain visible, but proxy credentials and
# token-like values must never be echoed into CI logs.
detail_output="$(
  CAPTURE_DIR="$TMP/captured" SMARTDNS_BIN="$TMP/bin/smartdns" DIG_BIN="$TMP/bin/dig" \
  FAKE_DOH_FAIL_ALL=1 FAKE_SMARTDNS_LOG='upstream connect error socks5://alice:secret@example.invalid:1080 token=abc123' \
  FAKE_DIG_ERROR='no servers could be reached' \
  sh "$DIAGNOSTIC" "$TMP/smartdns.conf" 2>&1 || true
)"
printf '%s\n' "$detail_output" | grep -Fq 'DoH/443 detail https://cloudflare-dns.com/dns-query:'
printf '%s\n' "$detail_output" | grep -Fq 'socks5://[REDACTED]@'
printf '%s\n' "$detail_output" | grep -Fq 'token=[REDACTED]'
if printf '%s\n' "$detail_output" | grep -Eq 'secret|abc123|alice:'; then
  echo "diagnostic leaked proxy credentials or token material" >&2
  exit 1
fi
if CAPTURE_DIR="$TMP/captured" \
   SMARTDNS_BIN="$TMP/bin/smartdns" \
   DIG_BIN="$TMP/bin/dig" \
   FAKE_DOH_FAIL_ALL=1 \
   sh "$DIAGNOSTIC" "$TMP/smartdns.conf" >/dev/null 2>&1; then
  echo "diagnostic unexpectedly passed when every DoH/443 endpoint failed" >&2
  exit 1
fi

# CRLF is accepted by the production config validator. Normalize it before
# parsing endpoint and TLS verification options.
printf '%s\r\n' \
  'server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com' \
  > "$TMP/smartdns-crlf.conf"
crlf_output="$(
  CAPTURE_DIR="$TMP/captured" \
  SMARTDNS_BIN="$TMP/bin/smartdns" \
  DIG_BIN="$TMP/bin/dig" \
  sh "$DIAGNOSTIC" "$TMP/smartdns-crlf.conf"
)"
printf '%s\n' "$crlf_output" | grep -Fq 'IPv4 OK https://cloudflare-dns.com/dns-query'
printf '%s\n' "$crlf_output" | grep -Fq 'IPv4 1/1 healthy; IPv6 0/0 healthy'
crlf_probe="$(find "$TMP/captured" -type f -name 'probe-1.conf' -print -quit)"
[ -n "$crlf_probe" ]
! grep -q "$(printf '\r')" "$crlf_probe"


# A healthy endpoint in another group must not mask a default-group outage.
cat > "$TMP/smartdns-groups.conf" <<'GROUP_CONFIG'
server-https https://dns.alidns.com/dns-query -host-ip 223.5.5.5 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot -exclude-default-group
server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com
GROUP_CONFIG
group_output="$(
  CAPTURE_DIR="$TMP/captured" \
  SMARTDNS_BIN="$TMP/bin/smartdns" \
  DIG_BIN="$TMP/bin/dig" \
  sh "$DIAGNOSTIC" "$TMP/smartdns-groups.conf" 2>&1 || true
)"
printf '%s\n' "$group_output" | grep -Fq 'IPv4 OK https://dns.alidns.com/dns-query (group=china-dot'
printf '%s\n' "$group_output" | grep -Fq 'IPv4 FAIL https://cloudflare-dns.com/dns-query (group=default'
printf '%s\n' "$group_output" | grep -Fq 'DoH/443 group summary: china-dot 1/1 healthy'
printf '%s\n' "$group_output" | grep -Fq 'DoH/443 group summary: default 0/1 healthy'
china_probe="$(find "$TMP/captured" -type f -name 'probe-1.conf' -print -quit)"
[ -n "$china_probe" ]
grep -Fq 'bind 127.0.0.1:30001 -group china-dot' "$china_probe"
grep -Fq 'bind-tcp 127.0.0.1:30001 -group china-dot' "$china_probe"
grep -Fq 'server-https https://dns.alidns.com/dns-query -host-ip 223.5.5.5 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot -exclude-default-group' "$china_probe"
printf '%s\n' "$group_output" | grep -Fq 'one or more SmartDNS upstream groups have no verified DNS endpoint'
if CAPTURE_DIR="$TMP/captured" SMARTDNS_BIN="$TMP/bin/smartdns" DIG_BIN="$TMP/bin/dig" sh "$DIAGNOSTIC" "$TMP/smartdns-groups.conf" >/dev/null 2>&1; then
  echo "diagnostic passed despite a fully unavailable default upstream group" >&2
  exit 1
fi


# An all-excluded configuration has no default upstream at all. The primary
# listener still depends on the default group, so this must fail closed.
cat > "$TMP/smartdns-no-default.conf" <<'NO_DEFAULT_CONFIG'
server-https https://dns.alidns.com/dns-query -host-ip 223.5.5.5 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot -exclude-default-group
NO_DEFAULT_CONFIG
no_default_output="$(
  CAPTURE_DIR="$TMP/captured" \
  SMARTDNS_BIN="$TMP/bin/smartdns" \
  DIG_BIN="$TMP/bin/dig" \
  sh "$DIAGNOSTIC" "$TMP/smartdns-no-default.conf" 2>&1 || true
)"
printf '%s\n' "$no_default_output" | grep -Fq 'DoH/443 group summary: default 0/0 healthy'
printf '%s\n' "$no_default_output" | grep -Fq 'one or more SmartDNS upstream groups have no verified DNS endpoint'
if CAPTURE_DIR="$TMP/captured" SMARTDNS_BIN="$TMP/bin/smartdns" DIG_BIN="$TMP/bin/dig" sh "$DIAGNOSTIC" "$TMP/smartdns-no-default.conf" >/dev/null 2>&1; then
  echo "diagnostic passed without any default-group upstream" >&2
  exit 1
fi


# A named group without -exclude-default-group belongs to both that group
# and default; its failure must be visible even if another default server works.
cat > "$TMP/smartdns-shared-group.conf" <<'SHARED_GROUP_CONFIG'
server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com
server-https https://dns.alidns.com/dns-query -host-ip 223.5.5.5 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot
SHARED_GROUP_CONFIG
shared_group_output="$(
  CAPTURE_DIR="$TMP/captured" \
  SMARTDNS_BIN="$TMP/bin/smartdns" \
  DIG_BIN="$TMP/bin/dig" \
  sh "$DIAGNOSTIC" "$TMP/smartdns-shared-group.conf" 2>&1 || true
)"
printf '%s\n' "$shared_group_output" | grep -Fq 'DoH/443 group summary: default 1/2 healthy'
printf '%s\n' "$shared_group_output" | grep -Fq 'DoH/443 group summary: china-dot 0/1 healthy'
if CAPTURE_DIR="$TMP/captured" SMARTDNS_BIN="$TMP/bin/smartdns" DIG_BIN="$TMP/bin/dig" sh "$DIAGNOSTIC" "$TMP/smartdns-shared-group.conf" >/dev/null 2>&1; then
  echo "diagnostic passed despite an unavailable named upstream group" >&2
  exit 1
fi

echo "Per-upstream DoH/443 diagnostic contract tests passed"
 "$captured"
grep -Eq '^cache-file .*/probe-1\.cache
! grep -q -- '-group' "$captured"
! grep -q -- '-exclude-default-group' "$captured"

failure_output="$(
  CAPTURE_DIR="$TMP/captured" \
  SMARTDNS_BIN="$TMP/bin/smartdns" \
  DIG_BIN="$TMP/bin/dig" \
  FAKE_DOH_FAIL_ALL=1 \
  FAKE_SMARTDNS_LOG='TLS handshake failed: certificate verify failed (unknown ca)' \
  sh "$DIAGNOSTIC" "$TMP/smartdns.conf" 2>&1 || true
)"
printf '%s\n' "$failure_output" | grep -Fq 'reason=TLS_CERTIFICATE'

# A refused connection from dig is the temporary local probe listener, not
# proof that the remote HTTPS/443 endpoint refused the DNS query.
listener_failure_output="$(
  CAPTURE_DIR="$TMP/captured" SMARTDNS_BIN="$TMP/bin/smartdns" DIG_BIN="$TMP/bin/dig" \
  FAKE_DOH_FAIL_ALL=1 FAKE_DIG_ERROR='communications error to 127.0.0.1#30001: connection refused' \
  sh "$DIAGNOSTIC" "$TMP/smartdns.conf" 2>&1 || true
)"
printf '%s\n' "$listener_failure_output" | grep -Fq 'reason=LOCAL_PROBE_LISTENER_FAILED'

# Unknown SmartDNS diagnostics remain visible, but proxy credentials and
# token-like values must never be echoed into CI logs.
detail_output="$(
  CAPTURE_DIR="$TMP/captured" SMARTDNS_BIN="$TMP/bin/smartdns" DIG_BIN="$TMP/bin/dig" \
  FAKE_DOH_FAIL_ALL=1 FAKE_SMARTDNS_LOG='upstream connect error socks5://alice:secret@example.invalid:1080 token=abc123' \
  FAKE_DIG_ERROR='no servers could be reached' \
  sh "$DIAGNOSTIC" "$TMP/smartdns.conf" 2>&1 || true
)"
printf '%s\n' "$detail_output" | grep -Fq 'DoH/443 detail https://cloudflare-dns.com/dns-query:'
printf '%s\n' "$detail_output" | grep -Fq 'socks5://[REDACTED]@'
printf '%s\n' "$detail_output" | grep -Fq 'token=[REDACTED]'
if printf '%s\n' "$detail_output" | grep -Eq 'secret|abc123|alice:'; then
  echo "diagnostic leaked proxy credentials or token material" >&2
  exit 1
fi
if CAPTURE_DIR="$TMP/captured" \
   SMARTDNS_BIN="$TMP/bin/smartdns" \
   DIG_BIN="$TMP/bin/dig" \
   FAKE_DOH_FAIL_ALL=1 \
   sh "$DIAGNOSTIC" "$TMP/smartdns.conf" >/dev/null 2>&1; then
  echo "diagnostic unexpectedly passed when every DoH/443 endpoint failed" >&2
  exit 1
fi

# CRLF is accepted by the production config validator. Normalize it before
# parsing endpoint and TLS verification options.
printf '%s\r\n' \
  'server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com' \
  > "$TMP/smartdns-crlf.conf"
crlf_output="$(
  CAPTURE_DIR="$TMP/captured" \
  SMARTDNS_BIN="$TMP/bin/smartdns" \
  DIG_BIN="$TMP/bin/dig" \
  sh "$DIAGNOSTIC" "$TMP/smartdns-crlf.conf"
)"
printf '%s\n' "$crlf_output" | grep -Fq 'IPv4 OK https://cloudflare-dns.com/dns-query'
printf '%s\n' "$crlf_output" | grep -Fq 'IPv4 1/1 healthy; IPv6 0/0 healthy'
crlf_probe="$(find "$TMP/captured" -type f -name 'probe-1.conf' -print -quit)"
[ -n "$crlf_probe" ]
! grep -q "$(printf '\r')" "$crlf_probe"


# A healthy endpoint in another group must not mask a default-group outage.
cat > "$TMP/smartdns-groups.conf" <<'GROUP_CONFIG'
server-https https://dns.alidns.com/dns-query -host-ip 223.5.5.5 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot -exclude-default-group
server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com
GROUP_CONFIG
group_output="$(
  CAPTURE_DIR="$TMP/captured" \
  SMARTDNS_BIN="$TMP/bin/smartdns" \
  DIG_BIN="$TMP/bin/dig" \
  sh "$DIAGNOSTIC" "$TMP/smartdns-groups.conf" 2>&1 || true
)"
printf '%s\n' "$group_output" | grep -Fq 'IPv4 OK https://dns.alidns.com/dns-query (group=china-dot'
printf '%s\n' "$group_output" | grep -Fq 'IPv4 FAIL https://cloudflare-dns.com/dns-query (group=default'
printf '%s\n' "$group_output" | grep -Fq 'DoH/443 group summary: china-dot 1/1 healthy'
printf '%s\n' "$group_output" | grep -Fq 'DoH/443 group summary: default 0/1 healthy'
china_probe="$(find "$TMP/captured" -type f -name 'probe-1.conf' -print -quit)"
[ -n "$china_probe" ]
grep -Fq 'bind 127.0.0.1:30001 -group china-dot' "$china_probe"
grep -Fq 'bind-tcp 127.0.0.1:30001 -group china-dot' "$china_probe"
grep -Fq 'server-https https://dns.alidns.com/dns-query -host-ip 223.5.5.5 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot -exclude-default-group' "$china_probe"
printf '%s\n' "$group_output" | grep -Fq 'one or more SmartDNS upstream groups have no verified DNS endpoint'
if CAPTURE_DIR="$TMP/captured" SMARTDNS_BIN="$TMP/bin/smartdns" DIG_BIN="$TMP/bin/dig" sh "$DIAGNOSTIC" "$TMP/smartdns-groups.conf" >/dev/null 2>&1; then
  echo "diagnostic passed despite a fully unavailable default upstream group" >&2
  exit 1
fi


# An all-excluded configuration has no default upstream at all. The primary
# listener still depends on the default group, so this must fail closed.
cat > "$TMP/smartdns-no-default.conf" <<'NO_DEFAULT_CONFIG'
server-https https://dns.alidns.com/dns-query -host-ip 223.5.5.5 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot -exclude-default-group
NO_DEFAULT_CONFIG
no_default_output="$(
  CAPTURE_DIR="$TMP/captured" \
  SMARTDNS_BIN="$TMP/bin/smartdns" \
  DIG_BIN="$TMP/bin/dig" \
  sh "$DIAGNOSTIC" "$TMP/smartdns-no-default.conf" 2>&1 || true
)"
printf '%s\n' "$no_default_output" | grep -Fq 'DoH/443 group summary: default 0/0 healthy'
printf '%s\n' "$no_default_output" | grep -Fq 'one or more SmartDNS upstream groups have no verified DNS endpoint'
if CAPTURE_DIR="$TMP/captured" SMARTDNS_BIN="$TMP/bin/smartdns" DIG_BIN="$TMP/bin/dig" sh "$DIAGNOSTIC" "$TMP/smartdns-no-default.conf" >/dev/null 2>&1; then
  echo "diagnostic passed without any default-group upstream" >&2
  exit 1
fi


# A named group without -exclude-default-group belongs to both that group
# and default; its failure must be visible even if another default server works.
cat > "$TMP/smartdns-shared-group.conf" <<'SHARED_GROUP_CONFIG'
server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com
server-https https://dns.alidns.com/dns-query -host-ip 223.5.5.5 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot
SHARED_GROUP_CONFIG
shared_group_output="$(
  CAPTURE_DIR="$TMP/captured" \
  SMARTDNS_BIN="$TMP/bin/smartdns" \
  DIG_BIN="$TMP/bin/dig" \
  sh "$DIAGNOSTIC" "$TMP/smartdns-shared-group.conf" 2>&1 || true
)"
printf '%s\n' "$shared_group_output" | grep -Fq 'DoH/443 group summary: default 1/2 healthy'
printf '%s\n' "$shared_group_output" | grep -Fq 'DoH/443 group summary: china-dot 0/1 healthy'
if CAPTURE_DIR="$TMP/captured" SMARTDNS_BIN="$TMP/bin/smartdns" DIG_BIN="$TMP/bin/dig" sh "$DIAGNOSTIC" "$TMP/smartdns-shared-group.conf" >/dev/null 2>&1; then
  echo "diagnostic passed despite an unavailable named upstream group" >&2
  exit 1
fi

echo "Per-upstream DoH/443 diagnostic contract tests passed"
 "$captured"
pid_dir="$(sed -n 's#^pid-file \(.*\)/probe-1\.pid$#\1#p' "$captured")"
cache_dir="$(sed -n 's#^cache-file \(.*\)/probe-1\.cache$#\1#p' "$captured")"
[ -n "$pid_dir" ] && [ "$pid_dir" = "$cache_dir" ]
! grep -q -- '-group' "$captured"
! grep -q -- '-exclude-default-group' "$captured"

failure_output="$(
  CAPTURE_DIR="$TMP/captured" \
  SMARTDNS_BIN="$TMP/bin/smartdns" \
  DIG_BIN="$TMP/bin/dig" \
  FAKE_DOH_FAIL_ALL=1 \
  FAKE_SMARTDNS_LOG='TLS handshake failed: certificate verify failed (unknown ca)' \
  sh "$DIAGNOSTIC" "$TMP/smartdns.conf" 2>&1 || true
)"
printf '%s\n' "$failure_output" | grep -Fq 'reason=TLS_CERTIFICATE'

# A refused connection from dig is the temporary local probe listener, not
# proof that the remote HTTPS/443 endpoint refused the DNS query.
listener_failure_output="$(
  CAPTURE_DIR="$TMP/captured" SMARTDNS_BIN="$TMP/bin/smartdns" DIG_BIN="$TMP/bin/dig" \
  FAKE_DOH_FAIL_ALL=1 FAKE_DIG_ERROR='communications error to 127.0.0.1#30001: connection refused' \
  sh "$DIAGNOSTIC" "$TMP/smartdns.conf" 2>&1 || true
)"
printf '%s\n' "$listener_failure_output" | grep -Fq 'reason=LOCAL_PROBE_LISTENER_FAILED'

# Unknown SmartDNS diagnostics remain visible, but proxy credentials and
# token-like values must never be echoed into CI logs.
detail_output="$(
  CAPTURE_DIR="$TMP/captured" SMARTDNS_BIN="$TMP/bin/smartdns" DIG_BIN="$TMP/bin/dig" \
  FAKE_DOH_FAIL_ALL=1 FAKE_SMARTDNS_LOG='upstream connect error socks5://alice:secret@example.invalid:1080 token=abc123' \
  FAKE_DIG_ERROR='no servers could be reached' \
  sh "$DIAGNOSTIC" "$TMP/smartdns.conf" 2>&1 || true
)"
printf '%s\n' "$detail_output" | grep -Fq 'DoH/443 detail https://cloudflare-dns.com/dns-query:'
printf '%s\n' "$detail_output" | grep -Fq 'socks5://[REDACTED]@'
printf '%s\n' "$detail_output" | grep -Fq 'token=[REDACTED]'
if printf '%s\n' "$detail_output" | grep -Eq 'secret|abc123|alice:'; then
  echo "diagnostic leaked proxy credentials or token material" >&2
  exit 1
fi
if CAPTURE_DIR="$TMP/captured" \
   SMARTDNS_BIN="$TMP/bin/smartdns" \
   DIG_BIN="$TMP/bin/dig" \
   FAKE_DOH_FAIL_ALL=1 \
   sh "$DIAGNOSTIC" "$TMP/smartdns.conf" >/dev/null 2>&1; then
  echo "diagnostic unexpectedly passed when every DoH/443 endpoint failed" >&2
  exit 1
fi

# CRLF is accepted by the production config validator. Normalize it before
# parsing endpoint and TLS verification options.
printf '%s\r\n' \
  'server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com' \
  > "$TMP/smartdns-crlf.conf"
crlf_output="$(
  CAPTURE_DIR="$TMP/captured" \
  SMARTDNS_BIN="$TMP/bin/smartdns" \
  DIG_BIN="$TMP/bin/dig" \
  sh "$DIAGNOSTIC" "$TMP/smartdns-crlf.conf"
)"
printf '%s\n' "$crlf_output" | grep -Fq 'IPv4 OK https://cloudflare-dns.com/dns-query'
printf '%s\n' "$crlf_output" | grep -Fq 'IPv4 1/1 healthy; IPv6 0/0 healthy'
crlf_probe="$(find "$TMP/captured" -type f -name 'probe-1.conf' -print -quit)"
[ -n "$crlf_probe" ]
! grep -q "$(printf '\r')" "$crlf_probe"


# A healthy endpoint in another group must not mask a default-group outage.
cat > "$TMP/smartdns-groups.conf" <<'GROUP_CONFIG'
server-https https://dns.alidns.com/dns-query -host-ip 223.5.5.5 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot -exclude-default-group
server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com
GROUP_CONFIG
group_output="$(
  CAPTURE_DIR="$TMP/captured" \
  SMARTDNS_BIN="$TMP/bin/smartdns" \
  DIG_BIN="$TMP/bin/dig" \
  sh "$DIAGNOSTIC" "$TMP/smartdns-groups.conf" 2>&1 || true
)"
printf '%s\n' "$group_output" | grep -Fq 'IPv4 OK https://dns.alidns.com/dns-query (group=china-dot'
printf '%s\n' "$group_output" | grep -Fq 'IPv4 FAIL https://cloudflare-dns.com/dns-query (group=default'
printf '%s\n' "$group_output" | grep -Fq 'DoH/443 group summary: china-dot 1/1 healthy'
printf '%s\n' "$group_output" | grep -Fq 'DoH/443 group summary: default 0/1 healthy'
china_probe="$(find "$TMP/captured" -type f -name 'probe-1.conf' -print -quit)"
[ -n "$china_probe" ]
grep -Fq 'bind 127.0.0.1:30001 -group china-dot' "$china_probe"
grep -Fq 'bind-tcp 127.0.0.1:30001 -group china-dot' "$china_probe"
grep -Fq 'server-https https://dns.alidns.com/dns-query -host-ip 223.5.5.5 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot -exclude-default-group' "$china_probe"
printf '%s\n' "$group_output" | grep -Fq 'one or more SmartDNS upstream groups have no verified DNS endpoint'
if CAPTURE_DIR="$TMP/captured" SMARTDNS_BIN="$TMP/bin/smartdns" DIG_BIN="$TMP/bin/dig" sh "$DIAGNOSTIC" "$TMP/smartdns-groups.conf" >/dev/null 2>&1; then
  echo "diagnostic passed despite a fully unavailable default upstream group" >&2
  exit 1
fi


# An all-excluded configuration has no default upstream at all. The primary
# listener still depends on the default group, so this must fail closed.
cat > "$TMP/smartdns-no-default.conf" <<'NO_DEFAULT_CONFIG'
server-https https://dns.alidns.com/dns-query -host-ip 223.5.5.5 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot -exclude-default-group
NO_DEFAULT_CONFIG
no_default_output="$(
  CAPTURE_DIR="$TMP/captured" \
  SMARTDNS_BIN="$TMP/bin/smartdns" \
  DIG_BIN="$TMP/bin/dig" \
  sh "$DIAGNOSTIC" "$TMP/smartdns-no-default.conf" 2>&1 || true
)"
printf '%s\n' "$no_default_output" | grep -Fq 'DoH/443 group summary: default 0/0 healthy'
printf '%s\n' "$no_default_output" | grep -Fq 'one or more SmartDNS upstream groups have no verified DNS endpoint'
if CAPTURE_DIR="$TMP/captured" SMARTDNS_BIN="$TMP/bin/smartdns" DIG_BIN="$TMP/bin/dig" sh "$DIAGNOSTIC" "$TMP/smartdns-no-default.conf" >/dev/null 2>&1; then
  echo "diagnostic passed without any default-group upstream" >&2
  exit 1
fi


# A named group without -exclude-default-group belongs to both that group
# and default; its failure must be visible even if another default server works.
cat > "$TMP/smartdns-shared-group.conf" <<'SHARED_GROUP_CONFIG'
server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com
server-https https://dns.alidns.com/dns-query -host-ip 223.5.5.5 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot
SHARED_GROUP_CONFIG
shared_group_output="$(
  CAPTURE_DIR="$TMP/captured" \
  SMARTDNS_BIN="$TMP/bin/smartdns" \
  DIG_BIN="$TMP/bin/dig" \
  sh "$DIAGNOSTIC" "$TMP/smartdns-shared-group.conf" 2>&1 || true
)"
printf '%s\n' "$shared_group_output" | grep -Fq 'DoH/443 group summary: default 1/2 healthy'
printf '%s\n' "$shared_group_output" | grep -Fq 'DoH/443 group summary: china-dot 0/1 healthy'
if CAPTURE_DIR="$TMP/captured" SMARTDNS_BIN="$TMP/bin/smartdns" DIG_BIN="$TMP/bin/dig" sh "$DIAGNOSTIC" "$TMP/smartdns-shared-group.conf" >/dev/null 2>&1; then
  echo "diagnostic passed despite an unavailable named upstream group" >&2
  exit 1
fi

echo "Per-upstream DoH/443 diagnostic contract tests passed"
