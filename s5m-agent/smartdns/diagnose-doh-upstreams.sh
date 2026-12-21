#!/bin/sh
# Diagnose every configured hostname-based DoH upstream through the same Mihomo policy used
# by SmartDNS. Each temporary resolver runs as the smartdns process, so
# PROCESS-NAME,smartdns routing and explicit SmartDNS SOCKS proxies still apply.
set -eu
set -f

CONFIG_PATH="${1:-${SMARTDNS_CONFIG_PATH:-${MIHOMO_HOME:-/data}/smartdns.conf}}"
SMARTDNS_BIN="${SMARTDNS_BIN:-/usr/sbin/smartdns}"
DIG_BIN="${DIG_BIN:-dig}"
CR="$(printf '\r')"

fail() {
  printf 'DoH/443 diagnostic: %s\n' "$*" >&2
  exit 1
}

[ -r "$CONFIG_PATH" ] || fail "cannot read SmartDNS config: $CONFIG_PATH"
[ -x "$SMARTDNS_BIN" ] || fail "SmartDNS binary is not executable: $SMARTDNS_BIN"
command -v "$DIG_BIN" >/dev/null 2>&1 || fail "dig is unavailable"

TMP_DIR="$(mktemp -d)"
cleanup() {
  if [ -n "${PROBE_PID:-}" ]; then
    kill -TERM "$PROBE_PID" 2>/dev/null || true
    wait "$PROBE_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT HUP INT TERM

awk '$1 == "proxy-server" || $1 == "server" || $1 == "nameserver" { print }' "$CONFIG_PATH" > "$TMP_DIR/proxies.conf"

ipv4_total=0
ipv4_ok=0
ipv6_total=0
ipv6_ok=0
total=0
index=0
GROUP_RESULTS="$TMP_DIR/group-results.tsv"
: > "$GROUP_RESULTS"

record_group_result() {
  result_status="$1"
  printf '%s\t%s\t%s\n' "$group_label" "$family" "$result_status" >> "$GROUP_RESULTS"
  # Named-group servers also belong to default unless explicitly excluded.
  if [ "$exclude_default_group" -eq 0 ] && [ "$upstream_group" != "default" ]; then
    printf '%s\t%s\t%s\n' "default" "$family" "$result_status" >> "$GROUP_RESULTS"
  fi
}

while IFS= read -r line; do
  # SmartDNS config validation accepts CRLF; normalize each line before token parsing.
  line=${line%"$CR"}
  case "$line" in
    "server-https "*) ;;
    *) continue ;;
  esac

  # The validated SmartDNS config uses whitespace-delimited options. Disable
  # pathname expansion above so parsing cannot expand user-controlled globs.
  set -- $line
  [ "$#" -ge 2 ] || continue
  endpoint="$2"
  family=Hostname
  host_name=""
  verify_name=""
  upstream_group="default"
  exclude_default_group=0
  verification_disabled=0
  server_line="server-https $endpoint"
  shift 2
  while [ "$#" -gt 0 ]; do
    case "$1" in
      -group)
        [ "$#" -ge 2 ] || break
        upstream_group="$2"
        server_line="$server_line -group $2"
        shift 2
        ;;
      -exclude-default-group)
        exclude_default_group=1
        server_line="$server_line -exclude-default-group"
        shift
        ;;
      -host-ip)
        [ "$#" -ge 2 ] || break
        host_ip="$2"
        case "$host_ip" in
          *:*) family=IPv6; ipv6_total=$((ipv6_total + 1)) ;;
          *.*) family=IPv4; ipv4_total=$((ipv4_total + 1)) ;;
        esac
        server_line="$server_line -host-ip $2"
        shift 2
        ;;
      -host-name)
        [ "$#" -ge 2 ] || break
        host_name="$2"
        server_line="$server_line -host-name $2"
        shift 2
        ;;
      -tls-host-verify)
        [ "$#" -ge 2 ] || break
        verify_name="$2"
        server_line="$server_line -tls-host-verify $2"
        shift 2
        ;;
      -http-host)
        [ "$#" -ge 2 ] || break
        server_line="$server_line -http-host $2"
        shift 2
        ;;
      -proxy)
        [ "$#" -ge 2 ] || break
        server_line="$server_line -proxy $2"
        shift 2
        ;;
      -no-check-certificate|-k)
        verification_disabled=1
        server_line="$server_line $1"
        shift
        ;;
      *)
        # Preserve any additional server-https options supported by the pinned
        # SmartDNS build. Values are already tokenized and never evaluated.
        server_line="$server_line $1"
        shift
        ;;
    esac
  done

  index=$((index + 1))
  total=$((total + 1))
  # Test the upstream in the group it actually belongs to. A named group
  # without -exclude-default-group also contributes to the default group;
  # record_group_result accounts for that additional membership separately.
  group_label="$upstream_group"
  if [ "$verification_disabled" -eq 1 ] || [ -z "$host_name" ] || [ -z "$verify_name" ] || [ "$host_name" != "$verify_name" ]; then
    printf '%s FAIL %s (group=%s, SNI=%s, verify=%s, reason=TLS_CERTIFICATE)\n' "$family" "$endpoint" "$group_label" "$host_name" "$verify_name"
    record_group_result failed
    continue
  fi
  port=$((30000 + index))
  probe_config="$TMP_DIR/probe-$index.conf"
  probe_log="$TMP_DIR/probe-$index.log"
  dig_log="$TMP_DIR/dig-$index.log"
  {
    # Keep this short-lived probe independent from the live SmartDNS daemon.
    printf 'cache-file %s\n' "$TMP_DIR/probe-$index.cache"
    if [ "$upstream_group" = "default" ]; then
      printf 'bind 127.0.0.1:%s\n' "$port"
      printf 'bind-tcp 127.0.0.1:%s\n' "$port"
    else
      printf 'bind 127.0.0.1:%s -group %s\n' "$port" "$upstream_group"
      printf 'bind-tcp 127.0.0.1:%s -group %s\n' "$port" "$upstream_group"
    fi
    cat "$TMP_DIR/proxies.conf"
    printf '%s\n' "$server_line"
    printf 'log-level debug\nlog-console yes\n'
  } > "$probe_config"

  result=failed
  PROBE_PID=""
  "$SMARTDNS_BIN" -f -x -p "$TMP_DIR/probe-$index.pid" -c "$probe_config" > "$probe_log" 2>&1 &
  PROBE_PID=$!
  # A real DNS request validates TCP connect, TLS/SNI/certificate verification,
  # and a complete DNS response through the SmartDNS process routing policy.
  attempt=0
  while [ "$attempt" -lt 3 ]; do
    sleep 0.2
    if "$DIG_BIN" +time=2 +tries=1 +short @127.0.0.1 -p "$port" example.com A 2>"$dig_log" |
        grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; then
      result=ok
      break
    fi
    attempt=$((attempt + 1))
  done
  kill -TERM "$PROBE_PID" 2>/dev/null || true
  wait "$PROBE_PID" 2>/dev/null || true
  PROBE_PID=""

  if [ "$result" = ok ]; then
    printf '%s OK %s (group=%s, SNI=%s, verify=%s)\n' "$family" "$endpoint" "$group_label" "$host_name" "$verify_name"
    record_group_result ok
    if [ "$family" = IPv4 ]; then ipv4_ok=$((ipv4_ok + 1)); else ipv6_ok=$((ipv6_ok + 1)); fi
  else
    failure_reason=NO_VALID_DNS_RESPONSE
    if grep -Eiq 'Server is already running|already running, pid' "$probe_log"; then
      failure_reason=LOCAL_PROBE_START_FAILED
    fi
    if [ "$failure_reason" != LOCAL_PROBE_START_FAILED ] && grep -Eiq 'certificate verify failed|certificate.*(invalid|expired)|x509|verify error|unknown ca' "$probe_log"; then
      failure_reason=TLS_CERTIFICATE
    elif [ "$failure_reason" != LOCAL_PROBE_START_FAILED ] && grep -Eiq 'handshake|tls.*(alert|error|fail)|unexpected eof' "$probe_log"; then
      failure_reason=TLS_HANDSHAKE
    elif [ "$failure_reason" != LOCAL_PROBE_START_FAILED ] && grep -Eiq 'network is unreachable|no route to host|address not available' "$probe_log"; then
      failure_reason=NETWORK_UNREACHABLE
    elif [ "$failure_reason" != LOCAL_PROBE_START_FAILED ] && grep -Eiq 'connection refused' "$probe_log"; then
      failure_reason=CONNECTION_REFUSED
    elif [ "$failure_reason" != LOCAL_PROBE_START_FAILED ] && grep -Eiq 'connection reset|broken pipe' "$probe_log"; then
      failure_reason=CONNECTION_RESET
    elif [ "$failure_reason" != LOCAL_PROBE_START_FAILED ] && grep -Eiq 'timed out|i/o timeout|timeout' "$probe_log"; then
      failure_reason=TIMEOUT
    elif grep -Eiq 'connection refused|connection reset|connection timed out' "$dig_log"; then
      failure_reason=LOCAL_PROBE_LISTENER_FAILED
    elif grep -Eiq 'timed out|i/o timeout|timeout' "$dig_log"; then
      failure_reason=DNS_QUERY_TIMEOUT
    elif grep -Eiq 'communications error|no servers could be reached' "$dig_log"; then
      failure_reason=DNS_QUERY_FAILED
    fi
    printf '%s FAIL %s (group=%s, SNI=%s, verify=%s, reason=%s)\n' "$family" "$endpoint" "$group_label" "$host_name" "$verify_name" "$failure_reason"
    # Preserve a small, credential-redacted tail from both the temporary
    # SmartDNS process and dig. Unknown failures must not collapse into an
    # unhelpful NO_VALID_DNS_RESPONSE with their only evidence discarded.
    failure_detail="$(cat "$probe_log" "$dig_log" 2>/dev/null | tail -n 6 | tr '\r\n' '  ' | sed -E 's#([[:alpha:]][[:alnum:]+.-]*://)[^/@[:space:]]+@#\1[REDACTED]@#g; s/((password|passwd|token|secret|authorization|api[_-]?key)[[:space:]]*[:=][[:space:]]*)[^,;[:space:]]+/\1[REDACTED]/Ig' | cut -c1-480)"
    if [ -n "$failure_detail" ]; then
      printf 'DoH/443 detail %s: %s\n' "$endpoint" "$failure_detail"
    fi
    record_group_result failed
  fi
done < "$CONFIG_PATH"

[ "$total" -gt 0 ] || fail "no server-https upstreams were found"
printf 'DoH/443 summary: IPv4 %s/%s healthy; IPv6 %s/%s healthy\n' "$ipv4_ok" "$ipv4_total" "$ipv6_ok" "$ipv6_total"

# A healthy endpoint in another SmartDNS group must not mask a listener outage.
group_status=0
if awk -F '\t' 'BEGIN { total["default"] = 0 } { total[$1]++; if ($3 == "ok") healthy[$1]++ } END { for (group in total) { count = healthy[group] + 0; printf "DoH/443 group summary: %s %d/%d healthy\n", group, count, total[group]; if (count == 0) failed = 1 } exit failed }' "$GROUP_RESULTS" > "$TMP_DIR/group-summary"; then
  :
else
  group_status=1
fi
cat "$TMP_DIR/group-summary"
if [ "$group_status" -ne 0 ]; then
  printf 'WARNING: at least one SmartDNS upstream group has no verified endpoint; its listener cannot resolve reliably\n' >&2
fi

if [ "$ipv4_total" -gt 0 ] && [ "$ipv4_ok" -eq 0 ]; then
  printf 'WARNING: all IPv4 DoH upstream probes failed\n' >&2
fi
if [ "$ipv6_total" -gt 0 ] && [ "$ipv6_ok" -eq 0 ]; then
  printf 'WARNING: all IPv6 DoH upstream probes failed; healthy IPv4 upstreams remain usable\n' >&2
fi

# A single-family outage is diagnostic, not a reason to disable that family.
# Each configured group backs a distinct listener/policy and must retain at
# least one verified endpoint; the default group is required by listener 6053.
[ $((ipv4_ok + ipv6_ok)) -gt 0 ] || fail "no DoH upstream completed a verified DNS query"
[ "$group_status" -eq 0 ] || fail "one or more SmartDNS upstream groups have no verified DNS endpoint"
exit 0
