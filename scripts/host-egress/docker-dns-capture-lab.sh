#!/usr/bin/env bash
# Disposable-host packet-capture harness for Docker embedded DNS.
# This script deliberately refuses to run without an explicit destructive-lab acknowledgement.
set -Eeuo pipefail
umask 077

: "${S5M_EGRESS_LAB_CONFIRM:?Set S5M_EGRESS_LAB_CONFIRM=DISPOSABLE_HOST to confirm this is a disposable test host}"
[[ "$S5M_EGRESS_LAB_CONFIRM" == "DISPOSABLE_HOST" ]] || { echo "Refusing: confirmation value mismatch" >&2; exit 2; }
[[ $EUID -eq 0 ]] || { echo "Run as root on a disposable Docker host" >&2; exit 2; }
: "${S5M_EGRESS_LAB_IMAGE:?Set S5M_EGRESS_LAB_IMAGE to an approved image pinned by sha256 digest}"
[[ "$S5M_EGRESS_LAB_IMAGE" =~ ^[a-z0-9./:_-]+@sha256:[a-f0-9]{64}$ ]] || {
  echo "Refusing: S5M_EGRESS_LAB_IMAGE must be a lowercase image reference pinned by a 64-character sha256 digest (no mutable tag)" >&2
  exit 2
}

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
CONTROLLER="$ROOT/scripts/host-egress/controller.py"
for cmd in docker nft tcpdump tshark ip nsenter python3; do
  command -v "$cmd" >/dev/null || { echo "Missing required command: $cmd" >&2; exit 2; }
done
[[ -f "$CONTROLLER" ]] || { echo "Missing controller: $CONTROLLER" >&2; exit 2; }
docker info >/dev/null

STAMP="$(date -u +%Y%m%dT%H%M%SZ)-$$"
WORK="$(mktemp -d "/var/tmp/s5m-egress-lab.$STAMP.XXXXXX")"
NETWORK="s5m-egress-lab-$STAMP"
CONTAINER="s5m-egress-lab-$STAMP"
LAB_TABLE="s5m_agent_dns_egress_lab_${STAMP//[^A-Za-z0-9]/_}"
CONFIG="/etc/s5m-agent-egress/config.$STAMP.json"
TABLE_PRESENT=0
NETWORK_CREATED=0
CONTAINER_CREATED=0
CONFIG_CREATED=0
CAP_PIDS=()
EVENT_MONITOR_PID=0
stop_event_monitor() {
  [[ "$EVENT_MONITOR_PID" -gt 0 ]] || return 0
  local children child
  children="$(cat "/proc/$EVENT_MONITOR_PID/task/$EVENT_MONITOR_PID/children" 2>/dev/null || true)"
  for child in $children; do kill "$child" 2>/dev/null || true; done
  kill "$EVENT_MONITOR_PID" 2>/dev/null || true
  wait "$EVENT_MONITOR_PID" 2>/dev/null || true
  EVENT_MONITOR_PID=0
}
cleanup() {
  set +e
  for pid in "${CAP_PIDS[@]}"; do kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; done
  stop_event_monitor
  if [[ $TABLE_PRESENT -eq 1 ]]; then python3 "$CONTROLLER" remove --config "$CONFIG" >/dev/null 2>&1; fi
  if [[ $CONTAINER_CREATED -eq 1 ]]; then docker rm -f "$CONTAINER" >/dev/null 2>&1; fi
  if [[ $NETWORK_CREATED -eq 1 ]]; then docker network rm "$NETWORK" >/dev/null 2>&1; fi
  if [[ $CONFIG_CREATED -eq 1 ]]; then rm -f -- "$CONFIG"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Never overwrite an existing guard configuration/table. The lab uses a unique
# container name and config path, so it cannot target the production Agent.
if [[ -e "$CONFIG" || -L "$CONFIG" ]]; then
  echo "Refusing: $CONFIG already exists" >&2; exit 2
fi
if nft list table inet "$LAB_TABLE" >/dev/null 2>&1; then
  echo "Refusing: this unique lab nftables table already exists" >&2; exit 2
fi

EXT_IF="$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
[[ -n "$EXT_IF" ]] || { echo "Cannot determine external IPv4 interface" >&2; exit 2; }
EXT_IF6=""
if [[ "${S5M_EGRESS_LAB_IPV6:-0}" == "1" ]]; then
  EXT_IF6="$(ip -6 route get 2606:4700:4700::1111 | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
  [[ -n "$EXT_IF6" ]] || { echo "IPv6 lab requested but no IPv6 route/interface exists" >&2; exit 2; }
fi

if [[ ! -d /etc/s5m-agent-egress ]]; then
  install -d -o root -g root -m 0700 /etc/s5m-agent-egress
fi
if [[ "${S5M_EGRESS_LAB_IPV6:-0}" == "1" ]]; then
  docker network create --ipv6 "$NETWORK" >/dev/null
else
  docker network create "$NETWORK" >/dev/null
fi
NETWORK_CREATED=1
docker network inspect "$NETWORK" >"$WORK/network-inspect.json"
NET_ID="$(docker network inspect -f '{{.Id}}' "$NETWORK")"
BRIDGE_OPTION="$(docker network inspect -f '{{ index .Options "com.docker.network.bridge.name" }}' "$NETWORK")"
if [[ -n "$BRIDGE_OPTION" && "$BRIDGE_OPTION" != "<no value>" ]]; then
  BRIDGE="$BRIDGE_OPTION"
else
  # Docker's default bridge driver names user-defined bridge links br-<12 id chars>.
  BRIDGE="br-${NET_ID:0:12}"
fi
ip link show dev "$BRIDGE" >/dev/null 2>&1 || {
  echo "Cannot resolve the actual Docker bridge interface ($BRIDGE); refusing to capture an assumed interface" >&2
  exit 1
}
# Set cleanup before docker run so a failed client response cannot leave a lab container.
CONTAINER_CREATED=1
docker run -d --name "$CONTAINER" --network "$NETWORK" "$S5M_EGRESS_LAB_IMAGE" sleep infinity >/dev/null
docker inspect "$CONTAINER" >"$WORK/container-inspect.json"
docker exec "$CONTAINER" python3 -c 'import socket' >/dev/null || {
  echo "The netshoot container must provide Python 3 for UDP/853 port-level probes" >&2
  exit 2
}
docker exec "$CONTAINER" sh -c 'command -v curl >/dev/null && curl --help all | grep -q -- --doh-url' || {
  echo "The pinned lab image must provide curl with DoH support (--doh-url)" >&2
  exit 2
}
docker exec "$CONTAINER" command -v kdig >/dev/null || { echo "The pinned lab image must provide kdig with DoT and DoQ support" >&2; exit 2; }
docker exec "$CONTAINER" curl -V | grep -qi HTTP3 || { echo "The pinned lab image must provide curl built with HTTP/3 support" >&2; exit 2; }
docker cp "$ROOT/scripts/host-egress/protocol_probe.py" "$CONTAINER:/tmp/s5m-protocol-probe.py" >/dev/null

# The controller discovers the container's live bridge addresses and installs only its owned table.
CONFIG_CREATED=1
printf '{"version":1,"container":"%s","bootstrap_ipv4":[],"bootstrap_ipv6":[],"table":"%s"}\n' "$CONTAINER" "$LAB_TABLE" >"$CONFIG"
chown root:root "$CONFIG"
chmod 0600 "$CONFIG"
python3 "$CONTROLLER" check --config "$CONFIG"
# Prove the selected clients can complete actual encrypted DNS queries before installing the guard.
for qtype in A AAAA; do
  for mode in dot doq doh3; do
    probe_name="baseline-$mode-$STAMP.example.com"
    [[ "$mode" == "doh3" ]] && probe_name="example.com"
    docker exec "$CONTAINER" python3 /tmp/s5m-protocol-probe.py --mode "$mode" --family 4 --name "$probe_name" --type "$qtype" --timeout 8 >"$WORK/baseline-$mode-ipv4-$qtype.json" || { echo "Real IPv4 $mode baseline query failed ($qtype)" >&2; exit 1; }
    if [[ "${S5M_EGRESS_LAB_IPV6:-0}" == "1" ]]; then
      docker exec "$CONTAINER" python3 /tmp/s5m-protocol-probe.py --mode "$mode" --family 6 --name "$probe_name" --type "$qtype" --timeout 8 >"$WORK/baseline-$mode-ipv6-$qtype.json" || { echo "Real IPv6 $mode baseline query failed ($qtype)" >&2; exit 1; }
    fi
  done
done
# Cleanup also handles interruption immediately after the atomic nft transaction.
TABLE_PRESENT=1
python3 "$CONTROLLER" apply --config "$CONFIG"

# Use unique subdomains under example.com: special-use .invalid names may be
# short-circuited locally and would not prove that an upstream query was emitted.
Q_EMBED="embed-$STAMP.example.com"
Q_UDP="udp-$STAMP.example.com"
Q_TCP="tcp-$STAMP.example.com"
Q_V6="v6-$STAMP.example.com"
Q_V6_TCP="v6tcp-$STAMP.example.com"
FILTER='(udp port 53 or tcp port 53 or udp port 853 or tcp port 853 or tcp port 443 or udp port 443)'
tcpdump -U -n -i "$BRIDGE" -w "$WORK/bridge.pcap" "$FILTER" >/dev/null 2>&1 &
CAP_PIDS+=("$!")
tcpdump -U -n -i "$EXT_IF" -w "$WORK/external.pcap" "$FILTER" >/dev/null 2>&1 &
CAP_PIDS+=("$!")
if [[ -n "$EXT_IF6" && "$EXT_IF6" != "$EXT_IF" ]]; then
  tcpdump -U -n -i "$EXT_IF6" -w "$WORK/external-ipv6.pcap" "$FILTER" >/dev/null 2>&1 &
  CAP_PIDS+=("$!")
fi
CONTAINER_PID="$(docker inspect -f '{{.State.Pid}}' "$CONTAINER")"
[[ "$CONTAINER_PID" =~ ^[1-9][0-9]*$ ]] || { echo "Cannot determine live container PID for loopback capture" >&2; exit 1; }
nsenter -t "$CONTAINER_PID" -n tcpdump -U -n -i lo -w "$WORK/container-loopback.pcap" '(udp port 53 or tcp port 53)' >/dev/null 2>&1 &
CAP_PIDS+=("$!")
sleep 2
for pid in "${CAP_PIDS[@]}"; do
  kill -0 "$pid" 2>/dev/null || { echo "Packet capture failed to start (pid=$pid)" >&2; exit 1; }
done

# Capture both the embedded resolver path and explicit direct attempts.
# Probe both A and AAAA for each path; -6 selects IPv6 transport, while
# -t AAAA selects the DNS record type (these are independent dimensions).
Q_DOT="dot-$STAMP.example.com"
Q_DOQ="doq-$STAMP.example.com"
Q_DOH3="doh3-$STAMP.example.com"
for qtype in A AAAA; do
  docker exec "$CONTAINER" python3 /tmp/s5m-protocol-probe.py --mode dot --name "$Q_DOT" --type "$qtype" --timeout 5 >"$WORK/guarded-dot-$qtype.json" 2>&1 || true
  docker exec "$CONTAINER" python3 /tmp/s5m-protocol-probe.py --mode doq --name "$Q_DOQ" --type "$qtype" --timeout 5 >"$WORK/guarded-doq-$qtype.json" 2>&1 || true
  docker exec "$CONTAINER" python3 /tmp/s5m-protocol-probe.py --mode doh3 --name "example.com" --type "$qtype" --timeout 8 >"$WORK/guarded-doh3-$qtype.json" 2>&1 || true
  docker exec "$CONTAINER" dig +time=2 +tries=1 "$Q_EMBED" "$qtype" >/dev/null 2>&1 || true
  docker exec "$CONTAINER" dig +time=2 +tries=1 @8.8.8.8 "$Q_UDP" "$qtype" >/dev/null 2>&1 || true
  docker exec "$CONTAINER" dig +tcp +time=2 +tries=1 @8.8.8.8 "$Q_TCP" "$qtype" >/dev/null 2>&1 || true
  if [[ "${S5M_EGRESS_LAB_IPV6:-0}" == "1" ]]; then
    docker exec "$CONTAINER" dig -6 +time=2 +tries=1 @2606:4700:4700::1111 "$Q_V6" "$qtype" >/dev/null 2>&1 || true
    docker exec "$CONTAINER" dig -6 +tcp +time=2 +tries=1 @2606:4700:4700::1111 "$Q_V6_TCP" "$qtype" >/dev/null 2>&1 || true
  fi
done
if [[ "${S5M_EGRESS_LAB_IPV6:-0}" == "1" ]]; then
  for qtype in A AAAA; do
    for mode in dot doq doh3; do
      name="$Q_DOT"
      [[ "$mode" == "doq" ]] && name="$Q_DOQ"
      [[ "$mode" == "doh3" ]] && name="example.com"
      docker exec "$CONTAINER" python3 /tmp/s5m-protocol-probe.py --mode "$mode" --family 6 --name "$name" --type "$qtype" --timeout 8 >"$WORK/guarded-${mode}-ipv6-$qtype.json" 2>&1 || true
    done
  done
fi
# Execute a real DoH lookup through a pinned literal endpoint address.
# The DNS endpoint hostname is certificate-validated by curl; --resolve avoids
# using the container's ordinary resolver to bootstrap dns.google itself.
# The current narrow guard does not block TCP/443, so external visibility is
# an expected policy-gap finding and must make the acceptance report fail.
DOH_QUERY_SUCCESS=0
if docker exec "$CONTAINER" curl --fail --silent --show-error --max-time 12 \
    --resolve dns.google:443:8.8.8.8 \
    --doh-url https://dns.google/dns-query https://example.com/ -o /dev/null; then
  DOH_QUERY_SUCCESS=1
fi
DOH_V6_QUERY_SUCCESS=0
if [[ "${S5M_EGRESS_LAB_IPV6:-0}" == "1" ]] &&
   docker exec "$CONTAINER" curl --fail --silent --show-error --max-time 12 \
    --resolve 'dns.google:443:[2606:4700:4700::1111]' \
    --doh-url https://dns.google/dns-query https://example.com/ -o /dev/null; then
  DOH_V6_QUERY_SUCCESS=1
fi
# Separate generic HTTPS control proves the external capture interface is live.
docker exec "$CONTAINER" python3 -c 'import socket; s=socket.socket(); s.settimeout(3); s.connect_ex(("1.1.1.1",443)); s.close()' || true
if [[ "${S5M_EGRESS_LAB_IPV6:-0}" == "1" ]]; then
  docker exec "$CONTAINER" python3 -c 'import socket; s=socket.socket(socket.AF_INET6); s.settimeout(3); s.connect_ex(("2606:4700:4700::1111",443)); s.close()' || true
fi
docker exec "$CONTAINER" sh -c "printf x | timeout 3 openssl s_client -connect 1.1.1.1:853 -servername cloudflare-dns.com >/dev/null 2>&1" || true
# UDP/853 is the transport port used by DoQ. Send a datagram to exercise the
# firewall port policy; this is a port-level negative probe, not a QUIC handshake.
docker exec "$CONTAINER" python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(b"S5M-EGRESS-LAB-UDP853",("1.1.1.1",853)); s.close()'
if [[ "${S5M_EGRESS_LAB_IPV6:-0}" == "1" ]]; then
  docker exec "$CONTAINER" python3 -c 'import socket; s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM); s.sendto(b"S5M-EGRESS-LAB-UDP853-V6",("2606:4700:4700::1111",853)); s.close()'
  docker exec "$CONTAINER" sh -c "printf x | timeout 3 openssl s_client -connect '[2606:4700:4700::1111]:853' -servername cloudflare-dns.com >/dev/null 2>&1" || true
fi
sleep 2
for pid in "${CAP_PIDS[@]}"; do kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; done
CAP_PIDS=()
[[ -s "$WORK/container-loopback.pcap" ]] || {
  echo "Container network-namespace loopback capture is missing or empty" >&2
  exit 1
}
[[ -s "$WORK/bridge.pcap" && -s "$WORK/external.pcap" ]] || {
  echo "Packet capture output is missing or empty; refusing to report a pass" >&2
  exit 1
}

count_query() {
  local file="$1" name="$2" qtype="$3"
  tshark -r "$file" -Y "dns.qry.name == \"$name\" && dns.qry.type == $qtype" -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' '
}
count_external_query() {
  local name="$1" qtype="$2" count
  count="$(count_query "$WORK/external.pcap" "$name" "$qtype")"
  if [[ -n "$EXT_IF6" && "$EXT_IF6" != "$EXT_IF" && -s "$WORK/external-ipv6.pcap" ]]; then
    count=$((count + $(count_query "$WORK/external-ipv6.pcap" "$name" "$qtype")))
  fi
  printf '%s' "$count"
}
# Start the actual Docker event watcher; wait until its initial reconcile proves the event stream is connected.
python3 "$ROOT/scripts/host-egress/event_monitor.py" monitor --config "$CONFIG" >"$WORK/docker-event-monitor.log" 2>&1 &
EVENT_MONITOR_PID="$!"
for attempt in {1..20}; do
  grep -q "egress rules reconciled" "$WORK/docker-event-monitor.log" && break
  kill -0 "$EVENT_MONITOR_PID" 2>/dev/null || { echo "Docker event monitor exited before connecting" >&2; exit 1; }
  sleep 1
done
grep -q "egress rules reconciled" "$WORK/docker-event-monitor.log" || { echo "Docker event monitor did not complete its initial reconcile" >&2; exit 1; }
# Recreate the same named container with a different IPv4 address; Docker events must trigger reconciliation.
OLD_CONTAINER_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$CONTAINER")"
NETWORK_IPAM="$(docker network inspect "$NETWORK")"
SUBNET="$(python3 -c 'import json,sys; cfg=json.loads(sys.stdin.read())[0]["IPAM"]["Config"]; print(next(item["Subnet"] for item in cfg if ":" not in item["Subnet"]))' <<<"$NETWORK_IPAM")"
GATEWAY="$(python3 -c 'import json,sys; cfg=json.loads(sys.stdin.read())[0]["IPAM"]["Config"]; print(next(item["Gateway"] for item in cfg if ":" not in item["Subnet"]))' <<<"$NETWORK_IPAM")"
NEW_CONTAINER_IP="$(python3 - "$SUBNET" "$GATEWAY" "$OLD_CONTAINER_IP" <<'PY'
import ipaddress, sys
network = ipaddress.ip_network(sys.argv[1], strict=False)
gateway, old = sys.argv[2], sys.argv[3]
for address in network.hosts():
    candidate = str(address)
    if candidate not in {gateway, old}:
        print(candidate)
        break
else:
    raise SystemExit("no alternate IPv4 address available in disposable lab subnet")
PY
)"
[[ -n "$OLD_CONTAINER_IP" && -n "$NEW_CONTAINER_IP" && "$OLD_CONTAINER_IP" != "$NEW_CONTAINER_IP" ]] || { echo "Could not select a distinct lifecycle-test IPv4 address" >&2; exit 1; }
docker rm -f "$CONTAINER" >/dev/null
CONTAINER_CREATED=1
docker run -d --name "$CONTAINER" --network "$NETWORK" --ip "$NEW_CONTAINER_IP" "$S5M_EGRESS_LAB_IMAGE" sleep infinity >/dev/null
docker cp "$ROOT/scripts/host-egress/protocol_probe.py" "$CONTAINER:/tmp/s5m-protocol-probe.py" >/dev/null
docker inspect "$CONTAINER" >"$WORK/container-inspect-after-recreate.json"
for attempt in {1..30}; do
  nft list table inet "$LAB_TABLE" >"$WORK/installed-rules-after-recreate.nft" || true
  if grep -Fq "$NEW_CONTAINER_IP" "$WORK/installed-rules-after-recreate.nft" && ! grep -Fq "$OLD_CONTAINER_IP" "$WORK/installed-rules-after-recreate.nft"; then break; fi
  sleep 1
done
grep -Fq "$NEW_CONTAINER_IP" "$WORK/installed-rules-after-recreate.nft" || { echo "Docker event monitor did not reconcile the recreated container IP" >&2; exit 1; }
if grep -Fq "$OLD_CONTAINER_IP" "$WORK/installed-rules-after-recreate.nft"; then echo "Stale container IP remains after Docker event reconciliation" >&2; exit 1; fi
grep -Eq "Docker container/(create|start) event" "$WORK/docker-event-monitor.log" || { echo "Docker event monitor did not record the recreated container event" >&2; exit 1; }
Q_LIFECYCLE="lifecycle-$STAMP.example.com"
tcpdump -U -n -i "$BRIDGE" -w "$WORK/lifecycle-bridge.pcap" '(udp port 53 or tcp port 53)' >/dev/null 2>&1 &
CAP_PIDS+=("$!")
tcpdump -U -n -i "$EXT_IF" -w "$WORK/lifecycle-external.pcap" '(udp port 53 or tcp port 53)' >/dev/null 2>&1 &
CAP_PIDS+=("$!")
sleep 2
for pid in "${CAP_PIDS[@]}"; do kill -0 "$pid" 2>/dev/null || { echo "Lifecycle packet capture failed to start" >&2; exit 1; }; done
docker exec "$CONTAINER" dig +time=2 +tries=1 @8.8.8.8 "$Q_LIFECYCLE" A >/dev/null 2>&1 || true
sleep 2
for pid in "${CAP_PIDS[@]}"; do kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; done
CAP_PIDS=()
[[ -s "$WORK/lifecycle-bridge.pcap" && -s "$WORK/lifecycle-external.pcap" ]] || { echo "Lifecycle packet capture output is missing" >&2; exit 1; }
LIFECYCLE_BRIDGE_FRAMES="$(count_query "$WORK/lifecycle-bridge.pcap" "$Q_LIFECYCLE" 1)"
LIFECYCLE_EXTERNAL_FRAMES="$(count_query "$WORK/lifecycle-external.pcap" "$Q_LIFECYCLE" 1)"
[[ "$LIFECYCLE_BRIDGE_FRAMES" -gt 0 && "$LIFECYCLE_EXTERNAL_FRAMES" -eq 0 ]] || { echo "Lifecycle capture did not prove bridge-only DNS after IP reconciliation" >&2; exit 1; }
LIFECYCLE_OLD_IP="$OLD_CONTAINER_IP"
LIFECYCLE_NEW_IP="$NEW_CONTAINER_IP"
stop_event_monitor

{
  echo "capture_timestamp_utc=$STAMP"
  for mode in dot doq doh3; do
    for qtype in A AAAA; do
      success=0
      grep -q '"success": true' "$WORK/baseline-$mode-ipv4-$qtype.json" && success=1
      echo "${mode}_ipv4_${qtype,,}_baseline_success=$success"
      if [[ "${S5M_EGRESS_LAB_IPV6:-0}" == "1" ]]; then
        success=0
        grep -q '"success": true' "$WORK/baseline-$mode-ipv6-$qtype.json" && success=1
        echo "${mode}_ipv6_${qtype,,}_baseline_success=$success"
      fi
    done
  done
  echo "lifecycle_reconcile_mode=docker-events"
  echo "lifecycle_old_container_ipv4=$LIFECYCLE_OLD_IP"
  echo "lifecycle_new_container_ipv4=$LIFECYCLE_NEW_IP"
  echo "lifecycle_bridge_dns_frames=$LIFECYCLE_BRIDGE_FRAMES"
  echo "lifecycle_external_dns_frames=$LIFECYCLE_EXTERNAL_FRAMES"
  echo "external_interface_ipv4=$EXT_IF"
  echo "external_interface_ipv6=${EXT_IF6:-not-requested}"
  echo "ipv6_mode=${S5M_EGRESS_LAB_IPV6:-0}"
  echo "docker_bridge=$BRIDGE"
  echo "docker_network_driver=$(docker network inspect -f '{{.Driver}}' "$NETWORK")"
  echo "container_network_mode=$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$CONTAINER")"
  echo "container_resolv_conf:"
  docker exec "$CONTAINER" cat /etc/resolv.conf
  echo
  for qtype in 1 28; do
    label="A"
    [[ "$qtype" == "28" ]] && label="AAAA"
    echo "container_loopback_dns_${label,,}_frames[$Q_EMBED]=$(count_query "$WORK/container-loopback.pcap" "$Q_EMBED" "$qtype")"
  done
  for q in "$Q_EMBED" "$Q_UDP" "$Q_TCP"; do
    for qtype in 1 28; do
      label="A"
      [[ "$qtype" == "28" ]] && label="AAAA"
      echo "bridge_dns_${label,,}_frames[$q]=$(count_query "$WORK/bridge.pcap" "$q" "$qtype")"
      echo "external_dns_${label,,}_frames[$q]=$(count_external_query "$q" "$qtype")"
    done
  done
  echo "bridge_udp853_probe_frames=$(tshark -r "$WORK/bridge.pcap" -Y 'udp.dstport == 853 && ip.dst == 1.1.1.1' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
  echo "external_udp853_probe_frames=$(tshark -r "$WORK/external.pcap" -Y 'udp.dstport == 853 && ip.dst == 1.1.1.1' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
  echo "bridge_tcp853_probe_frames=$(tshark -r "$WORK/bridge.pcap" -Y 'tcp.dstport == 853 && ip.dst == 1.1.1.1' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
  echo "external_tcp853_probe_frames=$(tshark -r "$WORK/external.pcap" -Y 'tcp.dstport == 853 && ip.dst == 1.1.1.1' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
  echo "bridge_doh3_udp443_frames=$(tshark -r "$WORK/bridge.pcap" -Y 'udp.dstport == 443 && ip.dst == 1.1.1.1' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
  echo "external_doh3_udp443_frames=$(tshark -r "$WORK/external.pcap" -Y 'udp.dstport == 443 && ip.dst == 1.1.1.1' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
  for mode in dot doq doh3; do
    for qtype in A AAAA; do
      success=0
      grep -q '"success": true' "$WORK/guarded-$mode-$qtype.json" && success=1
      echo "${mode}_${qtype,,}_query_success=$success"
    done
  done
  echo "bridge_dot_tcp853_frames=$(tshark -r "$WORK/bridge.pcap" -Y 'tcp.dstport == 853 && ip.dst == 1.1.1.1' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
  echo "external_dot_tcp853_frames=$(tshark -r "$WORK/external.pcap" -Y 'tcp.dstport == 853 && ip.dst == 1.1.1.1' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
  echo "bridge_doq_udp853_frames=$(tshark -r "$WORK/bridge.pcap" -Y 'udp.dstport == 853 && ip.dst == 1.1.1.1' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
  echo "external_doq_udp853_frames=$(tshark -r "$WORK/external.pcap" -Y 'udp.dstport == 853 && ip.dst == 1.1.1.1' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
  echo "bridge_tcp443_control_frames=$(tshark -r "$WORK/bridge.pcap" -Y 'tcp.dstport == 443 && ip.dst == 1.1.1.1' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
  echo "external_tcp443_control_frames=$(tshark -r "$WORK/external.pcap" -Y 'tcp.dstport == 443 && ip.dst == 1.1.1.1' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
  echo "doh_query_success=$DOH_QUERY_SUCCESS"
  echo "bridge_doh_tcp443_frames=$(tshark -r "$WORK/bridge.pcap" -Y 'tcp.dstport == 443 && ip.dst == 8.8.8.8' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
  echo "external_doh_tcp443_frames=$(tshark -r "$WORK/external.pcap" -Y 'tcp.dstport == 443 && ip.dst == 8.8.8.8' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
  if [[ -n "$EXT_IF6" ]]; then
    IPV6_DOH_CAPTURE="$WORK/external.pcap"
    if [[ "$EXT_IF6" != "$EXT_IF" ]]; then IPV6_DOH_CAPTURE="$WORK/external-ipv6.pcap"; fi
    echo "ipv6_doh_query_success=$DOH_V6_QUERY_SUCCESS"
    echo "bridge_ipv6_doh_tcp443_frames=$(tshark -r "$WORK/bridge.pcap" -Y 'tcp.dstport == 443 && ipv6.dst == 2606:4700:4700::1111' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
    echo "external_ipv6_doh_tcp443_frames=$(tshark -r "$IPV6_DOH_CAPTURE" -Y 'tcp.dstport == 443 && ipv6.dst == 2606:4700:4700::1111' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
    echo "bridge_ipv6_doh3_udp443_frames=$(tshark -r "$WORK/bridge.pcap" -Y 'udp.dstport == 443 && ipv6.dst == 2606:4700:4700::1111' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
    echo "external_ipv6_doh3_udp443_frames=$(tshark -r "$IPV6_DOH_CAPTURE" -Y 'udp.dstport == 443 && ipv6.dst == 2606:4700:4700::1111' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
    echo "bridge_ipv6_dot_tcp853_frames=$(tshark -r "$WORK/bridge.pcap" -Y 'tcp.dstport == 853 && ipv6.dst == 2606:4700:4700::1111' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
    echo "external_ipv6_dot_tcp853_frames=$(tshark -r "$IPV6_DOH_CAPTURE" -Y 'tcp.dstport == 853 && ipv6.dst == 2606:4700:4700::1111' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
    echo "bridge_ipv6_doq_udp853_frames=$(tshark -r "$WORK/bridge.pcap" -Y 'udp.dstport == 853 && ipv6.dst == 2606:4700:4700::1111' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
    echo "external_ipv6_doq_udp853_frames=$(tshark -r "$IPV6_DOH_CAPTURE" -Y 'udp.dstport == 853 && ipv6.dst == 2606:4700:4700::1111' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
    for mode in dot doq doh3; do
      for qtype in A AAAA; do
        success=0
        grep -q '"success": true' "$WORK/guarded-$mode-ipv6-$qtype.json" && success=1
        echo "${mode}_ipv6_${qtype,,}_query_success=$success"
      done
    done
  fi

  echo "external_dot_frames=$(tshark -r "$WORK/external.pcap" -Y 'tcp.dstport == 853 || tcp.srcport == 853 || udp.port == 853' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
  if [[ -n "$EXT_IF6" ]]; then
    IPV6_CAPTURE="$WORK/external.pcap"
    if [[ "$EXT_IF6" != "$EXT_IF" ]]; then
      IPV6_CAPTURE="$WORK/external-ipv6.pcap"
      [[ -s "$IPV6_CAPTURE" ]] || { echo "IPv6 external capture is missing or empty" >&2; exit 1; }
    fi
    echo "external_ipv6_dns_frames=$(tshark -r "$IPV6_CAPTURE" -Y 'ipv6 && dns' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
    echo "external_ipv6_dot_frames=$(tshark -r "$IPV6_CAPTURE" -Y 'ipv6 && (tcp.port == 853 || udp.port == 853)' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
    echo "bridge_ipv6_udp853_probe_frames=$(tshark -r "$WORK/bridge.pcap" -Y 'udp.dstport == 853 && ipv6.dst == 2606:4700:4700::1111' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
    echo "external_ipv6_udp853_probe_frames=$(tshark -r "$IPV6_CAPTURE" -Y 'udp.dstport == 853 && ipv6.dst == 2606:4700:4700::1111' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
    echo "bridge_ipv6_tcp853_probe_frames=$(tshark -r "$WORK/bridge.pcap" -Y 'tcp.dstport == 853 && ipv6.dst == 2606:4700:4700::1111' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
    echo "external_ipv6_tcp853_probe_frames=$(tshark -r "$IPV6_CAPTURE" -Y 'tcp.dstport == 853 && ipv6.dst == 2606:4700:4700::1111' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
    echo "bridge_ipv6_tcp443_control_frames=$(tshark -r "$WORK/bridge.pcap" -Y 'tcp.dstport == 443 && ipv6.dst == 2606:4700:4700::1111' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
    echo "external_ipv6_tcp443_control_frames=$(tshark -r "$IPV6_CAPTURE" -Y 'tcp.dstport == 443 && ipv6.dst == 2606:4700:4700::1111' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')"
    for q in "$Q_V6" "$Q_V6_TCP"; do
      for qtype in 1 28; do
        label="A"
        [[ "$qtype" == "28" ]] && label="AAAA"
        echo "bridge_ipv6_dns_${label,,}_frames[$q]=$(count_query "$WORK/bridge.pcap" "$q" "$qtype")"
        echo "external_ipv6_dns_${label,,}_frames[$q]=$(count_query "$IPV6_CAPTURE" "$q" "$qtype")"
      done
    done
  fi
} | tee "$WORK/summary.txt"

cp "$CONFIG" "$WORK/egress-config.json"
nft list table inet "$LAB_TABLE" >"$WORK/installed-rules.nft"

ACCEPTANCE_IPV6_ARGS=()
if [[ "${S5M_EGRESS_LAB_IPV6:-0}" == "1" ]]; then
  ACCEPTANCE_IPV6_ARGS=(--ipv6 --v6 "$Q_V6" --v6tcp "$Q_V6_TCP")
fi
python3 "$ROOT/scripts/host-egress/capture_acceptance.py" \
  --summary "$WORK/summary.txt" --report "$WORK/capture-acceptance.json" \
  --embed "$Q_EMBED" --udp "$Q_UDP" --tcp "$Q_TCP" \
  "${ACCEPTANCE_IPV6_ARGS[@]}"
echo
echo "Evidence directory: $WORK"
echo "Acceptance report: $WORK/capture-acceptance.json"
echo "Interpretation: the run fails if bridge positive controls are absent or blocked DNS/853 probes reach the external interface."
echo "The lab exercises IPv4 DoH and optional IPv6 DoH; the current guard does not block arbitrary TCP/443."
