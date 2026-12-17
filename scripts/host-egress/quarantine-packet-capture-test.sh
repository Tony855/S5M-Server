#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "run this packet-capture test as root" >&2
  exit 1
fi

for command in ip nft tcpdump python3 sysctl; do
  command -v "$command" >/dev/null || { echo "missing required command: $command" >&2; exit 1; }
done

ROOT="$(cd "$(dirname "$(realpath "$0")")/../.." && pwd)"
TMP="$(mktemp -d)"
AGENT_NS="s5m-q-agent"
SINK_NS="s5m-q-sink"
TABLE="s5m_agent_quarantine_lab_$$"
PCAP="$TMP/quarantine.pcap"
CAPTURE_PID=""
SINK_PID=""
OLD_V4_FORWARD="$(sysctl -n net.ipv4.ip_forward)"
OLD_V6_FORWARD="$(sysctl -n net.ipv6.conf.all.forwarding)"

cleanup() {
  set +e
  [ -z "$CAPTURE_PID" ] || kill "$CAPTURE_PID" 2>/dev/null
  [ -z "$SINK_PID" ] || kill "$SINK_PID" 2>/dev/null
  nft delete table inet "$TABLE" 2>/dev/null
  ip netns del "$AGENT_NS" 2>/dev/null
  ip netns del "$SINK_NS" 2>/dev/null
  ip link del vethqag0 2>/dev/null
  ip link del vethqag1 2>/dev/null
  ip link del vethqsk0 2>/dev/null
  sysctl -w "net.ipv4.ip_forward=$OLD_V4_FORWARD" >/dev/null 2>&1
  sysctl -w "net.ipv6.conf.all.forwarding=$OLD_V6_FORWARD" >/dev/null 2>&1
  rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

ip netns del "$AGENT_NS" 2>/dev/null || true
ip netns del "$SINK_NS" 2>/dev/null || true
ip netns add "$AGENT_NS"
ip netns add "$SINK_NS"

ip link add vethqag0 type veth peer name eth0 netns "$AGENT_NS"
ip link add vethqag1 type veth peer name eth1 netns "$AGENT_NS"
ip link add vethqsk0 type veth peer name eth0 netns "$SINK_NS"

ip addr add 10.77.1.1/24 dev vethqag0
ip -6 addr add fd77:1::1/64 dev vethqag0
ip addr add 10.77.3.1/24 dev vethqag1
ip -6 addr add fd77:3::1/64 dev vethqag1
ip addr add 10.77.2.1/24 dev vethqsk0
ip -6 addr add fd77:2::1/64 dev vethqsk0
ip link set vethqag0 up
ip link set vethqag1 up
ip link set vethqsk0 up

ip -n "$AGENT_NS" link set lo up
ip -n "$AGENT_NS" addr add 10.77.1.2/24 dev eth0
ip -n "$AGENT_NS" -6 addr add fd77:1::2/64 dev eth0
ip -n "$AGENT_NS" link set eth0 up
ip -n "$AGENT_NS" addr add 10.77.3.2/24 dev eth1
ip -n "$AGENT_NS" -6 addr add fd77:3::2/64 dev eth1
ip -n "$AGENT_NS" link set eth1 up
ip -n "$AGENT_NS" link add tun0 type dummy
ip -n "$AGENT_NS" addr add 100.64.0.2/32 dev tun0
ip -n "$AGENT_NS" -6 addr add fd77:99::2/128 dev tun0
ip -n "$AGENT_NS" link set tun0 up
ip -n "$AGENT_NS" route add default via 10.77.1.1 dev eth0
ip -n "$AGENT_NS" -6 route add default via fd77:1::1 dev eth0

ip -n "$SINK_NS" link set lo up
ip -n "$SINK_NS" addr add 10.77.2.2/24 dev eth0
ip -n "$SINK_NS" addr add 10.77.2.3/24 dev eth0
ip -n "$SINK_NS" -6 addr add fd77:2::2/64 dev eth0
ip -n "$SINK_NS" -6 addr add fd77:2::3/64 dev eth0
ip -n "$SINK_NS" link set eth0 up

sysctl -w net.ipv4.ip_forward=1 >/dev/null
sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null

cat > "$TMP/sink.py" <<'PY'
import socket
import sys
import threading

log_path = sys.argv[1]
lock = threading.Lock()

def log(value):
    with lock, open(log_path, "a", encoding="ascii") as stream:
        stream.write(value + "\n")
        stream.flush()

def tcp(family, host, port, label):
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    sock.bind((host, port))
    sock.listen(32)
    while True:
        conn, peer = sock.accept()
        log(f"TCP {label} {port} {peer}")
        conn.close()

def udp(family, host, port, label):
    sock = socket.socket(family, socket.SOCK_DGRAM)
    if family == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    sock.bind((host, port))
    while True:
        data, peer = sock.recvfrom(4096)
        log(f"UDP {label} {port} {peer}")
        sock.sendto(b"ok", peer)

for family, host, label in ((socket.AF_INET, "0.0.0.0", "v4"), (socket.AF_INET6, "::", "v6")):
    for port in (443, 444, 853):
        threading.Thread(target=tcp, args=(family, host, port, label), daemon=True).start()
    for port in (53, 443, 853):
        threading.Thread(target=udp, args=(family, host, port, label), daemon=True).start()

threading.Event().wait()
PY

cat > "$TMP/send.py" <<'PY'
import socket
import sys

mode, family_name, destination, port, source = sys.argv[1:]
family = socket.AF_INET6 if family_name == "v6" else socket.AF_INET
sock_type = socket.SOCK_STREAM if mode == "tcp" else socket.SOCK_DGRAM
sock = socket.socket(family, sock_type)
if source != "-":
    sock.bind((source, 0))
if mode == "tcp":
    sock.settimeout(0.5)
    try:
        sock.connect((destination, int(port)))
    except OSError:
        pass
else:
    sock.sendto(b"quarantine-packet-capture-test", (destination, int(port)))
sock.close()
PY

ip netns exec "$SINK_NS" python3 "$TMP/sink.py" "$TMP/sink.log" >/dev/null 2>&1 &
SINK_PID=$!
sleep 0.3

start_capture() {
  rm -f "$PCAP"
  ip netns exec "$SINK_NS" tcpdump -nn -U -i eth0 -w "$PCAP" 'tcp or udp' >/dev/null 2>&1 &
  CAPTURE_PID=$!
  sleep 0.3
}
stop_capture() {
  kill "$CAPTURE_PID" 2>/dev/null || true
  wait "$CAPTURE_PID" 2>/dev/null || true
  CAPTURE_PID=""
  sleep 0.2
}
count_packets() {
  tcpdump -nn -r "$PCAP" "$1" 2>/dev/null | wc -l | tr -d ' '
}
send_packet() {
  ip netns exec "$AGENT_NS" python3 "$TMP/send.py" "$1" "$2" "$3" "$4" "$5"
}
assert_seen() {
  local filter="$1" count
  count="$(count_packets "$filter")"
  if [ "$count" -lt 1 ]; then
    echo "expected packet was not captured: $filter" >&2
    exit 1
  fi
}
assert_dropped() {
  local filter="$1" count
  count="$(count_packets "$filter")"
  if [ "$count" -ne 0 ]; then
    echo "unauthorized packet escaped quarantine ($count captured): $filter" >&2
    exit 1
  fi
}

# Prove the TUN-like spoofed source route reaches the sink before installing
# quarantine; this prevents a broken test route from passing as a firewall drop.
ip -n "$AGENT_NS" route add 10.77.2.3/32 via 10.77.1.1 dev eth0 src 100.64.0.2
ip -n "$AGENT_NS" -6 route add fd77:2::3/128 via fd77:1::1 dev eth0 src fd77:99::2
start_capture
send_packet udp v4 10.77.2.3 444 100.64.0.2
send_packet udp v6 fd77:2::3 444 fd77:99::2
stop_capture
assert_seen "src host 100.64.0.2 and dst host 10.77.2.3 and udp dst port 444"
assert_seen "src host fd77:99::2 and dst host fd77:2::3 and udp dst port 444"

PYTHONPATH="$ROOT/scripts/host-egress" QUARANTINE_TABLE="$TABLE" python3 - <<'PY'
import os
from quarantine_nft_transaction import apply_quarantine_policy

policy = {
    "schema_version": 2,
    "generation": 1,
    "container_id": "a" * 64,
    "container_addresses": ["10.77.1.2", "10.77.3.2", "fd77:1::2", "fd77:3::2"],
    "host_veth_interfaces": ["vethqag0", "vethqag1"],
    "controller_endpoints": [
        {"address": "10.77.2.2", "protocol": "tcp", "port": 443},
        {"address": "fd77:2::2", "protocol": "tcp", "port": 443},
    ],
    "bootstrap_dot_addresses": ["10.77.2.2", "fd77:2::2"],
}
apply_quarantine_policy(policy, table=os.environ["QUARANTINE_TABLE"])
PY

start_capture
# Positive allowlist: exact Master TCP/443 and Bootstrap DoT TCP/853.
send_packet tcp v4 10.77.2.2 443 -
send_packet tcp v4 10.77.2.2 853 -
send_packet tcp v6 fd77:2::2 443 -
send_packet tcp v6 fd77:2::2 853 -

# Default-deny: arbitrary ports, arbitrary TCP/443 destinations and all UDP,
# including UDP/443 and UDP/853, for both address families.
send_packet tcp v4 10.77.2.2 444 -
send_packet tcp v4 10.77.2.3 443 -
send_packet udp v4 10.77.2.2 443 -
send_packet udp v4 10.77.2.2 53 -
send_packet udp v4 10.77.2.2 853 -
send_packet tcp v6 fd77:2::2 444 -
send_packet tcp v6 fd77:2::3 443 -
send_packet udp v6 fd77:2::2 443 -
send_packet udp v6 fd77:2::2 53 -
send_packet udp v6 fd77:2::2 853 -

# Secondary bridge/veth path: the same policy must cover every attached veth.
ip -n "$AGENT_NS" route replace 10.77.2.2/32 via 10.77.3.1 dev eth1 src 10.77.3.2
ip -n "$AGENT_NS" -6 route replace fd77:2::2/128 via fd77:3::1 dev eth1 src fd77:3::2
send_packet tcp v4 10.77.2.2 444 -
send_packet tcp v6 fd77:2::2 444 -

# TUN-like source addresses routed directly out the normal Docker veth.
send_packet tcp v4 10.77.2.3 443 100.64.0.2
send_packet tcp v6 fd77:2::3 443 fd77:99::2
send_packet udp v4 10.77.2.3 443 100.64.0.2
send_packet udp v6 fd77:2::3 443 fd77:99::2
stop_capture

assert_seen "src host 10.77.1.2 and dst host 10.77.2.2 and tcp dst port 443"
assert_seen "src host 10.77.1.2 and dst host 10.77.2.2 and tcp dst port 853"
assert_seen "src host fd77:1::2 and dst host fd77:2::2 and tcp dst port 443"
assert_seen "src host fd77:1::2 and dst host fd77:2::2 and tcp dst port 853"

assert_dropped "dst host 10.77.2.2 and tcp dst port 444"
assert_dropped "dst host 10.77.2.3 and tcp dst port 443"
assert_dropped "dst host 10.77.2.2 and udp"
assert_dropped "dst host fd77:2::2 and tcp dst port 444"
assert_dropped "dst host fd77:2::3 and tcp dst port 443"
assert_dropped "dst host fd77:2::2 and udp"
assert_dropped "src host 10.77.3.2 and dst host 10.77.2.2 and tcp dst port 444"
assert_dropped "src host fd77:3::2 and dst host fd77:2::2 and tcp dst port 444"
assert_dropped "src host 100.64.0.2 and dst host 10.77.2.3 and tcp dst port 443"
assert_dropped "src host fd77:99::2 and dst host fd77:2::3 and tcp dst port 443"
assert_dropped "src host 100.64.0.2 and dst host 10.77.2.3 and udp"
assert_dropped "src host fd77:99::2 and dst host fd77:2::3 and udp"

echo "Host quarantine IPv4/IPv6 packet-capture tests passed"
