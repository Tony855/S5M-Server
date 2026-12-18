#!/usr/bin/env bash
# Verify a fresh, unbound Agent volume stays running but not-ready,
# with its registration page reachable and DNS fail-closed.
set -Eeuo pipefail

image_ref="${1:?usage: $0 <image-ref>}"
container="s5m-empty-registration-$RANDOM-$$"
data_dir="$(mktemp -d)"
host_port=""

cleanup() {
  docker rm -f "$container" >/dev/null 2>&1 || true
  sudo rm -rf -- "$data_dir"
}
trap cleanup EXIT

docker image inspect "$image_ref" >/dev/null

# A genuinely empty persistent volume: do not seed agent.json, config.yaml,
# Mihomo/SmartDNS runtime configuration, or host-ingress attestation.
if [[ -n "$(find "$data_dir" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
  echo "Test data directory is not empty" >&2
  exit 1
fi

sudo modprobe tun || true
if [[ ! -c /dev/net/tun ]]; then
  sudo mkdir -p /dev/net
  sudo mknod /dev/net/tun c 10 200
  sudo chmod 600 /dev/net/tun
fi

docker run -d --name "$container" --restart no \
  --cap-add=NET_ADMIN --device=/dev/net/tun:/dev/net/tun \
  --sysctl net.ipv6.conf.all.disable_ipv6=0 \
  -p 127.0.0.1::80/tcp -v "$data_dir:/data" \
  "$image_ref" >/dev/null

for attempt in $(seq 1 90); do
  state="$(docker inspect --format '{{.State.Status}}' "$container")"
  health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}missing{{end}}' "$container")"
  if [[ "$state" != "running" ]]; then
    docker logs "$container" >&2 || true
    echo "Fresh-volume container stopped: $state" >&2
    exit 1
  fi
  [[ "$health" == "unhealthy" ]] && break
  sleep 2
done

health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}missing{{end}}' "$container")"
if [[ "$health" != "unhealthy" ]]; then
  docker inspect "$container" --format '{{json .State.Health}}' >&2 || true
  docker logs "$container" >&2 || true
  echo "Fresh unbound volume must remain running but unhealthy: $health" >&2
  exit 1
fi

# This registration-pending state is intentionally not a bound/ready DNS service.
# The API must report the exact empty-config state accepted by healthcheck.
docker exec "$container" sh -exc '
  set -eu
  expected_sha256=4d6e48b9e08fc4e7c5caa7dcda5f12d56648e515dcfc9303954b27c28963dfd9
  test -s /data/Country.mmdb
  grep -Fxq "state=ready" /data/mmdb-bootstrap.status
  grep -Fxq "expected_sha256=$expected_sha256" /data/mmdb-bootstrap.status
  digest_output="$(sha256sum /data/Country.mmdb)"
  actual_sha256="${digest_output%% *}"
  test "$actual_sha256" = "$expected_sha256"
  response="$(wget -q -T 3 -O - http://127.0.0.1:80/api/config)"
  printf "%s\\n" "$response"
  printf "%s\\n" "$response" | grep -Eq \"config_exists\"[[:space:]]*:[[:space:]]*false
  printf "%s\\n" "$response" | grep -Eq \"config_readable\"[[:space:]]*:[[:space:]]*true
  printf "%s\\n" "$response" | grep -Eq \"config_valid\"[[:space:]]*:[[:space:]]*true
  printf "%s\\n" "$response" | grep -Eq \"has_token\"[[:space:]]*:[[:space:]]*false
  test ! -e /data/agent.json
  test -x /healthcheck.sh
  if /healthcheck.sh; then
    echo "Unbound Agent healthcheck must not report DNS-ready" >&2
    exit 1
  fi
  if pidof smartdns >/dev/null 2>&1; then
    echo "SmartDNS must remain stopped until a valid registration and route exist" >&2
    exit 1
  fi
'
# Missing agent.json is an expected registration-pending state. The s6 guard
# must wait for the atomic binding commit instead of logging a misleading
# file-read failure on every fresh installation.
if docker logs "$container" 2>&1 | grep -Fq "read Agent binding before SmartDNS service start: open"; then
  docker logs "$container" >&2 || true
  echo "SmartDNS startup must not treat an absent initial binding as a failed read" >&2
  exit 1
fi

host_port="$(docker port "$container" 80/tcp | sed 's/.*://')"
# Read the complete response before matching. With pipefail, grep -q can close
# the pipe early and make curl exit 23 (CURLE_WRITE_ERROR) on a valid page.
registration_page="$(curl --fail --silent --show-error --max-time 5 "http://127.0.0.1:${host_port}/")"
[[ "$registration_page" == *'等待绑定主控'* ]] || {
  echo "Registration page is missing the expected pending-binding text" >&2
  exit 1
}
curl --fail --silent --show-error --max-time 5 "http://127.0.0.1:${host_port}/api/config" >/dev/null

echo "PASS: fresh empty volume remains running and unhealthy, registration UI is reachable, DNS is fail-closed"
