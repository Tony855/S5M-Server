#!/usr/bin/env bash
set -euo pipefail

assert_image_override() {
  local file="$1" variable="$2" default_image="$3" expected count
  [[ -f "$file" ]] || { echo "missing Compose file: $file" >&2; exit 1; }
  printf -v expected 'image: ${%s:-%s}' "$variable" "$default_image"
  grep -Fqx "    $expected" "$file" || {
    echo "$file must use $expected" >&2
    exit 1
  }
  count="$(grep -Fc "    $expected" "$file")"
  [[ "$count" == 1 ]] || { echo "$file has unexpected image override count: $count" >&2; exit 1; }
}

# The Agent now has one canonical image; retired SmartDNS/no-SmartDNS Compose
# examples and their dedicated release workflows are no longer part of this test.
assert_image_override "s5m-agent/docker-compose.yml" "S5M_AGENT_IMAGE" "ghcr.io/tony855/s5m-agent:latest"
assert_image_override "server/docker-compose.yml" "S5M_SERVER_IMAGE" "s5m-agent-smartdns-server:local"

echo "Active Compose image override references verified."
