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

assert_image_override "s5m-agent/docker-compose.yml" "S5M_AGENT_IMAGE" "ghcr.io/tony855/s5m-agent-smartdns:dev"
assert_image_override "s5m-agent/smartdns/docker-compose.example.yml" "S5M_AGENT_IMAGE" "ghcr.io/tony855/s5m-agent-smartdns:dev"
assert_image_override "docker/smartdns/compose.example.yaml" "SMARTDNS_IMAGE" "ghcr.io/tony855/s5m-smartdns:latest"
assert_image_override "server/docker-compose.yml" "S5M_SERVER_IMAGE" "s5m-agent-smartdns-server:local"

grep -Fq 'S5M_AGENT_IMAGE' docs/deployment/AGENT-DEPLOYMENT.md
grep -Fq 'SMARTDNS_IMAGE' docs/deployment/AGENT-DEPLOYMENT.md
# The standalone SmartDNS Compose image must match the package published by its workflow.
grep -Fqx '  IMAGE_NAME: ghcr.io/tony855/s5m-smartdns' .github/workflows/smartdns-image.yml
grep -Fq 'ghcr.io/tony855/s5m-smartdns:latest' docs/deployment/AGENT-DEPLOYMENT.md
grep -Fq 'S5M_SERVER_IMAGE' server/DOCKER_DEPLOY.md
grep -Fq 'manifest-list/index digest' docs/deployment/AGENT-DEPLOYMENT.md

echo "Compose image override references and production digest guidance verified."
