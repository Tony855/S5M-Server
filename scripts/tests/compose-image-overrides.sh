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

assert_image_override "s5m-agent/docker-compose.yml" "S5M_AGENT_IMAGE" "ghcr.io/tony855/s5m-master-agent-smartdns:dev"
assert_image_override "s5m-agent/smartdns/docker-compose.example.yml" "S5M_AGENT_IMAGE" "ghcr.io/tony855/s5m-master-agent-smartdns:dev"
assert_image_override "docker/smartdns/compose.example.yaml" "SMARTDNS_IMAGE" "ghcr.io/tony855/s5m-master-smartdns:latest"
assert_image_override "server/docker-compose.yml" "MIHOMO_IMAGE" "metacubex/mihomo:v1.19.12"

grep -Fq 'S5M_AGENT_IMAGE' docs/AGENT-DEPLOYMENT.md
grep -Fq 'SMARTDNS_IMAGE' docs/AGENT-DEPLOYMENT.md
grep -Fq 'MIHOMO_IMAGE' docs/AGENT-DEPLOYMENT.md
grep -Fq 'IMAGE_NAME: ghcr.io/tony855/s5m-master-smartdns' .github/workflows/smartdns-image.yml
grep -Fq 'ghcr.io/tony855/s5m-master-smartdns:latest' docker/smartdns/compose.example.yaml
if grep -R -n -E 'ghcr.io/tony855/(s5m-smartdns|smartdns)(:|@)' docker/smartdns; then
  echo 'legacy/colliding standalone SmartDNS image name found in S5M-Server' >&2
  exit 1
fi
if grep -Fq 'S5M-Agent-SmartDNS' scripts/install.sh; then
  echo 'installer still points to the legacy Agent repository' >&2
  exit 1
fi
grep -Fq 'manifest-list/index digest' docs/AGENT-DEPLOYMENT.md

echo "Compose image override references and production digest guidance verified."
