#!/usr/bin/env bash
# Retired DNS_PORT settings must not block upgrades to the Mihomo-only Agent.
# The deployment path still enforces official OCI image identity before touching
# the existing container; this test guards both sides of that contract.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEPLOY="$ROOT/scripts/deploy-agent.sh"

if grep -Eq '(^|[^[:alnum:]_])DNS_PORT([^[:alnum:]_]|$)' "$DEPLOY"; then
  echo "retired DNS_PORT configuration is still part of the deploy contract" >&2
  exit 1
fi

grep -Fq 's5m_validate_image_identity "$IMAGE"' "$DEPLOY" || {
  echo "official OCI image identity validation must remain mandatory" >&2
  exit 1
}

grep -Fq 'IMAGE="${IMAGE:-ghcr.io/tony855/s5m-agent:latest}"' "$DEPLOY" || {
  echo "deployment must default to the unified Mihomo-only Agent image" >&2
  exit 1
}

echo "Retired DNS_PORT settings are ignored and unified image identity remains enforced."
