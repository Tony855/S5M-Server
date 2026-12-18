#!/bin/sh
set -eu

ROOT="$(CDPATH= cd -- "$(dirname "$0")/../../.." && pwd)"
HEALTHCHECK="$ROOT/s5m-agent/smartdns/healthcheck.sh"

sh -n "$HEALTHCHECK"

# The domestic route is enabled by an upstream group or either listener.
grep -Fq 'server-tls[[:space:]].*-group[[:space:]]+china-dot' "$HEALTHCHECK"
grep -Fq 'bind(-tcp)?[[:space:]]+127\.0\.0\.1:6054' "$HEALTHCHECK"
grep -Fq 'domestic UDP listener is missing or misconfigured' "$HEALTHCHECK"
grep -Fq 'domestic TCP listener is missing or misconfigured' "$HEALTHCHECK"
grep -Fq 'domestic china-dot upstream group is missing' "$HEALTHCHECK"
grep -Fq 'domestic UDP A' "$HEALTHCHECK"
grep -Fq 'domestic TCP A' "$HEALTHCHECK"
grep -Fq 'does not attest fresh external DoT reachability' "$HEALTHCHECK"

echo "SmartDNS local DNS healthcheck contract tests passed"
