#!/bin/sh
set -eu

ROOT="$(CDPATH= cd -- "$(dirname "$0")/../../.." && pwd)"
HEALTHCHECK="$ROOT/s5m-agent/smartdns/healthcheck.sh"

sh -n "$HEALTHCHECK"

# The domestic route is enabled by an upstream group or either listener.
grep -Fq "grep -Eq '^[[:space:]]*server-https" "$HEALTHCHECK"
grep -Fq "china-dot([[:space:]]|$)'" "$HEALTHCHECK"
grep -Fq "grep -Eq '^[[:space:]]*bind(-tcp)?" "$HEALTHCHECK"
grep -Fq "127\.0\.0\.1:6054([[:space:]]|$)'" "$HEALTHCHECK"
grep -Fq 'domestic UDP listener is missing or misconfigured' "$HEALTHCHECK"
grep -Fq 'domestic TCP listener is missing or misconfigured' "$HEALTHCHECK"
grep -Fq 'domestic china-dot upstream group is missing' "$HEALTHCHECK"
grep -Fq 'domestic UDP A' "$HEALTHCHECK"
grep -Fq 'domestic TCP A' "$HEALTHCHECK"
grep -Fq 'does not attest fresh external DoH/443 reachability' "$HEALTHCHECK"

echo "SmartDNS local DNS healthcheck contract tests passed"
