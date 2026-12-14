#!/usr/bin/env bash
set -Eeuo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$repo_root"

workflows=(
  .github/workflows/release.yml
  .github/workflows/s5m-agent.yml
  .github/workflows/s5m-agent-smartdns.yml
)

# S5M-Server must remain a build/test source, not a writer to either shared
# Agent GHCR package. The dedicated S5M-Agent-SmartDNS repository owns GHCR.
if grep -Eq '^[[:space:]]*packages:[[:space:]]*write' "${workflows[@]}"; then
  echo "FAIL: S5M-Server workflow still has GHCR package write permission" >&2
  exit 1
fi
if grep -Eq '^[[:space:]]*push:[[:space:]]*true' "${workflows[@]}"; then
  echo "FAIL: S5M-Server workflow still pushes a container image" >&2
  exit 1
fi
if grep -Eq '^  publish(-no-smartdns)?:[[:space:]]*$' "${workflows[@]}"; then
  echo "FAIL: S5M-Server still defines an Agent image publish job" >&2
  exit 1
fi
if grep -Eq 'inputs\.publish|s5m-agent-ghcr-publish' "${workflows[@]}"; then
  echo "FAIL: S5M-Server still exposes an Agent GHCR publishing path" >&2
  exit 1
fi

# Keep local multi-architecture image archives in GitHub Releases, without GHCR.
grep -Fq 'type=docker,dest=dist/' .github/workflows/release.yml
grep -Fq 's5m-agent-${VERSION}-smartdns-linux-${arch}.docker.tar' .github/workflows/release.yml
grep -Fq 's5m-agent-${VERSION}-no-smartdns-linux-${arch}.docker.tar' .github/workflows/release.yml
grep -Fq 'docker load -i' docs/S5M_AGENT_RELEASES.md

echo "PASS: S5M-Server does not publish Agent GHCR images; local Release archives remain enabled"
