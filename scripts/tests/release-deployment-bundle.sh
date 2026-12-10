#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
WORKFLOW="$ROOT/.github/workflows/release.yml"
SCRIPT="$ROOT/scripts/deploy-s5m-agent.sh"
HELPER="$ROOT/scripts/lib/agent-image-export.sh"

[[ -s "$SCRIPT" && -s "$HELPER" ]]
grep -Fq 'install -m 0644 scripts/lib/agent-image-export.sh "dist/${package}/scripts/lib/agent-image-export.sh"' "$WORKFLOW"
grep -Fq '"dist/${package}/scripts/lib/agent-image-export.sh"' "$WORKFLOW"

tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/scripts/lib"
install -m 0755 "$SCRIPT" "$tmp/scripts/deploy-s5m-agent.sh"
install -m 0644 "$HELPER" "$tmp/scripts/lib/agent-image-export.sh"

(
  cd "$tmp"
  S5M_DEPLOY_LIB_ONLY=1 bash scripts/deploy-s5m-agent.sh
)

echo "Release deployment bundle contains and loads its exact-source helper."
