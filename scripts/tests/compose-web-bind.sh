#!/usr/bin/env bash
set -euo pipefail

compose_files=(
  "s5m-agent/docker-compose.yml"
)

for compose_file in "${compose_files[@]}"; do
  [[ -f "$compose_file" ]] || { echo "missing $compose_file" >&2; exit 1; }

  grep -Fq '      - "${WEB_BIND_IP:-0.0.0.0}:${WEB_PORT:-80}:80"' "$compose_file" || {
    echo "$compose_file registration UI must bind to all host interfaces by default" >&2
    exit 1
  }

  if grep -Eq '^[[:space:]]*-[[:space:]]*"([0-9.]+:)?80:80(/tcp)?"' "$compose_file"; then
    echo "$compose_file contains an unsafe wildcard/default management UI mapping" >&2
    exit 1
  fi
done

echo "Agent Compose management Web bindings default to loopback."
