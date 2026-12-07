#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
RUN_SCRIPT="$ROOT/s5m-agent/smartdns/services/smartdns/run"

sh -n "$RUN_SCRIPT"
grep -Fq 'AGENT_BINDING=/data/agent.json' "$RUN_SCRIPT"
grep -Fq 'while [ ! -s "$AGENT_BINDING" ]; do' "$RUN_SCRIPT"

# The initial and recovery paths must wait for the persistent binding before
# invoking the fail-closed ingress proof validator.
initial_wait="$(grep -n '^wait_for_agent_binding$' "$RUN_SCRIPT" | head -n1 | cut -d: -f1)"
initial_guard="$(grep -n '^wait_for_ingress_proof$' "$RUN_SCRIPT" | head -n1 | cut -d: -f1)"
[[ -n "$initial_wait" && -n "$initial_guard" && "$initial_wait" -lt "$initial_guard" ]]

recovery_wait="$(grep -n '    wait_for_agent_binding$' "$RUN_SCRIPT" | tail -n1 | cut -d: -f1)"
recovery_guard="$(grep -n '    wait_for_ingress_proof$' "$RUN_SCRIPT" | tail -n1 | cut -d: -f1)"
[[ -n "$recovery_wait" && -n "$recovery_guard" && "$recovery_wait" -lt "$recovery_guard" ]]

echo "SmartDNS initial Agent-binding wait contract passed"
