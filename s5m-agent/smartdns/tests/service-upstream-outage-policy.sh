#!/bin/sh
set -eu

RUN_SCRIPT="${1:-s5m-agent/smartdns/services/smartdns/run}"
sh -n "$RUN_SCRIPT"

probe_line="$(grep -nF 'if /app/s5m-agent --probe-smartdns-upstream-before-service' "$RUN_SCRIPT" | cut -d: -f1)"
readiness_line="$(grep -nF 'if [ "$readiness_lost" -eq 1 ]; then' "$RUN_SCRIPT" | cut -d: -f1)"
[ -n "$probe_line" ] && [ -n "$readiness_line" ] || {
  echo "SmartDNS service state-machine markers are missing" >&2
  exit 1
}
[ "$probe_line" -lt "$readiness_line" ] || {
  echo "SmartDNS upstream probe must run before the ingress stop gate" >&2
  exit 1
}

probe_block="$(sed -n "${probe_line},$((readiness_line - 1))p" "$RUN_SCRIPT")"
if printf '%s\n' "$probe_block" | grep -q 'stop_smartdns'; then
  echo "A DoT egress probe failure must not stop/restart SmartDNS" >&2
  exit 1
fi
printf '%s\n' "$probe_block" | grep -Fq 'keeping resolver running with fail-closed proxy routing and retrying'
printf '%s\n' "$probe_block" | grep -Fq 'resolver remained running'
! grep -q 'probe_failures' "$RUN_SCRIPT"

grep -Fq 'SmartDNS ingress authorization expired or service was disabled; stopping the resolver' "$RUN_SCRIPT"
grep -Fq 'wait_for_upstream_route' "$RUN_SCRIPT"

echo "SmartDNS upstream outage policy contract tests passed"
