#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
GATE="$ROOT/s5m-agent/cont-init.d/19-host-quarantine-gate"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

COUNT_FILE="$TMP/count"
cat > "$TMP/verifier" <<'EOF'
#!/bin/sh
count=0
[ ! -f "$COUNT_FILE" ] || count="$(cat "$COUNT_FILE")"
count=$((count + 1))
printf '%s\n' "$count" > "$COUNT_FILE"
if [ "$count" -lt 2 ]; then
  echo "proof pending"
  exit 1
fi
echo "proof verified"
exit 0
EOF
chmod 0755 "$TMP/verifier"

output="$(COUNT_FILE="$COUNT_FILE" S5M_AGENT_BIN="$TMP/verifier" S5M_HOST_QUARANTINE_REQUIRED=1 sh "$GATE" 2>&1)"
[ "$(cat "$COUNT_FILE")" = "2" ]
printf '%s\n' "$output" | grep -q "Host quarantine proof verified"

# The default/disabled mode must not invoke the verifier.
rm -f "$COUNT_FILE"
S5M_AGENT_BIN="$TMP/verifier" S5M_HOST_QUARANTINE_REQUIRED=0 sh "$GATE"
[ ! -e "$COUNT_FILE" ]

# Invalid configuration fails closed instead of silently disabling the gate.
if S5M_HOST_QUARANTINE_REQUIRED=maybe sh "$GATE" >/dev/null 2>&1; then
  echo "invalid quarantine-required value unexpectedly accepted" >&2
  exit 1
fi

echo "Host quarantine startup gate tests passed"
