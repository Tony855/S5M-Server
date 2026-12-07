#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
RUN_SCRIPT="$ROOT/s5m-agent/smartdns/services/smartdns/run"
TMP="$(mktemp -d)"
PID=""

cleanup() {
  if [[ -n "$PID" ]]; then
    kill "$PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

sh -n "$RUN_SCRIPT"
! grep -Fq '/app/s5m-agent --validate-' "$RUN_SCRIPT"
mkdir -p "$TMP/bin" "$TMP/home"
cp "$RUN_SCRIPT" "$TMP/run"

cat >"$TMP/bin/sleep" <<'SH'
#!/bin/sh
exec /bin/sleep 0.05
SH
cat >"$TMP/bin/agent" <<'SH'
#!/bin/sh
case "${1:-}" in
  --validate-smartdns-ingress-before-service)
    printf 'ingress\n' >>"$TEST_GUARD_LOG"
    attempts=0
    [ ! -f "$TEST_INGRESS_ATTEMPTS" ] || attempts="$(cat "$TEST_INGRESS_ATTEMPTS")"
    attempts=$((attempts + 1))
    printf '%s\n' "$attempts" >"$TEST_INGRESS_ATTEMPTS"
    [ -s "$TEST_BINDING" ] && [ "$attempts" -ge 2 ]
    ;;
  --validate-smartdns-upstream-before-service)
    printf 'upstream\n' >>"$TEST_GUARD_LOG"
    [ -s "$TEST_BINDING" ]
    ;;
  *) exit 2 ;;
esac
SH
cat >"$TMP/bin/smartdns" <<'SH'
#!/bin/sh
: >"$TEST_SMARTDNS_STARTED"
trap ' : >"$TEST_SMARTDNS_STOPPED"; exit 0 ' TERM INT
while :; do /bin/sleep 0.05; done
SH
chmod 0755 "$TMP/bin/"*

# A symlink must not be treated as a committed binding credential.
printf '%s\n' '{"central_url":"https://controller.invalid","token":"not-the-binding"}' >"$TMP/linked-binding"
ln -s "$TMP/linked-binding" "$TMP/home/agent.json"

TEST_GUARD_LOG="$TMP/guard.log" \
TEST_BINDING="$TMP/home/agent.json" \
TEST_INGRESS_ATTEMPTS="$TMP/ingress.attempts" \
TEST_SMARTDNS_STARTED="$TMP/smartdns.started" \
TEST_SMARTDNS_STOPPED="$TMP/smartdns.stopped" \
MIHOMO_HOME="$TMP/home" \
S5M_AGENT_BIN="$TMP/bin/agent" \
SMARTDNS_BIN="$TMP/bin/smartdns" \
PATH="$TMP/bin:$PATH" \
  sh "$TMP/run" >"$TMP/service.log" 2>&1 &
PID=$!

# The service must not call the binding validator or start DNS while the
# apparent binding is a symlink, even though its target contains JSON.
for _ in {1..30}; do /bin/sleep 0.02; done
[[ ! -s "$TMP/guard.log" ]] || { cat "$TMP/guard.log" >&2; echo "guard ran before a safe binding existed" >&2; exit 1; }
[[ ! -e "$TMP/smartdns.started" ]] || { echo "SmartDNS started before binding" >&2; exit 1; }

rm "$TMP/home/agent.json"
printf '%s\n' '{"central_url":"https://controller.invalid","token":"test-binding"}' >"$TMP/home/agent.json"
chmod 0600 "$TMP/home/agent.json"

for _ in {1..100}; do
  [[ -e "$TMP/smartdns.started" ]] && break
  kill -0 "$PID" 2>/dev/null || { cat "$TMP/service.log" >&2; exit 1; }
  /bin/sleep 0.02
done
[[ -e "$TMP/smartdns.started" ]] || { cat "$TMP/service.log" >&2; echo "SmartDNS did not start after binding" >&2; exit 1; }
grep -Fqx ingress "$TMP/guard.log"
grep -Fqx upstream "$TMP/guard.log"
[[ "$(cat "$TMP/ingress.attempts")" -ge 2 ]]

kill "$PID"
wait "$PID" || true
PID=""
[[ -e "$TMP/smartdns.stopped" ]] || { echo "SmartDNS child was not stopped on service termination" >&2; exit 1; }

echo "SmartDNS binding wait lifecycle passed"
