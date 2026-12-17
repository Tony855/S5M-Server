#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
EXPECTED_SHA256=4d6e48b9e08fc4e7c5caa7dcda5f12d56648e515dcfc9303954b27c28963dfd9
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/data"
printf 'fixture database\n' >"$tmp/data/Country.mmdb"

cat >"$tmp/bin/sha256sum" <<'SH'
#!/bin/sh
printf '%s  %s\n' "${MOCK_SHA256:?MOCK_SHA256 is required}" "$1"
SH
chmod +x "$tmp/bin/sha256sum"

write_ready_status() {
  cat >"$tmp/data/mmdb-bootstrap.status" <<EOF
schema=1
state=ready
expected_sha256=$EXPECTED_SHA256
actual_sha256=$EXPECTED_SHA256
previous_state=already_current
release_id=469995017
source_commit=f378ba89c314450fab523fbe913850b54902d8ab
reason=verified_and_mihomo_config_valid
EOF
}

extract_and_run() {
  healthcheck="$1"
  expected_result="$2"
  mock_sha="$3"
  func_file="$tmp/verify-mmdb.sh"
  awk '
    /^verify_mmdb\(\)/ { copy=1 }
    copy { print }
    copy && /^verify_mmdb$/ { exit }
  ' "$healthcheck" >"$func_file"
  [[ -s "$func_file" ]] || { echo "verify_mmdb function missing: $healthcheck" >&2; exit 1; }

  if FUNC_FILE="$func_file" MIHOMO_HOME="$tmp/data" PATH="$tmp/bin:$PATH" MOCK_SHA256="$mock_sha" bash -c '
    set -eu
    fail() { printf "expected MMDB failure: %s\\n" "$*" >&2; exit 1; }
    . "$FUNC_FILE"
  '; then
    actual_result=pass
  else
    actual_result=fail
  fi
  [[ "$actual_result" == "$expected_result" ]] || {
    echo "unexpected MMDB readiness result for $healthcheck: expected=$expected_result actual=$actual_result" >&2
    exit 1
  }
}

for healthcheck in "$ROOT/s5m-agent/healthcheck.sh" "$ROOT/s5m-agent/healthcheck-no-smartdns.sh"; do
  write_ready_status
  extract_and_run "$healthcheck" pass "$EXPECTED_SHA256"

  sed -i 's/^state=ready$/state=stale/' "$tmp/data/mmdb-bootstrap.status"
  extract_and_run "$healthcheck" fail "$EXPECTED_SHA256"

  write_ready_status
  extract_and_run "$healthcheck" fail 0000000000000000000000000000000000000000000000000000000000000000

  write_ready_status
  rm -f "$tmp/data/Country.mmdb"
  extract_and_run "$healthcheck" fail "$EXPECTED_SHA256"

  printf 'fixture database\n' >"$tmp/data/Country.mmdb"
  write_ready_status
  rm -f "$tmp/data/mmdb-bootstrap.status"
  extract_and_run "$healthcheck" fail "$EXPECTED_SHA256"
done

echo "MMDB readiness healthcheck fault-injection tests passed"
