#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
EXPECTED_SHA256=4d6e48b9e08fc4e7c5caa7dcda5f12d56648e515dcfc9303954b27c28963dfd9
BOOTSTRAP="$ROOT/s5m-agent/cont-init.d/18-mmdb-bootstrap"

[[ -f "$BOOTSTRAP" ]]
sh -n "$BOOTSTRAP"
grep -Fq "EXPECTED_SHA256=$EXPECTED_SHA256" "$BOOTSTRAP"
grep -Fq 'TARGET="${MIHOMO_HOME}/Country.mmdb"' "$BOOTSTRAP"
grep -Fq 'sha256sum "$SOURCE"' "$BOOTSTRAP"
grep -Fq '"$MMDB_VERIFY_BIN" "$SOURCE"' "$BOOTSTRAP"
grep -Fq '"$MMDB_VERIFY_BIN" "$tmp"' "$BOOTSTRAP"
grep -Fq 'mktemp "${MIHOMO_HOME}/.Country.mmdb.tmp.XXXXXX"' "$BOOTSTRAP"
grep -Fq 'mv -f "$tmp" "$TARGET"' "$BOOTSTRAP"
grep -Fq 'sync' "$BOOTSTRAP"
grep -Fq '"$MIHOMO_BIN" -t -d "$MIHOMO_HOME" -f "$MIHOMO_HOME/config.yaml"' "$BOOTSTRAP"

for dockerfile in Dockerfile Dockerfile.smartdns Dockerfile.routeros; do
  path="$ROOT/s5m-agent/$dockerfile"
  [[ -f "$path" ]]
  grep -Fq 'AS mmdb-fetch' "$path"
  grep -Fq -- "--sha256 \"$EXPECTED_SHA256\"" "$path"
  grep -Fq -- '--url "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/f378ba89c314450fab523fbe913850b54902d8ab/country.mmdb"' "$path"
  ! grep -Fq -- '--accept "application/octet-stream"' "$path"
  grep -Fq -- '--allowed-host raw.githubusercontent.com' "$path"
  ! grep -Fq 'releases/download/latest/country.mmdb' "$path"
  grep -Fq -- '--max-bytes 16777216' "$path"
  grep -Fq 'for attempt in 1 2 3' "$path"
  ! grep -Fq -- '--allowed-host api.github.com' "$path"
  grep -Fq -- '--allowed-host release-assets.githubusercontent.com' "$path"
  grep -Fq -- '--allowed-host objects.githubusercontent.com' "$path"
  grep -Fq 'COPY --from=mmdb-fetch /out/Country.mmdb /app/Country.mmdb' "$path"
  grep -Fq 'COPY --from=agent-builder /out/mmdb-verify-build /usr/local/bin/mmdb-verify' "$path"
  grep -Fq 'COPY --from=agent-builder /out/mmdb-verify-target /usr/local/bin/mmdb-verify' "$path"
  grep -Fq -- '-o /out/mmdb-verify-target ./mmdbverify' "$path"
  grep -Fq -- '-o /out/mmdb-verify-build ./mmdbverify' "$path"
  grep -Fq '/usr/local/bin/mmdb-verify /out/Country.mmdb' "$path"
  grep -Fq 'S5M_MMDB_STATE=download_failed source_commit=f378ba89c314450fab523fbe913850b54902d8ab' "$path"
  grep -Fq '18-mmdb-bootstrap' "$path"
done

grep -Fq 'COPY s5m-agent/cont-init.d/18-mmdb-bootstrap /etc/cont-init.d/18-mmdb-bootstrap' "$ROOT/s5m-agent/Dockerfile.routeros"
grep -Fq '/etc/cont-init.d/18-mmdb-bootstrap' "$ROOT/s5m-agent/Dockerfile"
grep -Fq '/etc/cont-init.d/18-mmdb-bootstrap' "$ROOT/s5m-agent/Dockerfile.routeros"


grep -Fq 'write_status ready' "$ROOT/s5m-agent/cont-init.d/18-mmdb-bootstrap"
grep -Fq 'write_status stale' "$ROOT/s5m-agent/cont-init.d/18-mmdb-bootstrap"
grep -Fq 'write_status corrupt' "$ROOT/s5m-agent/cont-init.d/18-mmdb-bootstrap"
grep -Fq 'fail bootstrap_failed' "$ROOT/s5m-agent/cont-init.d/18-mmdb-bootstrap"
grep -Fq 'fail mihomo_validation_failed' "$ROOT/s5m-agent/cont-init.d/18-mmdb-bootstrap"
grep -Fq 'mmdb-bootstrap.status' "$ROOT/s5m-agent/healthcheck.sh"
grep -Fq 'S5M_MMDB_STATE=download_failed' "$ROOT/s5m-agent/Dockerfile"

echo "Pinned GeoIP MMDB bootstrap image contract passed"
