#!/usr/bin/env bash
set -Eeuo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
expected='s5m-agent-ghcr-publish-${{ github.repository }}'

check_job_group() {
  local file="$1" job="$2"
  python3 - "$repo_root/$file" "$job" "$expected" <<'PY'
import pathlib
import re
import sys

path, job, expected = sys.argv[1:]
text = pathlib.Path(path).read_text()
match = re.search(rf"(?m)^  {re.escape(job)}:[ \\t]*\\n", text)
if not match:
    raise SystemExit(f"FAIL: {path}: missing job {job}")
start = match.end()
next_job = re.search(r"(?m)^  [A-Za-z0-9_-]+:\s*$", text[start:])
end = start + next_job.start() if next_job else len(text)
block = text[start:end]
group = re.search(r"(?m)^    concurrency:[ \\t]*\\n      group:[ \\t]*(.*?)[ \\t]*$", block)
if not group:
    raise SystemExit(f"FAIL: {path}: job {job} has no job-level concurrency group")
if group.group(1) != expected:
    raise SystemExit(
        f"FAIL: {path}: job {job} uses {group.group(1)!r}, expected {expected!r}"
    )
print(f"PASS: {path} job {job} shares {expected}")
PY
}

# These five jobs can mutate one of the two Agent image packages or move its
# floating tags. They must use one repository-wide lock to prevent cross-run races.
check_job_group .github/workflows/s5m-agent-smartdns.yml publish
check_job_group .github/workflows/s5m-agent.yml publish
check_job_group .github/workflows/release.yml publish
check_job_group .github/workflows/release.yml publish-no-smartdns
check_job_group .github/workflows/release.yml promote-stable-tags

# Keep the independently published package identities explicit and non-overlapping.
grep -Fqx '  IMAGE_NAME: ghcr.io/tony855/s5m-agent-smartdns' .github/workflows/s5m-agent-smartdns.yml
grep -Fqx '  IMAGE_NAME: ghcr.io/tony855/s5m-agent-no-smartdns' .github/workflows/s5m-agent.yml
grep -Fqx '  IMAGE_NAME: ghcr.io/tony855/s5m-agent-smartdns' .github/workflows/release.yml
grep -Fqx '  NO_SMARTDNS_IMAGE_NAME: ghcr.io/tony855/s5m-agent-no-smartdns' .github/workflows/release.yml
grep -Fqx '  IMAGE_NAME: ghcr.io/tony855/s5m-smartdns' .github/workflows/smartdns-image.yml

echo "PASS: all Agent GHCR writers and stable-tag promotion share one lock"
echo "PASS: Agent variants and standalone SmartDNS retain their canonical package names"
