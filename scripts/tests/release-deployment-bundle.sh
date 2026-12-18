#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
WORKFLOW="$ROOT/.github/workflows/release.yml"
SCRIPT="$ROOT/scripts/deploy-s5m-agent.sh"
HELPER="$ROOT/scripts/lib/agent-image-export.sh"
IDENTITY_HELPER="$ROOT/scripts/lib/image-identity.sh"
DOC="$ROOT/docs/deployment/AGENT-DEPLOYMENT.md"

[[ -s "$SCRIPT" && -s "$HELPER" && -s "$IDENTITY_HELPER" && -s "$DOC" ]]
grep -Fq 'install -m 0644 scripts/lib/agent-image-export.sh "dist/${package}/scripts/lib/agent-image-export.sh"' "$WORKFLOW"
grep -Fq 'install -m 0644 scripts/lib/image-identity.sh "dist/${package}/scripts/lib/image-identity.sh"' "$WORKFLOW"
grep -Fq 'install -D -m 0644 docs/deployment/AGENT-DEPLOYMENT.md "dist/${package}/docs/deployment/AGENT-DEPLOYMENT.md"' "$WORKFLOW"
grep -Fq '"dist/${package}/scripts/lib/agent-image-export.sh"' "$WORKFLOW"
grep -Fq 'tar -C dist -czf "dist/${package}.tar.gz" "${package}"' "$WORKFLOW"
grep -Fq '(cd dist && zip -qr "${package}.zip" "${package}")' "$WORKFLOW"

tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
package="s5m-agent-test-deployment"
stage="$tmp/dist/$package"
mkdir -p "$stage/scripts/lib"
install -m 0755 "$SCRIPT" "$stage/scripts/deploy-s5m-agent.sh"
install -m 0644 "$HELPER" "$stage/scripts/lib/agent-image-export.sh"
install -m 0644 "$IDENTITY_HELPER" "$stage/scripts/lib/image-identity.sh"
# Exercise the exact parent-directory behavior used by the Release workflow.
install -D -m 0644 "$DOC" "$stage/docs/deployment/AGENT-DEPLOYMENT.md"

# Build the same two archive formats as the release workflow, then inspect
# their actual members rather than only checking the pre-archive staging tree.
tar -C "$tmp/dist" -czf "$tmp/dist/$package.tar.gz" "$package"
python3 - "$tmp/dist" "$package" <<'PY'
from pathlib import Path
import sys
import zipfile

dist = Path(sys.argv[1])
package = sys.argv[2]
archive = dist / f"{package}.zip"
with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
    for path in sorted((dist / package).rglob("*")):
        if path.is_file():
            bundle.write(path, path.relative_to(dist).as_posix())
PY

python3 - "$tmp/dist" "$package" <<'PY'
from pathlib import Path
import sys
import tarfile
import zipfile

dist = Path(sys.argv[1])
package = sys.argv[2]
required = {
    f"{package}/scripts/deploy-s5m-agent.sh",
    f"{package}/scripts/lib/agent-image-export.sh",
    f"{package}/scripts/lib/image-identity.sh",
    f"{package}/docs/deployment/AGENT-DEPLOYMENT.md",
}
tar_path = dist / f"{package}.tar.gz"
zip_path = dist / f"{package}.zip"
with tarfile.open(tar_path, "r:gz") as archive:
    names = set(archive.getnames())
    assert required <= names, f"tar.gz is missing: {sorted(required - names)}"
    script = archive.getmember(f"{package}/scripts/deploy-s5m-agent.sh")
    assert script.mode & 0o111, "deployment script lost executable mode in tar.gz"
with zipfile.ZipFile(zip_path) as archive:
    names = set(archive.namelist())
    assert required <= names, f"zip is missing: {sorted(required - names)}"
    info = archive.getinfo(f"{package}/scripts/deploy-s5m-agent.sh")
    assert (info.external_attr >> 16) & 0o111, "deployment script lost executable mode in zip"
print("Both release archives contain both deployment helpers and the executable entry point.")
PY

# Extract each real archive and prove the entry point loads its colocated helper.
mkdir "$tmp/from-tar" "$tmp/from-zip"
tar -xzf "$tmp/dist/$package.tar.gz" -C "$tmp/from-tar"
python3 - "$tmp/dist/$package.zip" "$tmp/from-zip" <<'PY'
import sys
import zipfile
with zipfile.ZipFile(sys.argv[1]) as archive:
    archive.extractall(sys.argv[2])
PY
for root in "$tmp/from-tar" "$tmp/from-zip"; do
  cmp -s "$SCRIPT" "$root/$package/scripts/deploy-s5m-agent.sh"
  cmp -s "$HELPER" "$root/$package/scripts/lib/agent-image-export.sh"
  cmp -s "$DOC" "$root/$package/docs/deployment/AGENT-DEPLOYMENT.md"
  (cd "$root/$package" && S5M_DEPLOY_LIB_ONLY=1 bash scripts/deploy-s5m-agent.sh)
done

echo "Release tar.gz and zip contain the exact-source deployment helper and deployment documentation."

# Exercise the extracted release package through the real standalone entry point.
CONFIG_FILE="$tmp/nonexistent-config" S5M_DEPLOY_LIB_ONLY=1 bash "$stage/scripts/deploy-s5m-agent.sh"
echo "Release deployment bundle initialization passed."
