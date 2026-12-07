#!/usr/bin/env python3
"""Guard the immutable S5M-Server release and provenance contract."""

from pathlib import Path

workflow = Path(".github/workflows/server-source-release.yml").read_text(encoding="utf-8")
contract = Path("docs/SERVER-SOURCE-RELEASE-CONTRACT.md").read_text(encoding="utf-8")

required_workflow = (
    '      - "s5m-server-v*"',
    "Validate release tag and canonical main ancestry",
    r"^s5m-server-v[0-9]+\.[0-9]+\.[0-9]+$",
    'git rev-parse "${GITHUB_REF}^{commit}"',
    'git fetch --no-tags origin main',
    'git merge-base --is-ancestor "$commit" origin/main',
    "working-directory: server",
    "go test ./...",
    'git rev-parse "${commit}:server"',
    'git archive --format=tar "${commit}" server',
    'sha256sum "release/${archive}"',
    '"commit_sha": commit',
    '"server_tree_sha": tree_sha',
    '"archive_sha256": archive_sha256',
    'gh release create "$tag"',
    "refusing to overwrite immutable source assets",
)
for item in required_workflow:
    assert item in workflow, f"release workflow is missing required contract: {item}"

assert "--clobber" not in workflow, "published source assets must never be overwritten"
assert "s5m-server-vX.Y.Z" in contract
assert "40-character commit SHA" in contract
assert "archive SHA-256" in contract
assert "not yet a byte-identical release consumer" in contract
assert "reachable from S5M-Server" in contract
assert "tag ruleset" in contract

print("Immutable S5M-Server source release contract passed.")
