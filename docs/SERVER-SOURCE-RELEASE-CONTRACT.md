# S5M-Server immutable source release contract

## Source of truth

`Tony855/S5M-Server/server/` is the only canonical S5M-Server source tree. The Agent repository must not independently publish, import, or overwrite controller source.

## Release identity

A source release is created by pushing an immutable tag named `s5m-server-vX.Y.Z` to a tested S5M-Server commit. The tag identifies the exact repository commit; consumers must record the full 40-character commit SHA and must not follow a moving branch such as `main`.

The release workflow rejects tags that do not match the exact three-part semantic version form, verifies that the tag resolves to the event commit, and requires that commit to be reachable from S5M-Server `main`. It then:

1. Checks out the exact tagged commit.
2. Runs `go test ./...` and builds `S5M-Server` from `server/`.
3. Creates a deterministic gzip-compressed Git archive of that commit's `server/` tree.
4. Publishes the archive and `s5m-server-source-manifest.json` as release assets, refusing to overwrite an existing release.

The manifest records the repository, component, tag, full commit SHA, Git tree SHA for `server/`, archive filename, and archive SHA-256. Consumers must verify both the archive digest and the source identity before extraction or use.

GitHub repository administrators must additionally configure a tag ruleset for `s5m-server-v*` that restricts tag creation/update/deletion to the release automation and blocks updates/deletions after publication. The workflow's existing-release check prevents asset replacement; it does not by itself make Git refs immutable. Do not claim tag immutability is enforced until that repository ruleset is configured and verified.

## Consumer requirements

- Pin an exact release tag and full commit SHA; never consume a floating branch or an unverified `source.zip`.
- Verify the manifest's repository, tag, commit SHA, server tree SHA, and archive SHA-256.
- Extract into a new temporary directory only after verification; reject path traversal, symlinks, duplicate paths, and unexpected archive roots.
- Never auto-commit imported source to any repository's `main`.
- Keep controller database, environment, and runtime data separate from Agent node data.

## Agent migration status

The Agent repository's current `server/` directory is a compatibility/test mirror, not yet a byte-identical release consumer. The dual-writer archive importer has been removed from Agent, but the remaining mirror must not be replaced wholesale until its Agent-only files and divergent common files are reconciled with the canonical S5M-Server tree. At the 2026-12-07 audit, the two trees had 83 common paths: 54 identical blobs and 29 divergent blobs; S5M-Server had 10 additional paths and Agent had 9 additional paths. This mismatch is a hard gate for enabling automatic Agent synchronization.

## Change control

A release is publishable only after the tagged commit's source tests and build pass. Release assets are immutable in meaning: a tag must never be moved to a different commit. If a release must be corrected, publish a new version tag.
