# GeoIP MMDB bootstrap

## Pinned source

The Agent images embed the full MetaCubeX `country.mmdb` artifact from the
upstream `release` branch at immutable commit
`f378ba89c314450fab523fbe913850b54902d8ab` (captured 2026-12-06):

- Path: `country.mmdb`
- Git blob SHA-1: `37f2a2d2942a4a3f7d489325e8cece84d37295db`
- Size: 7,642,495 bytes
- SHA-256: `4d6e48b9e08fc4e7c5caa7dcda5f12d56648e515dcfc9303954b27c28963dfd9`
- Download: `https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/f378ba89c314450fab523fbe913850b54902d8ab/country.mmdb`

The upstream `latest` release is recreated as new data is published. Its release
asset IDs are therefore not durable: the previously pinned asset ID
`835123985` was deleted and returned HTTP 404 during the 2026-12-06 image build.
The release-branch commit URL is immutable and avoids that mutable release
asset lifecycle. The embedded bytes must still match the independently recorded
SHA-256 above; a changed or unavailable source fails the build closed.

Downloads are HTTPS-only, allow only `raw.githubusercontent.com`, are capped at
16 MiB, and are retried at most three times. The verified downloader writes a
temporary file, fsyncs it, checks the digest, and atomically replaces its output.

Mihomo v1.19.31 uses `maxminddb-golang` to open MMDB files. The `mmdb-verify`
helper is built with the same pinned library version (`v1.12.0`) and calls
`maxminddb.Open`, matching Mihomo's own `mmdb.Verify` format check. The build
stage rejects an invalid file before it is embedded, and runtime bootstrap
repeats the format check for both the embedded source and staged candidate.

## Startup contract

The build stage downloads, digest-verifies, and format-validates the database
independently of Agent DNS, SmartDNS, Mihomo routing, or a proxy egress route.
Every image variant carries that verified artifact. During s6 container
initialization, the Agent takes a cross-process `mkdir` lock on the persistent
Mihomo home before inspecting or changing the database, then:

1. Verifies the embedded artifact against the same SHA-256 pin.
2. Copies it to the persistent Mihomo home using a unique temporary file.
3. Verifies the staged copy with SHA-256 and MaxMind format validation, flushes
   it, then atomically renames it to `Country.mmdb`.
4. Leaves an existing database untouched if staging or verification fails.
5. Keeps rollback copies of the previous database and version marker until the
   candidate passes `mihomo -t`; validation, marker-write, or sync failure restores
   the previous pair before the container exits.
6. Runs `mihomo -t` against the exact persisted config and MMDB before any
   supervised Mihomo or SmartDNS service starts.

This makes first boot independent of runtime DNS and avoids a GeoIP download
recursion through the proxy being initialized. A failed integrity check or
Mihomo validation is a startup failure, not a degraded-success state. No
`fallback-filter.geoip` relaxation or DIRECT fallback is permitted.

## Updating the pin

Review the upstream `release` branch commit and verify the target file path,
size, Git blob identity, and SHA-256 against upstream release provenance. Update
the immutable commit URL and digest together in all three Agent Dockerfiles,
`s5m-agent/cont-init.d/18-mmdb-bootstrap`, the image-contract/readiness tests,
and this document. Then run the full AMD64, ARM64, RouterOS AMD64/ARM64 and
runtime smoke matrix in both repositories. Never switch back to the mutable
`latest` URL or rely on a release asset ID that the upstream workflow deletes.

## Readiness status and diagnostics

The persistent data directory contains `mmdb-bootstrap.status`, an atomically
replaced key/value status record. Its `state` field is one of:

- `missing`: the target database was absent when bootstrap began
- `stale`: the existing database matched its previously recorded digest but not the current pin
- `corrupt`: the database or embedded source did not match a trusted digest, or a protected path was unsafe
- `bootstrap_failed`: staging, hashing, permissions, sync, atomic replacement, or status persistence failed
- `mihomo_validation_failed`: the verified database/config pair was rejected by Mihomo
- `ready`: the persistent database matches the image pin and Mihomo accepted the exact config

A successful bootstrap records the expected and actual SHA-256, upstream source
commit, a reason code, and `previous_state` (`missing`, `stale`, `corrupt`, or
`already_current`) so a repaired volume retains its recovery origin in the
final `ready` record. The adjacent `Country.mmdb.sha256` marker records the
last successfully installed pin; it allows a later image upgrade to distinguish
a known previous version (`stale`) from an unrecognized or modified file
(`corrupt`). All image healthchecks and the host deployment readiness gate
independently require `state=ready` and recompute the database SHA-256,
including while the Agent is still unbound in registration mode.

The network download happens during image build, not container startup; an empty
persistent volume is populated from the verified image asset without any runtime
DNS or network dependency. If all bounded download attempts fail, the build emits
`S5M_MMDB_STATE=download_failed` with the pinned source commit and fails without
producing a runnable image. This is intentionally separate from the runtime
status file: a failed build cannot create or update a running container's volume.


## Pinned GeoSite bootstrap

The Agent images also embed the geosite.dat database used by rules such as
geosite:private and geosite:cn. It is sourced from
MetaCubeX/meta-rules-dat commit
58e9d88210c19388870c70ec83ca00980492761e (2026-12-14):

- Path: geosite.dat
- Git blob SHA-1: 0d4af372b40fa38fdcbe52750a176ac75e5a0451
- Size: 4,375,652 bytes
- SHA-256: 346e6ea9fe56ad1d72d5b1b9a91cd849fdfae705c09c4c2619e283d53e7fbf4d
- URL: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/58e9d88210c19388870c70ec83ca00980492761e/geosite.dat

The source commit is **unsigned** (verified=false, reason=unsigned). The
pinned SHA-256 protects the exact bytes from transport or accidental change;
it does not authenticate the upstream publisher or replace a signed release
provenance chain. The upstream commit and digest must be reviewed together
before any pin update.

All three Agent image variants download this immutable file during image build
through the shared HTTPS allowlist downloader, capped at 16 MiB and restricted
to raw.githubusercontent.com. Runtime initialization copies the verified
image asset to $MIHOMO_HOME/GeoSite.dat with a same-directory temporary file
and atomic rename. It never downloads GeoSite at container startup and keeps
no backup/rollback copy. A bad embedded digest, unsafe symlink, failed copy,
or failed read-back causes initialization to fail; an interrupted candidate
cannot replace the previous complete file.

The three default Mihomo templates explicitly keep geodata-mode: false
(the existing pinned Country.mmdb remains the GeoIP source) and set
geo-auto-update: false. The image healthchecks independently require
geosite-bootstrap.status to report state=ready, match the image pin, and
recompute the persistent file SHA-256. This ensures the geosite: rules do
not rely on an unpinned runtime download.

The GeoSite runtime test covers cold start, idempotent startup, replacing an
older file, source digest mismatch, symlink rejection, concurrent startup,
and the Dockerfile/template contracts. CI verifies these software contracts;
it does not replace an external packet-capture acceptance test.
