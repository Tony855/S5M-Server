# RouterOS installer transactional rollback contract

Status: **design contract / audit finding**. The current RouterOS installer does
not yet implement transactional rollback. This document is not evidence of
RouterOS runtime acceptance and does not authorize destructive cleanup.

## 1. Current implementation boundary

`scripts/routeros/s5m-agent-routeros-install.rsc` performs a sequence of
RouterOS mutations after preflight:

1. creates persistent directories;
2. creates or reuses a named mount list;
3. changes the global container temporary directory;
4. creates VETH and gateway address;
5. creates outbound NAT, management DNAT and forward-filter rules;
6. imports the container image;
7. starts the container.

The script protects pre-existing resources by rejecting an existing
`s5m-agent` container, same-name VETH and selected address/route conflicts.
It exports the current RouterOS configuration before the network/container
mutations. However, a failure after any mutation can leave resources created
by this invocation behind. The exported configuration is a recovery aid, not
an automatic rollback transaction.

The current script also changes the global `/container/config tmpdir` and
creates or reuses a mount list. Those resources need explicit ownership and
previous-value tracking before safe automatic restoration is possible.

## 2. Non-negotiable safety rules

- Never remove, disable, overwrite, or reorder a resource that existed before
  this installer invocation.
- Never use broad cleanup such as deleting all NAT/filter rules, all VETHs,
  all mounts, all containers, all files, or restoring a whole-device export
  automatically.
- Every created RouterOS object must be uniquely identifiable by a per-run
  ownership marker and recorded RouterOS object ID.
- Every pre-existing object reused by the installer must be recorded as
  `reused`, not `created`; rollback must never delete it.
- Rollback must be idempotent: repeating rollback after a partial rollback
  must not damage unrelated state or fail merely because an owned object is
  already absent.
- If ownership or identity cannot be proven, stop cleanup and report a manual
  recovery condition. Do not guess based on names alone.
- The installer must not report success until the container has passed its
  bounded start/readiness checks and all expected resources have been read
  back and matched.

## 3. Required transaction model

### Phase A — read-only preflight

Before the first mutation, validate:

- RouterOS version, architecture, container package and device-mode;
- configured LAN/WAN interface lists and router LAN address;
- external disk availability, free space and writable paths;
- image architecture, archive integrity and externally verified SHA-256;
- container name, VETH name, address, route, mount list, NAT and filter
  conflicts;
- all intended RouterOS object names/comments and the transaction ID;
- whether the global container tmpdir already points to the requested path.

Build a complete proposed-resource manifest. If any collision is ambiguous,
abort before creating directories or changing global settings.

### Phase B — durable transaction journal

Generate a unique transaction ID. Persist a journal on the external disk
before the first RouterOS mutation. The journal must include:

- transaction ID, script version, RouterOS version and architecture;
- intended container/VETH/network values and image digest;
- every resource's kind, unique comment/marker, RouterOS ID when available,
  ownership state (`created` or `reused`), and pre-existing value;
- prior global tmpdir value and whether the installer will change it;
- ordered mutation steps and per-step state (`planned`, `applied`,
  `verified`, `rollback-pending`, `rolled-back`);
- backup export path and a final transaction outcome.

Journal writes must use a temporary file and a verified final rename where
RouterOS supports it. If durable journal creation cannot be verified, do not
start mutations. The journal is a recovery ledger, not a replacement for
RouterOS configuration export.

### Phase C — staged resource creation

Create only resources listed in the manifest, in dependency order. After each
mutation:

1. capture the returned RouterOS object ID;
2. read the object back from RouterOS;
3. verify all security-relevant fields and its transaction marker;
4. update the journal to `verified`.

Do not start the container until directories, mount, VETH, address, NAT and
management filter rules have all been verified. The management path must
remain restricted to the configured management CIDR and LAN interface list.
No WAN management ingress, Mihomo API exposure, proxy-port exposure or TUN
activation may be introduced by the installer.

### Phase D — commit

Start the container only after all staged resources pass read-back. Wait with
a bounded timeout for the intended container identity and expected state.
Verify the management endpoint and health contract using RouterOS-supported
checks. Re-read all created resources and confirm their transaction markers.
Only then mark the journal `committed`.

A timeout, container failure, resource drift or failed read-back before commit
must enter rollback. A script interruption must leave a journal state that
allows the next invocation to detect an incomplete transaction and offer a
safe, explicit recovery action.

## 4. Rollback order and ownership

Rollback runs in reverse dependency order and only against objects whose
journal entry is `created` and whose current object ID plus transaction marker
still match the journal:

1. stop and remove only the container created by this transaction;
2. remove only this transaction's management filter and DNAT rules;
3. remove only this transaction's outbound NAT rule;
4. remove the gateway address created by this transaction;
5. remove the VETH created by this transaction;
6. remove the mount entry only if this transaction created it and no container
   or other object still references it;
7. restore the previous global tmpdir only if the current value still equals
   the value set by this transaction;
8. remove only empty directories created by this transaction, and only when
   no unrelated file or resource is present.

The rollback procedure must not remove an existing mount list, pre-existing
directories, existing NAT/filter rules, or a resource that has since been
adopted or changed by an operator. If a resource ID or marker differs, record
`rollback-pending`, stop dependent cleanup and print the exact object that
requires manual review.

The exported RouterOS configuration must never be auto-imported as rollback:
it can overwrite unrelated changes made after the export.

## 5. Recovery after interruption

On every invocation, inspect the transaction journal before creating resources.
If a non-committed transaction exists:

- do not silently continue or start a second installation;
- verify journal integrity and current resource ownership;
- present a bounded recovery choice: resume from the last verified step, or
  rollback only transaction-owned resources;
- default to no mutation if the journal is corrupt, incomplete or ambiguous;
- retain the journal and backup export until the operator explicitly confirms
  cleanup after a successful commit or completed rollback.

Concurrent installer invocations must be prevented with a RouterOS-supported
lock/lease mechanism whose stale-lock recovery is conservative. If reliable
mutual exclusion cannot be proven on the target RouterOS version, the
installer must refuse concurrent execution and require operator serialization.

## 6. Automated acceptance matrix

Before enabling rollback in the installer, add deterministic tests or a
RouterOS command-adapter test harness for:

- failure at every mutation boundary (directory, mount, tmpdir, VETH,
  address, NAT, filter, image import, container start and readiness);
- journal write, rename, read-back and disk-full failures;
- duplicate invocation and interruption between mutation and journal update;
- pre-existing same-name or same-comment resources;
- operator modification of an owned resource after creation;
- reused mount list and pre-existing global tmpdir;
- rollback repeated twice and rollback interrupted mid-way;
- a new unrelated resource created after the installer starts;
- cleanup blocked when a resource ID/marker no longer matches;
- no global delete, no blanket firewall cleanup and no automatic full-config
  import.

Tests must assert the exact remaining RouterOS resource set after each
injected failure. Shell/static tests alone cannot prove RouterOS command
semantics; they are a preliminary gate only.

## 7. Release gates and current status

| Area | Current status |
|---|---|
| Preflight rejects unsupported RouterOS/architecture and obvious conflicts | Implemented; static CI coverage |
| Configuration export before network/container changes | Implemented |
| Per-run ownership journal | Not implemented |
| Per-object read-back after each mutation | Partial / not a complete transaction |
| Reverse-order rollback of only resources created by this run | Not implemented |
| Safe recovery after interrupted install | Not implemented |
| Real RouterOS device acceptance | Intentionally skipped |

The next implementation must be split into reviewable stages: transaction
journal and ownership markers first; staged creation/read-back second;
reverse-order compensating rollback third; interruption/recovery and fault
injection fourth. Do not ship a best-effort cleanup block that deletes by
resource name or comment without validating object identity.

Real RouterOS hardware validation remains a separate release gate. CI/QEMU
image checks do not prove that RouterOS scripting, object IDs, import timing,
or rollback behavior work on physical devices.
