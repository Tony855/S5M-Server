# Host Egress Plan v2 trusted apply contract

Status: implementation contract; **not wired into the current controller**.

The existing `scripts/host-egress/controller.py` applies the narrow legacy v1
DNS-port guard. The Plan v2 validator, generator and independent signed DNS
Evidence verifier are separate tools. A successful invocation of any of those
tools does not authorize firewall mutation. This document defines the required
boundary for a future v2 apply path.

## 1. Required inputs and identity

The trusted apply operation MUST receive explicit paths for:

- the active, fully merged Mihomo config artifact;
- the Plan v2 document;
- the root-owned DNS trust store;
- the root-owned source_path-to-Evidence map and referenced Evidence files;
- the controller configuration identifying the expected Agent container.

All files MUST be opened as bounded regular files without following symlinks.
Parent directories MUST satisfy the root ownership and non-writable policy.
The active config digest MUST be calculated from the exact bytes opened by the
apply operation; a caller-supplied digest is never authoritative.

The controller MUST independently inspect the live Docker container and bind
the candidate apply to immutable container ID, running state, network mode,
network IDs and assigned addresses. Host networking and privileged containers
remain rejected. The exact config artifact must be the one associated with
the running Agent generation; until runtime provenance can prove that
relationship, Plan v2 apply MUST remain disabled.

## 2. Mandatory preflight order

No nftables command that mutates host state may run until every step succeeds:

1. Acquire the existing root-owned exclusive controller lock.
2. Open and validate all input files and the active config digest.
3. Validate Plan schema, expiry, generation and config digest.
4. Independently verify every signed DNS Evidence document against the
   root-owned trust store, including exact source_path, port, protocol,
   endpoint_role, A/AAAA answer set, TTL, digest and expiry.
5. Compare Plan DNS endpoints to the typed Go extractor output derived from
   the same active merged-config bytes. Reject missing, extra, duplicate or
   semantically ambiguous endpoints.
6. Inspect and snapshot the live Agent container/network identity.
7. Compile a candidate policy without changing live rules.
8. Validate the complete candidate with nft check mode.
9. Revalidate that config digest, generation and container/network identity
   have not changed since the initial snapshot.
10. Apply one atomic nftables batch, then perform independent read-back and
    policy-hash comparison.

Any error before step 10 MUST leave the previous owned policy unchanged.
Any failure during or after mutation MUST attempt rollback to the exact prior
owned table snapshot; rollback failure MUST be surfaced as a hard unhealthy
state, never as success.

## 3. Routing semantics

The compiler MUST classify every DNS endpoint by endpoint_role,
protocol, routing_intent and proxy_group. It MUST NOT treat every resolved
address as a direct allowlist entry.

- Bootstrap endpoints may receive only the narrowly scoped exception required
  to establish the trusted resolver/bootstrap path.
- Routed-upstream endpoints MUST traverse the configured Mihomo proxy path.
  Their resolved IPs MUST NOT be added to a generic direct-allow set.
- Direct-upstream endpoints remain rejected until a separate explicit
  authorization policy, exact endpoint scope and trust review are implemented.
- Proxy/controller control-plane destinations require a separate typed
  policy class and must not be inferred from DNS resolver endpoints.
- IPv4 and IPv6 policy must be compiled symmetrically unless the Plan explicitly
  and validly disables one family.
- TCP/443, UDP/443, DoQ, DoH, DoH3, QUIC and host-network traffic require an
  explicit threat-model decision; a generic port-53/853 guard is not complete
  leak prevention.

The compiler MUST reject unknown endpoint roles, unsupported protocols,
ambiguous proxy-group references, missing routing intent and conflicting
duplicate endpoints.

## 4. Atomic transaction and read-back

The candidate policy MUST be scoped to the controller-owned nftables table.
It MUST NOT flush unrelated tables, chains, sets, Docker rules or host policy.
The complete replacement MUST be submitted as one nftables transaction after
check mode succeeds.

After apply, the controller MUST retrieve the table independently, normalize
the actual ruleset and compare it with the candidate semantic policy. A
successful `nft -f` exit code alone is not read-back proof. Rule handles and
formatting differences may be normalized, but rule order, family, hook,
priority, source/destination, protocol, ports, verdict and set membership
must remain semantically identical.

The controller MUST persist a root-owned apply record containing plan digest,
config digest, generation, container ID, network IDs, addresses, normalized
policy hash, apply time and read-back result. This record is diagnostic state,
not yet a signed attestation.

## 5. Concurrency, replay and rollback

The lock MUST cover preflight, snapshot, apply, read-back and rollback.
Generation MUST be strictly greater than the last successfully applied
generation for the same Agent identity. A failed candidate MUST NOT advance
the successful generation. Concurrent requests, replayed plans, stale
container snapshots, changed config bytes and stale Evidence MUST fail closed.

The prior owned table snapshot MUST be captured and validated before mutation.
If replacement or read-back fails, restore only that exact owned table. Never
restore a stale snapshot over a newer successful generation. If the controller
cannot prove which generation owns the table, it MUST stop and report an
operator-recovery condition.

## 6. Required automated tests

- Invalid/missing/symlinked/unowned/oversized plan, config, trust store,
  evidence map and Evidence files fail before any nft mutation.
- Invalid signature, revoked/expired key, endpoint identity mismatch,
  config digest mismatch, generation regression and Evidence expiry fail
  before mutation.
- Extractor/Plan mismatch, duplicate endpoints, unknown protocol/role and
  unsupported direct-upstream fail before mutation.
- Bootstrap is narrowly permitted; routed DNS is never compiled as direct.
- IPv4/IPv6, UDP/TCP, DoT/DoQ/DoH/DoH3 policy classification is explicit.
- nft check failure leaves the previous table byte-for-byte/semantically
  unchanged.
- Apply failure, read-back mismatch and rollback failure are fault-injected.
- Concurrent apply and stale container/config snapshots are rejected.
- Successful apply record binds exact plan/config/generation/container/network
  identity and normalized policy hash.
- No test describes a generated plan or successful verifier as proof of live
  routing, zero leakage or Agent readiness.

## 7. Rollout gates

The v2 apply command MUST initially be opt-in and read-only. A later explicit
feature gate may enable mutation only after signer trust, runtime config
provenance, complete policy compilation, atomic rollback, read-back and
attestation have each passed their own review and CI. Real-host packet capture
and RouterOS acceptance remain separate deployment gates; skipping those
checks does not convert them into passed tests.

The current controller MUST continue using its existing narrow v1 config and
must not silently accept Plan v2 or DNS Evidence files until this contract is
implemented end-to-end.
