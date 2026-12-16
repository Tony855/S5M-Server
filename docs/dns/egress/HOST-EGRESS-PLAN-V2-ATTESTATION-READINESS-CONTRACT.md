# Plan v2 Host Egress Attestation and Readiness Contract

Status: Phase 4 implementation contract. This document does not enable Plan v2
deployment, issue attestations, or change Agent readiness. Until the runtime
implementation and CI are complete, the standalone Plan v2 apply path MUST
continue to leave readiness blocked.

## 1. Existing contract boundary

The repository already has a signed Host Egress Attestation v1 pipeline,
Agent-side signature and runtime-config verification, durable Agent ACK replay,
Server-side ACK persistence, and readiness projection. Plan v2 apply is
currently separate: it invalidates the v1 proof and does not issue a v2 proof.

Do not create a second ACK transport, readiness store, or global DNS state.
Extend the existing host-attestation -> Agent verifier -> authenticated
`host_egress.ack` -> Server transaction -> readiness chain.

A v1 attestation MUST NOT satisfy Plan v2 readiness. Do not reinterpret or
silently upgrade v1 payloads.

## 2. Signed payload v2

Use a distinct schema and signing domain:

- envelope schema: `s5m.host-egress.attestation.v2`
- payload schema: `s5m.host-egress.payload.v2`
- signing prefix: `S5M-HOST-EGRESS-ATTESTATION-V2\\n`

The canonical payload MUST have an exact, versioned member set and deterministic
serialization. It MUST bind all of the following:

| Field | Required binding |
|---|---|
| `transaction_id`, `host_egress_generation` | Existing unique host transaction and monotonic host generation |
| `plan_generation` | Exact positive generation from the validated Plan v2 |
| `plan_sha256` | SHA-256 of the exact canonical validated Plan v2 bytes |
| `policy_sha256` | SHA-256 of the canonical compiled owned-table policy |
| `config_request_id`, `config_generation` | Existing activated Agent config transaction |
| `runtime_config_sha256` | Active Mihomo runtime config bytes |
| `container_id`, `network_identity_sha256` | Immutable Docker identity and canonical identity snapshot |
| `nft_expected_sha256`, `nft_readback_sha256` | Canonical expected policy and independently read-back kernel policy |
| `observed_at`, `expires_at` | UTC/Unix freshness window; maximum lifetime 300 seconds |

The Plan generation is distinct from the Agent runtime-config generation and
host transaction generation. Never substitute one for another. Plan digest
must be computed from the exact validated artifact bytes; policy digest must
be computed from the compiler's canonical semantic policy, not incidental
nft output formatting.

The signer may issue v2 only after one successful transaction has completed:
Plan validation, evidence validation, active config binding, container
identity revalidation, nft check, atomic apply, independent kernel readback,
post-apply container/config revalidation, and exact policy digest comparison.
The signed proof is written atomically only after all checks succeed.

## 3. Agent verification and ACK

The Agent verifier MUST:

1. Reject v1 when Plan v2 readiness is required; reject unknown schemas,
   duplicate JSON members, unknown fields, invalid signatures, stale/future
   timestamps, malformed digests, and noncanonical payloads.
2. Verify the v2 signing domain and pinned Ed25519 key fingerprint.
3. Bind config request ID, config generation and runtime config SHA to the
   currently activated Agent lifecycle snapshot.
4. Bind the signed container ID and network identity digest to the separately
   mounted canonical identity snapshot and current Agent container identity.
5. Require expected and readback nft digests to match.
6. Expose the verified Plan generation, Plan digest and policy digest in
   heartbeat status. These values are verifier outputs, not Agent assertions.
7. Persist and replay the exact ACK tuple; retries MUST NOT mint a new
   transaction or change any bound field.

Extend the existing authenticated `host_egress.ack` message and pending ACK
record with `plan_generation`, `plan_sha256`, and `policy_sha256`. ACK
validation must require positive generation and lowercase SHA-256 digests.
Do not create a parallel websocket message type.

## 4. Server persistence and readiness

Persist the three Plan v2 fields in the existing per-Agent config transaction
using the same atomic ACK acceptance path. Reject missing, malformed,
conflicting, stale, replayed, or generation-regressing values. Preserve exact
ACK idempotency.

For Plan v2 readiness, the Server MUST require all of the following at once:

- current config transaction is activated and applied;
- durable ACK is acknowledged and fresh;
- ACK host transaction ID/generation and attestation digest match the latest
  Agent verifier heartbeat;
- ACK Plan generation, Plan digest and policy digest match that same heartbeat;
- runtime config SHA and runtime config generation match the current activated
  config transaction;
- Agent is online and Mihomo runtime/API health is true;
- no newer failed apply, identity/config change, expired proof, recovery state,
  or negative verifier result has invalidated the proof.

Missing v2 fields, a v1 proof, stale heartbeat, or any mismatch means
`host_egress_ready=false`. Existing process health and legacy capability
fields must not be promoted to Plan v2 readiness.

## 5. Invalidation and recovery

Invalidate the current proof and readiness before or immediately upon any
failed/uncertain apply, rollback, Docker container/network lifecycle change,
active config change, Plan generation replacement, or nft readback mismatch.
A rollback may restore the previous table, but it MUST NOT restore a stale
attestation as current proof. A new proof requires a fresh complete readback
and a new host transaction.

Keep the existing v1 readiness semantics only for explicitly v1-scoped
status. The Plan v2 readiness projection must be separately identifiable and
must never silently inherit v1 readiness.

## 6. Required regression tests

- v1 proof cannot satisfy v2 readiness; v2 valid proof can.
- wrong Plan generation/digest/policy digest is rejected at Agent and Server.
- plan generation is not confused with config or host generation.
- signature domain/schema downgrade and unknown/duplicate fields are rejected.
- exact ACK replay is idempotent; altered replay is rejected.
- Server refuses ready when any one of the three Plan fields is missing or
  differs from latest verifier heartbeat.
- config SHA/generation change, container/network replacement, expiry,
  nft mismatch, rollback and failed apply revoke readiness.
- proof is not published before post-apply identity/config checks and kernel
  readback succeed.
- fault injection verifies no success proof after apply/readback/rollback
  errors, and verifies the previous owned table recovery behavior.
- no test or status claims zero DNS leakage or blocks arbitrary unlisted
  DoH/HTTPS. Real-host packet capture and RouterOS acceptance remain separate
  rollout gates.

## 7. Rollout gate

This contract is not permission to enable v2 automatically. Keep the current
opt-in apply path and readiness blocked until host signer, Agent verifier,
ACK persistence, Server projection, fault-injection tests and all required CI
checks are implemented. Do not modify production hosts or firewall policy as
part of this code change.
