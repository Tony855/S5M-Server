# Host Egress Signed Attestation v1 — Cross-component Contract

Status: protocol contract for the next implementation layer. This document does not claim that a signer, verifier, key provisioning, or Agent ACK sender is deployed.

## Security boundary

- Algorithm: Ed25519 only. No algorithm negotiation and no unsigned fallback.
- Host private key is generated per host installation, readable only by root, and never mounted into the Agent container.
- Agent receives only the corresponding public key through an explicit read-only bind mount. The public-key fingerprint is pinned in root-owned Agent configuration; an absent, malformed, changed, or unreadable trust anchor is a hard verification failure.
- Key rotation requires an explicit operator-controlled trust-anchor replacement and a new attestation generation. No trust-on-first-use, server-supplied key, or key embedded in the attestation is trusted.
- The signer runs only after host controller apply and kernel readback have succeeded. A recovery, cleanup, readback mismatch, missing table, or identity race must not produce an acknowledged attestation.

## Envelope

The UTF-8 JSON envelope has exactly these members:
- `schema`: literal `s5m.host-egress.attestation.v1`
- `payload`: the payload object below
- `signature_ed25519`: standard padded base64 encoding of the 64-byte Ed25519 signature

Unknown members, duplicate members, non-canonical member names, malformed encodings, and oversized documents are rejected. Maximum envelope size is 16 KiB.

## Signed payload

The payload JSON is compact UTF-8 JSON with no insignificant whitespace. Members are serialized in exactly this order; strings use JSON escaping and integers are base-10 unsigned/signed integers as indicated:

1. `schema`: literal `s5m.host-egress.payload.v1`
2. `transaction_id`: `heg-<generation>-<lowercase 32-hex random>`
3. `host_egress_generation`: positive uint64
4. `config_request_id`: active Server config transaction ID
5. `config_generation`: positive uint64
6. `runtime_config_sha256`: lowercase 64-hex SHA-256 of the active Agent config bytes
7. `container_id`: full lowercase 64-hex Docker container ID
8. `network_identity_sha256`: lowercase 64-hex SHA-256 of canonical Docker identity JSON
9. `nft_expected_sha256`: lowercase 64-hex SHA-256 of the exact intended controller-owned nft table listing
10. `nft_readback_sha256`: lowercase 64-hex SHA-256 of the normalized kernel readback listing; must equal nft_expected_sha256
11. `observed_at`: Unix seconds
12. `expires_at`: Unix seconds; no more than 300 seconds after observed_at

Signature input is the exact byte sequence:
`S5M-HOST-EGRESS-ATTESTATION-V1\n` followed by the compact payload JSON bytes.

The payload SHA-256 is the `host_attestation_sha256` reported in the Agent ACK. The network identity digest is derived from deterministic compact JSON with sorted network names, sorted address lists, and the full container/network IDs. The nft digests use the same normalization rules as the host controller's semantic readback comparison; raw output handles and harmless formatting are excluded.

## Verification and ACK

Agent must verify, before sending ACK:
1. Envelope schema and exact member set, size limit, strict duplicate-key rejection.
2. Ed25519 signature using the pinned public key; never use a key from the envelope.
3. Payload schema, lowercase digest encodings, positive generations, transaction ID prefix, and freshness window.
4. Current Agent runtime lifecycle is Managed and activated; config request ID/generation and runtime config SHA exactly match the active applied generation.
5. Host publishes a separate read-only `current-identity.json` beside the attestation. It is the canonical compact JSON serialization of the validated Docker identity snapshot (sorted network names and addresses); Agent reads it with no-follow/bounded-file semantics, hashes the exact bytes, and compares the digest with the signed `network_identity_sha256`. Agent also compares its parsed full container ID with the signed `container_id`. The identity file is not trusted by itself; its digest is trusted only through the Ed25519 signature.
6. Current Agent runtime lifecycle is Managed and activated; config request ID/generation and runtime config SHA exactly match the active applied generation.
7. Evidence expiry is still in the future and observed age is at most 120 seconds.

ACK reuses the existing authenticated Agent WebSocket `host_egress.ack` message and 5D server-side persistence. It sends the payload's transaction ID, host generation, config request ID/generation, state, attestation payload SHA-256, network identity SHA-256, runtime config SHA-256, nft expected/readback SHA-256, observed_at and expires_at. Duplicate replay must resend the exact same ACK tuple; it must not mint a new generation.

## Lifecycle and failure behavior

- Host generation counter is persisted independently of Agent config generations and survives controller restarts.
- The signer emits a new generation only after a successful, read-back-verified host transaction.
- Host atomically publishes `current-identity.json` before atomically publishing `current-attestation.json`; the attestation is the publication commit marker. Before a new reconciliation, both prior proof files are invalidated. A missing, changed, or symlinked identity snapshot blocks reuse/verification.
- Evidence is short-lived. Expiry, key mismatch, invalid signature, stale generation, identity change, nft mismatch, recovery state, or unavailable key => no acknowledged ACK; emit rejected/recovery_required only when a corresponding real state transition exists.
- A signer or verifier failure must not change existing DNS routing or nft rules. It must leave the capability gate blocked.
- Do not expose private keys, bearer tokens, raw config, or full sensitive host paths in logs/API.

## Explicitly out of scope

This contract does not itself implement host key provisioning, host signed DNS evidence, arbitrary DoH/TCP 443 coverage, Docker embedded DNS upstream enforcement, IPv6 acceptance, Linux dual-stack packet capture, RouterOS field acceptance, or a DNS zero-leak guarantee.

## Required cross-language vectors

Both Python signer and Go verifier must share fixtures for: one valid signature; modified payload; modified signature; wrong pinned key; duplicate JSON key; unknown field; uppercase/non-hex digest; expired/future timestamps; >300-second lifetime; stale >120-second observation; generation zero; transaction ID/generation mismatch; nft expected/readback mismatch; and config generation mismatch.
