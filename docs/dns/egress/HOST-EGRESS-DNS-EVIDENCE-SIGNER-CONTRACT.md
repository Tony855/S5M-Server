# Trusted DNS Evidence signer contract (schema v2)

Status: normative design contract; **not a production signer implementation**.

This document defines the trust boundary required before schema-v2 DNS Evidence
may be produced for a host-egress Plan. The verifier in
`scripts/host-egress/evidence.py` verifies provenance and integrity. A valid
signature does not, by itself, prove DNSSEC validation, resolver correctness,
or that a live packet used the intended proxy path.

## 1. Security boundary

The signing authority MUST be independent of the host whose firewall policy
will consume the Evidence. A process running on that host and holding its own
unrestricted signing key is not a trusted resolver authority.

The signer MUST obtain DNS answers itself from a configured, identified
resolver. It MUST NOT accept caller-supplied answer addresses or TTL values and
then sign them. It MUST derive A/AAAA addresses and TTLs from the resolver
response, reject malformed/empty/oversized responses, and record the actual
observation time.

The signer MUST use an authenticated channel to its resolver (for example,
validated TLS for DoT/DoH, or a protected local resolver socket with a separately
documented host trust boundary). Resolver identity and transport configuration
are provisioned by an administrator, not selected by an unauthenticated
request. If DNSSEC validation is required by policy, it MUST be an explicit
resolver guarantee and a separately tested property; the Evidence signature
alone MUST NOT be described as DNSSEC validation.

## 2. Authenticated request contract

The host/controller submits an authenticated request containing:

- stable Agent/host identity;
- active merged-config SHA-256;
- positive, monotonically increasing config generation;
- canonical lowercase ASCII IDNA QNAME and qtype A or AAAA;
- exact DNS endpoint identity: source_path, port, protocol, endpoint_role;
- request nonce and request timestamp.

The signer authenticates the caller (prefer mutual TLS or an equivalent
workload identity), authorizes the Agent identity, validates the request
schema, and enforces a monotonic generation/replay policy per Agent identity.
It MUST reject stale generations, repeated nonces, future timestamps outside
the configured clock-skew bound, unsupported endpoint protocols/ports, and
unknown endpoint roles.

The signer MUST bind the returned Evidence to the exact request values. The
host/controller MUST independently compare those values to the active merged
config and Plan v2; caller-provided endpoint metadata is not itself authority
to change routing policy. A config SHA is a binding value, not proof that the
signer independently inspected the config.

## 3. Signed document

The signer emits the existing Evidence schema v2 exactly:

- schema_version = 2;
- resolver_id and key_id;
- qname and qtype;
- answers containing family, canonical address and positive TTL seconds;
- observed_at and expires_at as whole-second UTC timestamps ending in Z;
- config_sha256 and generation;
- source_path, port, protocol and endpoint_role;
- signature.

The signature is Ed25519 over the canonical ASCII JSON serialization used by
`evidence._canonical_payload`: recursively represented JSON object with
sorted keys, compact separators, ASCII escaping, and the signature member
excluded. The final signed-document digest MUST use the canonical complete
document including signature, matching
`canonical_signed_document_sha256`.

Expiry MUST NOT exceed observed_at plus the shortest answer TTL or the signing
key's not_after. The signer MUST cap TTL/validity to policy limits and MUST
not extend TTLs returned by the resolver. Empty answers, CNAME chains not
fully resolved to the requested address family, duplicate addresses, private,
reserved, multicast, or otherwise disallowed addresses MUST be rejected
according to the current verifier contract. Any future relaxation requires a
schema and policy review, not a silent signer-side exception.

## 4. Key custody and trust-store lifecycle

- Private keys MUST live in an HSM, TPM-backed signing service, or dedicated
  secret-management boundary inaccessible to the Agent host and ordinary
  application processes.
- Private key material MUST never be written to Evidence files, manifests,
  container volumes, logs, CI artifacts, or repository secrets used by
  untrusted pull-request workflows.
- Each public key has a unique key_id and resolver_id, bounded not_before and
  not_after, and explicit revoked state in the root-owned trust store.
- Rotation MUST publish the new public key before signing with it, permit a
  bounded overlap, and stop signing with the old key before its not_after.
- Revocation MUST invalidate the key immediately for new verification. A
  revoked key MUST NOT be re-enabled by rollback of an older trust-store file;
  trust-store generation/anti-rollback protection is required in the runtime
  integration.
- Trust-store updates MUST be authenticated, atomic, root-owned, mode 0600 or
  stricter, and auditable. Unknown, duplicate, expired, revoked or resolver-
  mismatched keys fail closed.

The existing verifier checks key identity, resolver binding, revocation and
validity windows. It does not yet implement signed trust-store distribution,
monotonic trust-store generations, hardware-backed key custody, or a
production rotation service.

## 5. Failure semantics and operational controls

The signer MUST fail closed on resolver timeout, TLS/authentication failure,
invalid response, stale generation, replay, unsupported endpoint identity,
clock uncertainty, key-service failure, or policy mismatch. It MUST NOT fall
back to unsigned JSON, local self-signing, a public resolver selected by the
caller, or a cached answer past its signed expiry.

Retries MUST be bounded and preserve the original request identity. Audit
records SHOULD include caller identity, resolver_id, key_id, generation,
request outcome and correlation ID, while avoiding unnecessary retention of
full query names and answer data.

The consumer MUST independently re-open and verify every Evidence document
and compare the endpoint identity, config digest, generation, address set,
TTL and expiry against the Plan. A successful Evidence verification is only
an input to policy compilation; it is not permission to install firewall
rules and is not a host-egress or Agent readiness attestation.

## 6. Required acceptance tests before production use

1. Caller authentication and per-Agent authorization; unknown identities fail.
2. Caller-supplied answers/TTLs are rejected; signer resolves independently.
3. A and AAAA answer parsing, TTL preservation, CNAME handling and empty
   response rejection.
4. Wrong config digest, generation, source_path, port, protocol or role fail.
5. Duplicate nonce, generation regression, expired request and clock skew fail.
6. Key rotation overlap, expired key, revoked key, unknown key and trust-store
   rollback fail.
7. Resolver TLS identity failure, timeout, malformed DNS response and signer
   unavailability fail without emitting Evidence.
8. Output verifies with the existing Evidence v2 verifier and is rejected
   after any signed field is modified.
9. Signer never exposes private key material through files, logs, process
   arguments, CI output or API responses.
10. End-to-end integration proves that the Controller cannot apply a Plan
    unless the independent Evidence verifier succeeds.

## 7. Implementation sequence

1. Approve resolver topology, workload identity and trust boundary.
2. Implement the isolated signer service and key-custody adapter.
3. Implement authenticated trust-store distribution and anti-rollback state.
4. Add protocol-level signer tests and verifier interoperability tests.
5. Integrate verifier into the Controller's trusted pre-apply path.
6. Only then design/enable Plan v2 policy compilation and nftables mutation.

Until those gates pass, schema-v2 Evidence generation remains a development
contract and must not be represented as production-ready.
