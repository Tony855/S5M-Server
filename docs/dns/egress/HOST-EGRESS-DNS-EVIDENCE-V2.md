# Signed DNS Evidence v2 — endpoint identity contract

Status: verifier and generator support implemented; production signing producer and key lifecycle are not yet integrated.

## Purpose

Evidence schema v1 binds a signed DNS answer to resolver identity, qname/qtype, active configuration SHA, generation and expiry. It does not bind that answer to the exact DNS configuration field or transport endpoint. Consequently, a valid signed answer could be replayed under a different Plan v2 DNS source path or endpoint port/protocol.

Evidence schema v2 adds these signed fields:

- `source_path`: exact normalized DNS configuration path (for example `dns.nameserver[0]`);
- `port`: exact DNS endpoint port;
- `protocol`: DNS application protocol (`udp`, `tcp`, `dot`, `doh`, `doq`, or `doh3`);
- `endpoint_role`: `bootstrap`, `routed-upstream`, or `direct-upstream`.

The existing signed qname is the endpoint hostname. The existing qtype and answer family bind A/AAAA data; config SHA, generation, observed/expiry timestamps and TTL remain mandatory.

## Verification behavior

- `evidence.py` accepts legacy v1 for generic controller/proxy/data-source hostname evidence.
- A Plan v2 DNS upstream requires evidence schema v2 and exact equality for source path, port, protocol and role.
- Both `generate_plan.py` and `verify_plan_evidence.py` supply those expected values to signature verification.
- A v1 document cannot authorize a Plan v2 DNS upstream.
- Changing a DNS source path, port, protocol or role after signing invalidates the binding.
- Literal-IP DNS endpoints remain evidence-free and are pinned exactly by Plan validation.

## Production blocker

No production signing producer for this endpoint-bound format has been found in this repository. The verifier and generator contract is implemented, and automated tests generate ephemeral Ed25519 keys to exercise the signed format. A trusted resolver/control-plane producer, protected signing-key lifecycle, rotation/revocation and deployment path are still required.

Do not fabricate or locally re-sign resolver answers. Until the trusted signer exists, endpoint-bound Plan v2 DNS evidence is a testable contract, not an operational production flow.

## Security boundary

This binding prevents evidence replay across different DNS endpoint identities. It does not prove that DNS packets follow the requested proxy route, does not enforce nftables policy, and is not a runtime readiness attestation. Controller v2 consumption and host enforcement remain separate work.
