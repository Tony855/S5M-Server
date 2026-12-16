# DNS Runtime Plan v2 — design contract

Status: partially implemented contract; not an accepted end-to-end runtime format.

The Python `scripts/host-egress/plan.py` validator and `generate_plan.py` generator now accept schema v1 and v2, and v2 carries a typed `dns_upstreams` collection with signed hostname-evidence binding. This is a producer-side milestone only. The Go Mihomo extractor still emits the legacy `MihomoEgressCandidate` inventory and does not preserve DNS endpoint role, protocol, routing intent or proxy-group identity. The Controller does not yet consume the v2 DNS collection, and nftables compilation, host attestation and Agent readiness are not wired to it. Do not treat a generated v2 document as enforced runtime policy or readiness proof.

## Why a version is required

The current Go inventory labels some DNS candidates by broad purpose (for example routed upstream, direct upstream and bootstrap DoT), but its serialized candidate type does not carry the v2 role/protocol/routing-intent/proxy-group contract. The Python v2 plan now has a separate `dns_upstreams` collection, while v1 retains only `controller`, `bootstrap`, `proxy_endpoints` and `data_sources`. Folding DNS endpoints into proxy endpoints loses the distinction between DNS application traffic and a proxy node's outer transport. A port-only firewall rule also cannot prove that a DNS request used the intended proxy path.

## Required v2 top-level model

Keep the existing generation, expiry and configuration binding fields. Add a required `dns_upstreams` collection. Every entry must be typed and carry:

- stable source path from the normalized Mihomo config;
- role: `bootstrap`, `routed-upstream`, or `direct-upstream`;
- protocol: `udp`, `tcp`, `dot`, `doh`, `doq`, or `doh3`;
- canonical host and port; hostname entries must be resolved only by the signed evidence flow;
- routing intent: `rules`, `proxy`, or `direct`;
- optional proxy-group reference when routing intent is `proxy`;
- resolved IPv4/IPv6 addresses and bounded TTL only after evidence verification.

Do not infer a destination IP from a proxy group name, an interface binding, a hostname, or a URL fragment. Do not silently convert an unknown transport to TCP.

## Semantics that must remain distinct

| Mihomo configuration intent | Plan meaning | Firewall consequence |
|---|---|---|
| `nameserver` / `fallback` with `#RULES` | routed-upstream, routing=`rules` | Must follow the actual Mihomo rule path; never create a direct DNS allowlist entry |
| `#proxy` or a named proxy group | routed-upstream, routing=`proxy`, preserve group identity | Allow only the outer proxy endpoint separately; do not allow the DNS resolver destination directly |
| `direct-nameserver` | direct-upstream, routing=`direct` | Explicit direct exception only after signed hostname resolution and policy approval |
| `default-nameserver` / `proxy-server-nameserver` | bootstrap, protocol preserved | Narrow literal/resolved bootstrap exception; disclose that resolver sees bootstrap metadata |
| `dns.enable: false` | explicit system-resolver mode / unresolved path | Must not become an empty successful plan or implicit allow; readiness remains false unless separately constrained |

The official `#h3=true` marker must produce protocol `doh3` (QUIC/UDP semantics), not generic HTTPS/TCP. DoQ remains distinct from DoT. A URL scheme alone does not prove the packet followed the intended proxy.

## Validation and fail-closed rules

1. Reject unknown schema versions, fields, roles, protocols, routing intents and proxy-group references.
2. Schema v2 currently has no explicit direct-DNS authorization object. Therefore reject every `direct-upstream` endpoint (hostname or literal IP), even when it declares `routing_intent=direct`. The separately typed `bootstrap` role remains the only narrow direct exception. Do not re-enable direct-nameserver until a versioned authorization contract binds the exact source path, host, port, protocol, policy identity and active config generation, and the trusted Controller verifies it before enforcement.
3. Reject `rules` and `proxy` entries that are translated into direct destination allowlist rules.
4. Reject hostname endpoints without fresh signed evidence bound to config SHA, generation, expiry and source path.
5. Reject stale, duplicate, special-purpose, malformed or family-mismatched resolved addresses.
6. Preserve IPv4 and IPv6 as independent address-family evidence; an IPv4 answer cannot authorize IPv6 egress or vice versa.
7. Reject ambiguous `system`, DHCP and interface aliases as exact remote endpoints; retain them as unresolved modes requiring explicit readiness policy.
8. Keep proxy-node outer transport endpoints separate from DNS resolver endpoints.
9. Do not globally block UDP/443: Hysteria/TUIC and DoQ/HTTP3 have different ownership and routing requirements. Policy must be endpoint- and intent-aware.
10. A syntactically valid plan is not proof that packets used the requested path. Readiness requires fresh host enforcement attestation and runtime probes.


## Direct DNS authorization status (2026-12-04)

The v2 validator now rejects all `direct-upstream` endpoints. Previously, the
presence of `routing_intent=direct` was accepted as if it were an authorization
grant. That was insufficient: a routing label describes intended behavior but
does not establish operator approval for bypassing the proxy path. Bootstrap
resolvers remain a distinct, explicitly typed exception and must not be
reclassified as ordinary direct upstreams.

Re-enabling direct-nameserver requires a new, versioned authorization contract
that binds the exact `source_path`, hostname or literal address, port, DNS
protocol, policy identity, active config digest and generation. The signed or
otherwise trusted authorization producer must be identified and integrated;
the Controller must verify the binding before any firewall policy is compiled.
Until those pieces exist, rejection is intentional and fail-closed. This is a
validator hardening step, not Controller enforcement or readiness proof.

## Cross-layer migration order

The v2 change is not complete until all stages agree on the same canonical object:

1. Go extractor emits typed DNS candidates, including role, protocol, routing intent and source path.
2. Server serialization preserves those fields without lossy conversion.
3. Python plan generator maps only explicit candidates; it does not resolve DNS itself.
4. Signed evidence binds resolution to config SHA, plan generation, source path, protocol, address family and expiry.
5. Plan validator rejects unknown/ambiguous semantics and verifies all cross-references.
6. nftables compiler consumes only explicitly authorized direct/bootstrap endpoints; routed DNS is enforced through the selected proxy path, not resolver-IP direct exceptions.
7. Host controller read-back and attestation bind the applied policy to container ID, network ID, start time, IPs, config SHA and plan generation.
8. Agent readiness consumes that attestation and fails closed on missing, stale or mismatched proof.

## Compatibility and rollout

- Keep schema v1 parsing unchanged while v2 is developed behind explicit tests.
- Do not silently upgrade v1 documents or infer missing v2 fields.
- During transition, v1 may continue to represent the existing narrow DNS-port guard, but it must not claim full DNS egress isolation.
- Do not install, deploy or publish images as part of schema migration.
- Remove v1 only after all producers and consumers have moved and CI covers both upgrade and rollback paths.

## Acceptance tests required before implementation is considered complete

- Golden Go-to-Python fixtures for UDP/TCP DNS, DoT, DoH, DoQ, DoH3, `#RULES`, named proxy group, direct-nameserver, bootstrap and system resolver.
- Negative tests proving routed DNS never becomes direct resolver-IP allowlist entries.
- IPv4 and IPv6 evidence expiry, replay, wrong-config-SHA and wrong-generation rejection.
- Proxy group rename/removal and proxy endpoint rotation.
- nftables compile and exact read-back tests for both address families.
- Readiness false for missing, stale, revoked or identity-mismatched attestation.
- Explicit tests proving Hysteria/TUIC UDP/443 is not broken by DNS policy.
- Isolated dual-stack packet capture before any claim of leak prevention.

## Current verification boundary

The Python v2 manifest-to-plan producer and validator are implemented and covered by CI tests, including signed evidence digest binding and rejection of fabricated evidence for literal-IP endpoints. The Go extractor-to-Python manifest contract, Controller v2 consumption, firewall policy compilation from typed DNS intent, signed runtime attestation, Agent readiness integration and packet-capture acceptance are not yet implemented end to end. No production configuration was changed. Real host, Docker and RouterOS acceptance remains deferred where no isolated environment is available.

## Mihomo DNS URL modifier compatibility boundary

The DNS extractor must preserve Mihomo's URL-fragment routing modifiers rather
than treating the fragment as an opaque URL option. Mihomo documents
`#RULES` as routing through the normal rules, and supports an existing proxy
or proxy-group name, `#DIRECT`, and interface selection. The `h3=true`
parameter forces HTTP/3 for an HTTPS DNS endpoint. These are distinct from the
DNS application protocol and from the proxy node's outer transport.

The current Go inventory parser recognizes `h3=true` (including the
fragment spelling) but deliberately rejects `#RULES`, `#DIRECT`, proxy/group
selection, and interface selection. Do not weaken that rejection or map these
modifiers to a guessed default. A typed extractor must:

- emit `routing_intent=rules` for explicit `#RULES`;
- emit `routing_intent=direct` for explicit `#DIRECT` and direct-nameserver
  semantics;
- emit `routing_intent=proxy` plus the exact existing proxy/group name for
  an explicit proxy selection;
- reject interface selection until the Plan schema has an explicit,
  validated interface field;
- keep DoH/HTTP3 (`h3=true`) distinct from DoQ (`quic://`) and DoT
  (`tls://`); both HTTP/3 and DoQ use QUIC/UDP but are different DNS
  application protocols;
- reject unknown, duplicate, mixed, or ambiguous modifier combinations.

Policy map entries must use stable indexed source paths such as
`dns.nameserver-policy[0]`, not embed arbitrary domain keys in the path.
This keeps the Go-to-Python contract canonical while retaining the policy key
as separate metadata in a future schema extension. No modifier support is
considered complete until tests cover parsing, group existence, protocol
mapping, JSON serialization, and Python Plan v2 validation.

This section records the required compatibility boundary; it does not claim
that the typed extractor or runtime enforcement has been implemented.
