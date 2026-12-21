# Controller-managed Bootstrap DNS delivery

> Draft implementation contract. This document tracks the bounded DNS work in this PR; it does not claim that runtime support is implemented.

## Goal

Use one Master-managed Bootstrap DNS configuration as the source of truth for Agent control-plane name resolution and SmartDNS bootstrap resolution, without making the first Master connection depend on configuration that can only be fetched from Master.

## Required behavior

1. First enrollment/connection uses the host or installation-provided resolver. This is the only resolver available before Master configuration has been fetched.
2. After a configuration is successfully validated and activated, persist its last-known-good Bootstrap DNS snapshot locally on the Agent.
3. On restart or temporary disconnection, use the locally persisted last-known-good snapshot. If none exists, fall back to the installation-provided resolver.
4. Bootstrap resolution is independent of Mihomo and SmartDNS. Ordinary overseas DoH traffic continues to follow the existing Mihomo proxy route.
5. Master delivery, Agent validation, activation acknowledgements, duplicate delivery/replay, and recovery must bind the same immutable configuration generation and digest.
6. A failed apply must restore the previous resolver snapshot and all other files participating in the existing joint transaction. A process restart during apply must recover deterministically.
7. The implementation must retain compatibility with existing journal/state versions and must fail closed on malformed or incomplete recovery data.

## Implementation slices

- [ ] Master setting contract, validation, snapshot generation, and WebSocket delivery.
- [ ] Agent Bootstrap resolver implementation and lifecycle/LKG persistence.
- [ ] Joint transaction journal, rollback, restart recovery, and legacy journal compatibility.
- [ ] SmartDNS bootstrap configuration and synchronized Master/Agent validators.
- [ ] Route-scope regression tests: Bootstrap direct path only; ordinary overseas DoH remains proxied.
- [ ] IPv4/IPv6, reconnect, no-SmartDNS image, and RouterOS compatibility tests.

## Acceptance criteria

- The first connection can resolve the Master without fetching Master-managed DNS first.
- Subsequent control-plane lookups use only the activated local LKG Bootstrap configuration (or the installation resolver when no LKG exists).
- No DNS request is silently routed through Mihomo as a bootstrap dependency.
- Master and Agent reject the same malformed configurations.
- Interrupted transactions restore the complete prior state; legacy recovery records remain readable.
- Tests prove that ordinary overseas DoH remains proxied and that Bootstrap direct routing is not a global IP bypass.

## Scope constraints

No new DNS management subsystem, no second Apply mechanism, no unrelated UI redesign, and no changes to production hosts. Existing configuration-generation, activation, acknowledgement, and rollback paths must be extended rather than duplicated.
