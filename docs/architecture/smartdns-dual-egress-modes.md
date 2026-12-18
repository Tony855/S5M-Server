# SmartDNS shared and per-client egress modes

Status: accepted implementation contract  
Scope: `Tony855/S5M-Server` Master + Agent  
Compatibility baseline: shared-mode behavior from PR #365

## Product contract

SmartDNS exposes two explicit, mutually exclusive runtime modes per Agent node:

- `shared`: the existing shared resolver and shared IPv4/IPv6 DoT egress policy. This mode remains behaviorally unchanged.
- `per_client`: a new isolated resolver policy in which each client CIDR follows its own selected IPv4 and IPv6 proxy outbounds.

Both modes remain supported and selectable. Saving or upgrading configuration must never silently migrate a legacy/shared node to `per_client`. A node runs one mode at a time because both modes own the same SmartDNS process, resolver ports, config transaction and service lifecycle. A mixed per-client/shared policy within one node is explicitly out of scope for these two modes.

## Shared-mode non-regression boundary

The shared implementation remains the PR #365 path:

- `smartDNSFamilyRouteRules` and `applySmartDNSSharedFallback` continue to own shared-mode Mihomo routing.
- Shared IPv4 and IPv6 proxy names remain independently configured.
- Missing shared family egress remains fail-closed.
- Shared settings, UI behavior, status semantics, and legacy empty-config behavior are not reinterpreted as per-client configuration.
- Per-client generation and validation must branch on the explicit `mode` and must not rewrite shared-mode output.

## Per-client data contract

Each client route contains:

- canonical `client_cidr`;
- required `ipv4_proxy_name`;
- required `ipv6_proxy_name`;
- optional legacy `proxy_name`, accepted only as a compatibility shorthand when a family-specific value is absent;
- optional `ipv4_listen_port` and `ipv6_listen_port`, independently assigned and globally unique across managed listeners;
- optional legacy `listen_port`, retained as the IPv4 listener preference only when `ipv4_listen_port` is absent. IPv6 is allocated independently; no assumption is made that adjacent ports are free or that legacy single-listener assignments can migrate as consecutive pairs.

All explicit family ports must be unprivileged, valid, unique, and outside reserved service ports. A zero/omitted family port requests deterministic auto-allocation. Family-specific proxy and port values take precedence over legacy shorthand. If the two family-specific proxy nodes differ, the legacy proxy shorthand is empty in normalized output.

## Per-client runtime topology

For every client CIDR, provision exactly two independently pinned loopback-only Mihomo SOCKS listeners:

- family `ipv4`: `s5m-smartdns-v4-{port}`, pinned to that client's IPv4 proxy;
- family `ipv6`: `s5m-smartdns-v6-{port}`, pinned to that client's IPv6 proxy.

Both family upstream sets belong to one SmartDNS client group selected by `group-match -client-ip {CIDR}`. IPv4-literal DoT endpoints use only the IPv4 listener; IPv6-literal DoT endpoints use only the IPv6 listener. No upstream may use the other family's listener, a shared group, or DIRECT as fallback.

The SmartDNS client group identity is stable for the CIDR and is shared by its two family mappings. The mapping contract, not independently inferred port arithmetic, is authoritative for Master, SmartDNS generation, Mihomo generation and Agent validation.

## Ingress contract v2

The per-client Master-to-Agent mapping contract is versioned independently from host ingress attestation/readiness contracts. Version 2 adds a required `family` value (`ipv4` or `ipv6`) and a stable `group_name` to every mapping.

For every attested CIDR, contract-bound publication requires exactly one IPv4 mapping and exactly one IPv6 mapping. The pair must have:

- the same canonical client CIDR and group name;
- distinct listener names and ports;
- the expected family-specific listener name prefix;
- loopback listener address only;
- the family-specific proxy name and port;
- no duplicate CIDR+family, listener name, or port.

Agent must validate exact equality among the contract, SmartDNS proxy-server declarations, SmartDNS upstream family literals and group bindings, and Mihomo listeners/outbounds. Contract v1 is not accepted for newly published per-client runtime configs. Shared-mode configs do not require this per-client contract.

Host ingress attestation version and semantics are not implicitly changed by this per-client mapping version bump.

## Health, recovery and fail-closed behavior

Health identity is the tuple `(client_cidr, family, proxy_name, listener_name, upstream_endpoint)`. A failure affects only that tuple. It must not poison the other family or another client.

A family is usable only after the configured listener is verified and a real family-correct DoT probe succeeds through that listener. Mihomo node availability or a generic proxy delay response alone is not proof of DoT reachability.

A failed family is rejected without cross-family, cross-client, shared-group or DIRECT fallback. Recovery re-probes and re-enables only the failed tuple; it must not require restarting the whole SmartDNS service when a targeted recovery is possible.

## Required integration tests

1. Two clients pinned to different IPv4 and IPv6 proxy nodes; verify all four egress paths.
2. Client A IPv4 failure leaves A IPv6 and both B families healthy.
3. Client B IPv6 failure leaves B IPv4 and both A families healthy.
4. Both families failed for one client remain fail-closed without affecting another client.
5. Restoring one proxy restores only its client/family tuple.
6. Contract rejects missing, duplicate, swapped-family, cross-client, wrong-port, wrong-proxy and wildcard-listener mappings.
7. Shared-mode golden tests prove PR #365 output and legacy behavior are unchanged.

## Delivery sequence

1. Freeze shared-mode non-regression tests and implement per-client family mapping/port allocation.
2. Upgrade the per-client ingress mapping contract to v2 across Master, WebSocket delivery and Agent.
3. Generate two pinned listeners and family-correct DoT upstreams.
4. Add per-client/family telemetry and independent recovery.
5. Add real SmartDNS + Mihomo combination tests, run CI, and merge dependency-ordered PRs only after required checks pass.

No production host deployment is part of this work without separate explicit authorization.
