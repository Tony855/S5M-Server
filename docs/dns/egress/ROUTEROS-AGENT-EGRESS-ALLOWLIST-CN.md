# RouterOS Agent IPv4/IPv6 egress allowlist — implementation contract

Status: **phase 1 contract; enforcement is not yet implemented**.

This design is specific to the RouterOS-native Agent deployment. It does not
reuse Linux nftables or grant the Agent container RouterOS management access.
The RouterOS device itself owns and applies the policy.

## 1. Scope and security boundary

The enforcement interface is the dedicated `veth-s5m-agent` created by
`scripts/routeros/s5m-agent-routeros-install.rsc`. Rules MUST match that
interface, not the WAN, LAN, bridge, or a source address alone.

The policy MUST independently cover IPv4 and IPv6. A missing or invalid
policy for either enabled family MUST NOT imply allow-all. If RouterOS cannot
prove that IPv6 forwarding is covered, the Agent VETH's IPv6 forwarding must
remain blocked rather than bypassing the IPv4 policy.

The Agent container MUST NOT receive RouterOS API credentials, SSH credentials,
or firewall-management capabilities. No Agent-side firewall mutation is
permitted.

## 2. Typed endpoint policy

The policy producer must provide exact literal endpoint addresses and typed
transport scope. Each endpoint record is bound to:

- purpose: `controller`, `proxy`, `data-source`, or `bootstrap-dot`;
- address family and canonical single IP (no hostname, wildcard or broad CIDR);
- transport (`tcp` or `udp`) and exact destination port;
- policy generation, expiry, active Mihomo configuration digest and source
  provenance;
- whether the endpoint is a direct bootstrap exception or an outer proxy /
  control-plane transport endpoint.

Only `bootstrap-dot` may authorize a direct DNS bootstrap socket, and only
for its exact resolver IP and TCP/853 tuple. Routed DNS resolver addresses
MUST NOT be converted into direct allowlist entries. A proxy endpoint's
outer transport is authorized independently from the DNS resolver it serves.

The producer must reject duplicate or conflicting tuples, private/special-use
addresses, empty endpoint sets, unknown purpose/transport, invalid ports,
expired policy, stale generations and mismatched configuration digests.

## 3. RouterOS enforcement semantics

The RouterOS adapter must install a dedicated, clearly owned rule set for
IPv4 `/ip firewall filter` and IPv6 `/ipv6 firewall filter`:

1. Match packets entering the forward path from the exact Agent VETH.
2. Permit only established/related return traffic where required by the
   RouterOS connection-tracking model; this must not create a new-flow bypass.
3. Permit new outbound flows only for exact destination IP + protocol + port
   tuples in the validated policy.
4. Drop every other new outbound packet from the Agent VETH.
5. Keep the existing LAN-to-Agent management DNAT path separate; do not
   broaden management ingress or expose Mihomo API/proxy ports.
6. Do not change unrelated firewall rules, NAT, routes, bridges, interface
   lists, or user-owned address lists.

The adapter must use uniquely owned comments and read back every created rule.
It must never use blanket `remove [find]`, flush a firewall table, or identify
ownership by a mutable display name alone.

## 4. Safe update and rollback

A candidate policy is validated completely before firewall mutation. During
replacement, enforcement must never pass through an allow-all state. A safe
implementation may temporarily deny traffic while switching generations;
availability is secondary to fail-closed behavior.

The previous known-good generation remains available until the candidate
rules have been read back and matched. On any partial failure, restore only
the previous S5M-owned generation. If ownership, rule identity or read-back
cannot be proven, keep the VETH blocked and report manual recovery; do not
delete or reorder unrelated rules.

Generation rollback, replay, expired policy and missing policy all fail
closed. Policy refresh interruption must not disable the last valid guard.

## 5. Policy delivery and trust

The Agent is not the policy transport and does not hold RouterOS credentials.
A later integration stage must define how the RouterOS-local scheduler obtains
a policy from the trusted control plane. It must authenticate the transport,
bind the payload to the active Agent/config generation, validate expiry and
replay protection, and stage the candidate locally before applying it.

RouterOS script-language limitations must be explicitly tested. If the target
RouterOS release cannot verify the chosen signature format or certificate
chain, the design must use a separately verified delivery mechanism; it must
not silently downgrade to unauthenticated HTTP or trust an Agent-provided file.

Until that delivery and trust stage is complete, manually copying a policy
file is a controlled development/test input only, not production synchronization.

## 6. Required acceptance

### Static and deterministic CI

- Verify exact VETH scoping for both address families.
- Verify exact IP/protocol/port matching; no destination-only or port-only
  broad allow rules.
- Verify default drop for all other new VETH-originated traffic.
- Verify bootstrap DoT is the only direct DNS exception.
- Verify no routed resolver IP is authorized as direct egress.
- Verify missing/expired/invalid/empty policy fails closed.
- Verify update ordering cannot create an allow-all interval.
- Verify rollback touches only resources carrying the current S5M ownership
  marker and preserves pre-existing rules.
- Verify the Agent image/container receives no RouterOS credentials.

### RouterOS command-adapter and hardware tests

Static CI is not proof of RouterOS command semantics. Before enabling the
installer or scheduler integration, test on RouterOS 7.x:
- IPv4 and IPv6 packet forwarding from the Agent VETH;
- allowed and denied TCP/UDP destination-port tuples;
- connection tracking behavior after policy revocation;
- rule ordering with the existing management DNAT and established/related
  firewall policy;
- reboot, scheduler restart, VETH recreation, policy expiry and interrupted
  update;
- exact read-back and rollback on injected failures.

RB5009 real-device acceptance remains a separate gate. No RouterOS production
firewall is changed by this contract-only stage.

## 7. Delivery stages

1. **Contract and threat model** — this document.
2. RouterOS-local policy validator and dual-stack rule compiler, with an
   isolated command-adapter test harness.
3. Transactional apply/read-back/rollback of S5M-owned rules.
4. Authenticated policy delivery and scheduler reconciliation.
5. RouterOS 7.x and RB5009 packet-level acceptance.
6. Only after all gates: installer integration and capability/readiness
   reporting.

The existing Linux host-veth/nftables implementation remains independent and
unchanged throughout these stages.
