# Agent Policy Identity, Authorization, and Apply Contract

This contract describes the cross-project identity and Apply boundary between the independent S5M-Master project and the Agent runtime maintained in the `Tony855/S5M-Server` repository. The projects
must implement the same identity and wire semantics before either side is merged.

## 1. One stable Agent identity

- Every registered Agent instance has one immutable internal `agent_id`.
- `machine_code` remains a unique compatibility/display key; it is not the
  relational identity for new policy, authorization, snapshot, or ACK records.
- Registration authenticates and resolves the Agent to exactly one `agent_id`.
- Every policy draft, validation result, immutable snapshot, apply request, and
  ACK is scoped to that same `agent_id`.

## 2. Proxy ownership is a single-device binding

- Every proxy row is owned by at most one node device through
  `proxies.machine_code`.
- A node device may own multiple proxy rows.
- An empty `machine_code` means staged/unbound. Staged proxies are visible to
  administrators but are excluded from every device's Mihomo and SmartDNS
  candidate set.
- A bound proxy is available only to the device whose machine code is stored
  on that row.
- There is no proxy-to-device many-to-many relation, proxy-level grant/revoke
  model, association version, or cross-device broadcast.
- The retired `__GLOBAL__` marker is migrated to the empty unbound state. The
  migration preserves the proxy row and every other field; it never copies or
  automatically binds a proxy.
- If multiple devices need the same upstream endpoint, create independent
  proxy rows and bind each row to its own device.

Ownership controls the candidate resource set. It does not mutate the
currently active policy or silently rewrite an Agent's stored YAML. A binding
change marks the affected device policy for administrator review.

## 3. Policy editor inherits the selected device

After an administrator selects a node device, the editor loads that device's
identity, image capabilities, current lifecycle state, bound proxies, policy
draft, and current generation. The proxy selector is populated only from that
device's bound proxy rows. Unbound and other-device proxy IDs are not eligible.

The selected `agent_id` is carried server-side through save and validation;
client-supplied machine codes are never trusted as authorization proof.

## 4. Apply inherits the policy owner

- A normal Apply targets the Agent that owns the validated policy snapshot.
- The UI must not ask the administrator to select that same target again.
- Explicit batch Apply may add other target Agents, but each target must undergo
  independent authorization, capability, and policy validation.
- Never copy Agent A's final YAML/snapshot/generation directly to Agent B.
  Generate a target-specific immutable snapshot for every Agent.

## 5. Immutable snapshot and idempotent Apply

Each target-specific apply record binds:
- `agent_id`
- monotonically increasing `generation`
- unique `request_id` (idempotency key)
- canonical policy SHA-256
- optional SmartDNS companion SHA-256
- image capability and schema version

The Master persists desired, applied, active, acknowledged, and failure state
separately. A database write or successful WebSocket send is not an Apply ACK.

## 6. ACK semantics

- `applied`: the Agent has validated and transactionally committed the exact
  generation and digest, and required runtime probes have passed.
- `activated`: the Agent has activated the Managed policy and its safety /
  fail-closed probes have passed.
- The Agent ACK must match the authenticated Agent identity, request ID,
  generation, policy digest, and companion digest.
- Wrong-Agent, stale-generation, wrong-digest, unknown-request, and conflicting
  duplicate ACKs are rejected. Identical duplicate ACKs are idempotent.
- Applied and Activated are distinct persisted transitions. Neither side may
  infer Activated from Applied.

## 7. Required verification before merge

- Migration tests for fresh PostgreSQL and upgrades with legacy proxy ownership.
- Authorization matrix tests (one-to-many, many-to-one, revoked and disabled).
- Policy editor/API tests proving the selected Agent identity is inherited.
- Apply tests proving default target inheritance and per-target batch snapshots.
- Protocol tests for identity mismatch, generation replay/downgrade, request
  replay, hash mismatch, duplicate/conflicting ACK, reconnect and timeout.
- SmartDNS, No-SmartDNS, RouterOS capability compatibility tests.
- Both repositories' CI must pass on the final PR heads. No image publication or
  deployment is part of this change until the complete acceptance matrix passes.
