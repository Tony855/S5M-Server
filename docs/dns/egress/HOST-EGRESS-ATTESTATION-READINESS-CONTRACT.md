# Host Egress Attestation and Agent Readiness Contract

Status: proposed contract. This document does not create or validate a runtime attestation.

## Security objective

The host egress guard must not be treated as ready merely because the Docker container is healthy, a systemd unit is active, or an nftables apply command returned success. Agent DNS readiness may become true only when a fresh host-generated attestation proves that the exact intended container identity is protected by the exact intended host policy.

## Trust boundaries

- Host controller: privileged authority that inspects Docker and owns the dedicated nftables table.
- Attestation writer: root-owned host component; must not accept attestation content from the Agent container.
- Agent verifier: unprivileged consumer that validates a read-only mounted proof.
- Readiness publisher: Agent/server path that exposes DNS egress readiness separately from process health.
- Docker event monitor and systemd timer: triggers only; neither is itself proof of enforcement.

## Required attestation claims

A future versioned attestation should bind at least:

- schema version and monotonically increasing generation;
- creation time, expiry time, and host boot identity;
- exact Docker container ID, configured container name, image digest, and container start timestamp;
- Docker network IDs and names, network mode, and exact IPv4/IPv6 addresses;
- normalized Mihomo config SHA-256 and DNS Runtime Plan generation;
- canonical egress policy SHA-256 and nftables table name;
- nftables read-back digest captured after apply, not merely the requested ruleset digest;
- controller version and policy version;
- reconciliation result and the event/timer health state at issuance.

Do not include secrets, tokens, private keys, or full environment variables.

## Issuance algorithm

1. Acquire the same root-owned, symlink-resistant lock used by apply/remove.
2. Invalidate or atomically revoke the previous readiness proof before any state-changing operation.
3. Inspect Docker and validate the exact configured container, network identity, running state, privileges, network mode and addresses.
4. Load and validate the root-owned desired policy and its config/plan bindings.
5. Compile and transactionally apply the owned nftables table.
6. Read the live table back from the kernel and canonicalize it; reject missing, extra, reordered-semantic or unexpected rules.
7. Re-inspect Docker while still holding the lock. If container ID, start time, network ID, or address changed, do not issue a proof; reconcile again.
8. Verify the timer and event monitor are installed and healthy enough for the declared freshness window. A disconnected event stream must be represented honestly; periodic reconciliation remains a fallback, not proof of event delivery.
9. Write the attestation atomically with restrictive ownership/mode and fsync the file and parent directory.
10. Release the lock. Agent readiness may consume only this completed proof.

Any failure leaves readiness false and must not preserve a previous proof as if it described the new state.

## Invalidation events

Invalidate readiness before or immediately upon detecting:

- container stop, start, die, destroy, rename, recreate or image replacement;
- network connect/disconnect, network removal or network identity change;
- container IP change, network mode or privilege change;
- Mihomo config SHA or DNS Plan generation change;
- policy/config file change;
- nftables apply, read-back or ownership failure;
- host reboot, controller restart, timer failure or proof expiry;
- Docker event stream disconnect, malformed event or missed reconciliation.

A periodic full reconcile must repair state and issue a new proof. It must not silently extend an old proof's expiry.

## Agent verification rules

- Open the proof without following symlinks; require regular file, expected owner, restrictive mode and read-only mount.
- Reject duplicate JSON keys, unknown fields, unsupported schema versions and invalid timestamps.
- Compare container identity/start time and host boot identity against independently available trusted runtime facts where possible.
- Compare config SHA and plan generation to the Agent's active configuration.
- Reject expired, future-dated, replayed, revoked, or generation-regressed proofs.
- Treat missing or malformed proof as not-ready; do not fall back to container health.
- Keep process health, DNS functional health, host-egress enforcement and overall readiness as distinct status dimensions.

## Concurrency and crash safety

All event, timer, installer, apply and remove paths must share one lock and one invalidation protocol. Atomic file replacement must use a temporary file in the same directory, fsync, rename and parent-directory fsync. A crash between policy apply and proof write must leave readiness false. A crash after proof invalidation but before policy apply must also leave readiness false.

## Negative tests required

- Missing, expired, future-dated, replayed and generation-regressed proof.
- Wrong container ID, start time, image digest, network ID, IP, boot ID, config SHA and Plan generation.
- Extra/missing nftables rule and read-back mismatch.
- Event disconnect, malformed event, timer inactive, Docker unavailable and host reboot.
- Container recreated with same IP but different ID.
- Network recreated with same name but different ID.
- Concurrent timer and event reconciliation; prove serialization and monotonic generations.
- Crash at each issuance step; readiness must remain false until a complete new proof is written.
- Symlink, FIFO, wrong owner/mode, duplicate JSON keys and unknown fields.

## Acceptance boundary

Unit tests can validate parsing, state transitions, canonicalization and failure behavior. They cannot prove Docker event delivery, kernel nftables behavior, host boot ordering, mount ownership or actual packet enforcement. Those require an isolated Linux host and packet capture. No zero-DNS-leak claim is justified by this contract alone.
