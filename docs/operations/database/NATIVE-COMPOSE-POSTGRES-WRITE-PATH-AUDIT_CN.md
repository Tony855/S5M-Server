# PostgreSQL Write-Path Coverage Audit (2026-12-10)

## Scope and confidence

This is a source-level first-pass audit of the PostgreSQL access boundary after the callsite inventories in PRs #83 and #84. It is not proof that all writes are intercepted, and it does not authorize Native-to-Compose cutover. The reviewed source set includes the app DB wrapper, Store, template handlers, HTTP handlers, Agent WebSocket implementation, router, PostgreSQL restore implementation, server entrypoint, and migration capture/restore/ledger/target-validation scripts.

## Confirmed application write surfaces

| Surface | Observed path | Risk / required treatment |
|---|---|---|
| Store methods | `server/internal/app/store.go` | Many direct `s.db.Exec`, `s.db.QueryRow(... INSERT ... RETURNING)`, and transaction writes. These are business writes and must enter the same barrier-protected transaction boundary. |
| Template lifecycle | `server/internal/app/template.go` | Uses `a.store.db.Beginx()` and transaction Exec for template versioning, node config updates, bindings, and retained history snapshots. It bypasses a future wrapper unless the transaction acquisition itself is guarded. |
| HTTP handler direct write | `server/internal/app/handlers.go` | Direct `a.store.db.Exec` updates `node_template_bindings` in the independent-config path. This must be routed through a guarded Store operation or guarded transaction. |
| DB wrapper | `server/internal/app/postgres_db.go` | Exposes Exec/Query/QueryRow/Prepare and Begin/BeginTx wrappers; transaction wrapper exposes raw statement methods. The current wrappers do not enforce a persistent write barrier. |
| Restore/maintenance | `server/internal/app/postgres_backup.go` | Performs database-level CREATE/DROP/ALTER/RENAME operations, including disabling connections and renaming target/temp databases. This is an exclusive maintenance workflow, not an ordinary business write; it needs an explicit maintenance lease, application isolation, drain proof, and recovery protocol. |
| Agent WebSocket | `server/internal/app/agent_websocket.go` | WebSocket command/ack and Agent event paths are part of the distributed write surface. The first pass did not establish a complete per-handler SQL map; they must be traced through Store calls and queue/ack state transitions before barrier coverage can be claimed. |

## Read/query observations

- `template.go` contains direct database reads for template versions and node bindings, plus transactions for template mutations.
- `store.go` contains SELECT reads as well as INSERT/UPDATE/DELETE statements executed through Exec, QueryRow, and transactions.
- The first-pass scan did not identify a confirmed DML statement passed to Query/QueryContext in the reviewed snippets. This is not a global negative finding: dynamic SQL, CTEs, generated statements, and other packages/scripts still require a dedicated scan.
- `postgres_db.go` deliberately exposes Query/QueryRow/Prepare and raw transaction methods; method-level counts alone cannot establish whether a given SQL string is read-only.

## Migration and installer scripts

The migration capture, restore, transaction-ledger, and target-runtime-validation scripts are separate control-plane/maintenance surfaces. They do not become safe merely because application Exec calls are guarded.

- PostgreSQL capture must remain a read-only backup operation with protected artifacts.
- Restore is destructive at database lifecycle level and must require explicit maintenance isolation and a proven recovery path.
- The transaction ledger records workflow metadata; it is not a server-enforced write barrier.
- Target runtime validation checks readiness/port/health but does not prove single-writer ownership or final-sync correctness.

## Required implementation sequence

1. Build a repository-wide SQL callsite map that includes Query, QueryRow, prepared statements, dynamic SQL, embedded migrations, shell/Python utilities, and every Agent HTTP/WebSocket path.
2. Replace direct business DB handles with a single guarded transaction API. The guard must acquire a shared lock on a persisted barrier generation/state before the first business write and hold it through commit.
3. Freeze by acquiring the exclusive barrier lock, waiting for in-flight guarded transactions to finish, advancing the generation/state, and rejecting new writes fail-closed.
4. Cover every app instance, worker, scheduler, queue consumer, Agent callback, HTTP handler, and WebSocket-forwarded mutation. Unknown DB/barrier state must reject writes.
5. Keep restore/capture as separate maintenance-only operations with process isolation, connection drain, explicit lease, and fault-tested rollback.
6. Prove drain and final synchronization (WAL/LSN boundary, replication lag, table/business invariants, sequences, constraints, indexes, roles, ACLs, extensions and locale).
7. Enforce exactly one writer after cutover; after target writes begin, rollback requires reverse synchronization or manual recovery.
8. Add fault-injected Native-to-Compose and Compose-to-Native E2E coverage before any production migration.

## Explicit non-claims

- No runtime write barrier is implemented by this audit.
- No active transaction/worker/queue drain is implemented.
- No final-sync or WAL/LSN proof is implemented.
- No single-writer cutover or reverse-sync protocol is implemented.
- Passing the static inventory tests does not authorize production migration.
