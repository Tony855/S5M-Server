# PostgreSQL Maintenance and Restore Isolation Contract (2026-12-10)

## Purpose

Database capture and restore are privileged maintenance workflows, not ordinary application business writes. They must not be treated as covered merely because Store-level business transactions acquire a future write-barrier lock.

## Observed restore operations

The server PostgreSQL restore implementation in `server/internal/app/postgres_backup.go` performs database-level operations including:

- creating a temporary candidate database;
- dropping a temporary candidate during cleanup;
- disabling new connections to the current target database;
- checking remaining sessions;
- renaming the current target database to a backup name;
- renaming the candidate database into the target name.

These operations affect database lifecycle and connection topology. A row-level application barrier cannot, by itself, serialize or authorize them.

## Required maintenance isolation contract

A production restore or final-sync operation must require all of the following:

1. An explicit maintenance authorization/lease recorded outside the database being replaced, so restoring an older snapshot cannot erase the authorization state.
2. All application instances, workers, schedulers, queue consumers, Agent callbacks, and browser-forwarded mutations stopped or placed in a proven maintenance-deny state.
3. A connection drain with evidence that no application sessions, active transactions, prepared transactions, or background jobs can continue writing.
4. A dedicated maintenance connection/role with only the privileges needed for the selected restore operation.
5. Candidate database restore and validation completed before target rename/swap.
6. A verified backup of the current target and a tested failure path for each operation boundary.
7. A durable state machine that distinguishes pre-swap failure, swap-in-progress, post-swap validation, and manual recovery.
8. The application must remain unavailable for writes until target identity, schema, roles, permissions, extensions, and business invariants are verified.
9. Exactly one writer may be enabled after cutover authorization; any post-cutover rollback requires reverse synchronization or manual recovery.

## Failure handling requirements

- Failure to acquire the maintenance lease must stop before destructive operations.
- Failure to prove connection drain must stop before disabling/renaming the target.
- Failure during candidate restore must preserve the original target and clean only the isolated candidate.
- Failure after the original database has been renamed must not blindly reopen the old database if the candidate may have accepted writes.
- If the state of either database or the writer epoch is uncertain, enter `manual_recovery`; do not guess which database is authoritative.
- Cleanup errors must be surfaced and retained as evidence, not silently ignored.

## Relationship to the application write barrier

The future application barrier protects normal transactions by requiring every business write to acquire a shared lock on a persistent barrier row and hold it through commit. Freeze acquires the exclusive lock and prevents new business transactions.

Maintenance restore is a separate control-plane path. It needs an exclusive maintenance lease and process/session isolation, because it may replace the database containing the barrier row itself. The barrier row cannot be the sole source of truth for authorizing a restore that replaces that same database.

## Validation still required

- Add fault injection before/after every CREATE, DROP, ALTER, RENAME, and validation step.
- Test active sessions, prepared transactions, long-running transactions, worker restarts, and process crashes.
- Prove recovery state survives replacement of the candidate database.
- Test both Native-to-Compose and Compose-to-Native restore paths with PostgreSQL 17.
- Keep production migration disabled until the above evidence exists.

## Explicit non-claims

This document does not implement maintenance lease enforcement, service shutdown/drain, final WAL/LSN sync, database swap recovery, or production cutover.
