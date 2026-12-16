# Configuration Transaction Rollback Fault Matrix

Status: audit and test plan. This matrix is not evidence that every fault is already injected.

## Existing verified coverage to preserve

The current transaction and recovery suites already exercise candidate validation/reload failures, SmartDNS health failure, partial Controller Hash commit failure, recovery-record write failure, commit-marker failure, backup cleanup failure, serialization, restart recovery and typed rollback status. New tests must complement these cases rather than weaken or duplicate them.

## Additional fault-injection matrix

| Failure point | Required injected fault | Required invariant | Recovery evidence |
|---|---|---|---|
| Snapshot restore | Restore one managed config file fails | Transaction is not reported rolled back | Recovery journal retained with exact failed path |
| Managed CIDR restore | Atomic write/rename fails | Old CIDR state is not claimed restored | Journal retains previous and candidate hashes |
| Controller Hash restore | Restore fails after another component restored | Partial rollback is reported | Journal records per-component outcome |
| Directory durability | File rename succeeds, parent directory fsync fails | Commit/rollback durability remains unknown | Recovery record retained; retry is safe |
| Runtime restart after restore | Mihomo restart fails | Config files may be restored but service is not healthy | Readiness false; journal retained |
| Runtime health after restore | Process starts but health probe fails | No successful rollback status | Subsequent recovery retries health verification |
| Journal cleanup | Cleanup fails after successful recovery | Re-running recovery is idempotent | Stale record can be safely recognized and removed |
| Process interruption | Kill between each rollback phase | Restart recovery resumes without losing original snapshot | Deterministic phase marker and hash checks |
| Snapshot mismatch | Journal points to missing or mismatched backup | Never overwrite active config from untrusted/mismatched snapshot | Fail closed and retain journal |
| Concurrent recovery | Two recovery invocations race | Only one mutates state at a time | Shared lock and one monotonic transaction outcome |

## Test design requirements

1. Inject faults at filesystem boundaries through narrow interfaces; do not monkeypatch broad production behavior if a deterministic dependency seam can be used.
2. Assert the returned transaction state, journal contents, file hashes, controller hash, managed CIDR state and service readiness separately.
3. Assert recovery can be retried after transient failures without applying a partial candidate.
4. Assert an irrecoverable mismatch leaves the journal and backups intact for operator intervention.
5. Assert successful recovery removes temporary artifacts only after runtime health and durable state are verified.
6. Never change expected errors to success or remove existing assertions to make CI green.

## Suggested implementation order

1. Add a fake filesystem/atomic-writer seam for restore and directory-fsync faults.
2. Add managed CIDR restore and Controller Hash restore failures independently.
3. Add post-restore restart and health-probe failures.
4. Add process interruption at each journal phase and idempotent retry.
5. Add concurrency tests for timer/event-style overlapping recovery triggers.

## Acceptance boundary

CI can prove deterministic error handling and journal invariants against injected failures. It cannot prove power-loss durability, filesystem behavior on every production filesystem, or real process crash timing. Those remain environment acceptance items. No production transaction or configuration was modified by this matrix.
