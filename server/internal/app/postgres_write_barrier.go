package app

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	migrationWriteBarrierOpen   = "open"
	migrationWriteBarrierFrozen = "frozen"
	migrationWriteBarrierMaintenance = "maintenance"
)

var (
	ErrMigrationWritesFrozen = errors.New("PostgreSQL business writes are frozen")
	ErrMigrationMaintenanceInProgress = errors.New("PostgreSQL maintenance operation is in progress")
	ErrMigrationMaintenanceNotActive = errors.New("PostgreSQL maintenance write requires an active maintenance lease")
	ErrMigrationWriteBarrierGenerationConflict = errors.New("PostgreSQL write barrier generation conflict")
	ErrMigrationWriteBarrierStateConflict = errors.New("PostgreSQL write barrier state conflict")
	ErrMigrationTargetWritesAlreadyEnabled = errors.New("target writes already enabled; source barrier cannot be reopened")
)

type MigrationWriteBarrier struct {
	State      string    `json:"state"`
	Generation int64     `json:"generation"`
	Reason     string    `json:"reason"`
	TargetWritesStarted bool `json:"target_writes_started"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// ReadMigrationWriteBarrier returns the durable barrier state. Any database
// error is returned to the caller; callers must treat an unknown state as closed.
func (db *postgresDB) ReadMigrationWriteBarrier(ctx context.Context) (MigrationWriteBarrier, error) {
	var barrier MigrationWriteBarrier
	err := db.QueryRowContext(ctx, `
		SELECT state, generation, reason, target_writes_started, updated_at
		FROM migration_write_barrier
		WHERE singleton = TRUE
	`).Scan(&barrier.State, &barrier.Generation, &barrier.Reason, &barrier.TargetWritesStarted, &barrier.UpdatedAt)
	if err != nil {
		return MigrationWriteBarrier{}, fmt.Errorf("read PostgreSQL migration write barrier: %w", err)
	}
	if barrier.Generation < 1 || (barrier.State != migrationWriteBarrierOpen && barrier.State != migrationWriteBarrierFrozen && barrier.State != migrationWriteBarrierMaintenance) {
		return MigrationWriteBarrier{}, fmt.Errorf("invalid PostgreSQL migration write barrier state")
	}
	return barrier, nil
}

// BeginBusinessWrite starts a business transaction and holds a shared row lock
// on the barrier until the returned transaction commits or rolls back. Freeze
// uses FOR UPDATE on the same row, so it cannot complete while an admitted
// writer remains active. This primitive must be adopted by every business
// write entry point before it can be considered a system-wide write barrier.
func (db *postgresDB) BeginBusinessWrite(ctx context.Context, opts *sql.TxOptions) (*postgresTx, int64, error) {
	tx, err := db.BeginTxx(ctx, opts)
	if err != nil {
		return nil, 0, fmt.Errorf("begin PostgreSQL business write transaction: %w", err)
	}
	var state string
	var generation int64
	err = tx.QueryRowContext(ctx, `
		SELECT state, generation
		FROM migration_write_barrier
		WHERE singleton = TRUE
		FOR SHARE
	`).Scan(&state, &generation)
	if err != nil {
		_ = tx.Rollback()
		return nil, 0, fmt.Errorf("acquire PostgreSQL write barrier shared lock: %w", err)
	}
	if generation < 1 || state != migrationWriteBarrierOpen {
		_ = tx.Rollback()
		switch state {
		case migrationWriteBarrierFrozen:
			return nil, generation, ErrMigrationWritesFrozen
		case migrationWriteBarrierMaintenance:
			return nil, generation, ErrMigrationMaintenanceInProgress
		default:
			return nil, generation, fmt.Errorf("invalid PostgreSQL migration write barrier state")
		}
	}
	return tx, generation, nil
}

// BeginMigrationMaintenanceWrite admits a narrowly scoped write transaction
// only while the durable maintenance lease is active. The shared row lock is
// held through commit, so EndMigrationMaintenance cannot reopen the database
// while restore-candidate security cleanup is still running.
func (db *postgresDB) BeginMigrationMaintenanceWrite(ctx context.Context, opts *sql.TxOptions) (*postgresTx, int64, error) {
	tx, err := db.BeginTxx(ctx, opts)
	if err != nil {
		return nil, 0, fmt.Errorf("begin PostgreSQL maintenance write transaction: %w", err)
	}
	var state string
	var generation int64
	if err := tx.QueryRowContext(ctx, `
		SELECT state, generation
		FROM migration_write_barrier
		WHERE singleton = TRUE
		FOR SHARE
	`).Scan(&state, &generation); err != nil {
		_ = tx.Rollback()
		return nil, 0, fmt.Errorf("acquire PostgreSQL maintenance lease: %w", err)
	}
	if generation < 1 || state != migrationWriteBarrierMaintenance {
		_ = tx.Rollback()
		switch state {
		case migrationWriteBarrierFrozen:
			return nil, generation, ErrMigrationWritesFrozen
		case migrationWriteBarrierOpen:
			return nil, generation, ErrMigrationMaintenanceNotActive
		default:
			return nil, generation, fmt.Errorf("invalid PostgreSQL maintenance barrier state")
		}
	}
	return tx, generation, nil
}

// FreezeMigrationWrites atomically changes open -> frozen and increments the
// generation. Its exclusive row lock waits for all admitted business writers
// holding FOR SHARE to finish. The expected generation prevents stale operators
// from freezing a newer migration epoch.
func (db *postgresDB) FreezeMigrationWrites(ctx context.Context, expectedGeneration int64, reason string) (int64, error) {
	return db.transitionMigrationWriteBarrier(ctx, expectedGeneration, migrationWriteBarrierOpen, migrationWriteBarrierFrozen, reason)
}

// MarkMigrationTargetWritesEnabled permanently records that the target has
// been authorized to accept writes. This is a one-way transition: once set,
// ReopenMigrationWrites must refuse to reopen the source, preventing an unsafe
// split-brain rollback after target-side mutations begin.
func (db *postgresDB) MarkMigrationTargetWritesEnabled(ctx context.Context, expectedGeneration int64, reason string) (int64, error) {
	reason = strings.TrimSpace(reason)
	if expectedGeneration < 1 {
		return 0, fmt.Errorf("expected write barrier generation must be positive")
	}
	if reason == "" || len(reason) > 512 {
		return 0, fmt.Errorf("write barrier reason must contain 1 to 512 bytes")
	}
	tx, err := db.BeginTxx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin target-write authorization: %w", err)
	}
	defer tx.Rollback()
	var state string
	var generation int64
	var targetWritesStarted bool
	if err := tx.QueryRowContext(ctx, `
		SELECT state, generation, target_writes_started
		FROM migration_write_barrier
		WHERE singleton = TRUE
		FOR UPDATE
	`).Scan(&state, &generation, &targetWritesStarted); err != nil {
		return 0, fmt.Errorf("lock target-write authorization state: %w", err)
	}
	if generation != expectedGeneration {
		return generation, ErrMigrationWriteBarrierGenerationConflict
	}
	if state != migrationWriteBarrierFrozen {
		return generation, ErrMigrationWriteBarrierStateConflict
	}
	if targetWritesStarted {
		return generation, ErrMigrationTargetWritesAlreadyEnabled
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE migration_write_barrier
		SET target_writes_started = TRUE, generation = generation + 1,
		    reason = ?, updated_at = CURRENT_TIMESTAMP
		WHERE singleton = TRUE AND state = ? AND generation = ?
		  AND target_writes_started = FALSE
	`, reason, migrationWriteBarrierFrozen, expectedGeneration)
	if err != nil {
		return generation, fmt.Errorf("record target-write authorization: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return generation, fmt.Errorf("verify target-write authorization: %w", err)
	}
	if changed != 1 {
		return generation, ErrMigrationWriteBarrierGenerationConflict
	}
	if err := tx.Commit(); err != nil {
		return generation, fmt.Errorf("commit target-write authorization: %w", err)
	}
	return generation + 1, nil
}

// BeginMigrationMaintenance atomically moves an open source into maintenance
// mode. The exclusive row lock drains admitted business transactions, and the
// durable maintenance state prevents new writes while a restore is prepared.
func (db *postgresDB) BeginMigrationMaintenance(ctx context.Context, expectedGeneration int64, reason string) (int64, error) {
	return db.transitionMigrationWriteBarrier(ctx, expectedGeneration, migrationWriteBarrierOpen, migrationWriteBarrierMaintenance, reason)
}

// EndMigrationMaintenance reopens a maintenance database only after the
// maintenance operation has completed successfully.
func (db *postgresDB) EndMigrationMaintenance(ctx context.Context, expectedGeneration int64, reason string) (int64, error) {
	return db.transitionMigrationWriteBarrier(ctx, expectedGeneration, migrationWriteBarrierMaintenance, migrationWriteBarrierOpen, reason)
}

// ReopenMigrationWrites atomically changes frozen -> open. It is only suitable
// before a target has accepted writes; after target writes begin, recovery must
// use the separately designed reverse-sync/manual-recovery procedure.
func (db *postgresDB) ReopenMigrationWrites(ctx context.Context, expectedGeneration int64, reason string) (int64, error) {
	return db.transitionMigrationWriteBarrier(ctx, expectedGeneration, migrationWriteBarrierFrozen, migrationWriteBarrierOpen, reason)
}

func (db *postgresDB) transitionMigrationWriteBarrier(ctx context.Context, expectedGeneration int64, from, to, reason string) (int64, error) {
	reason = strings.TrimSpace(reason)
	if expectedGeneration < 1 {
		return 0, fmt.Errorf("expected write barrier generation must be positive")
	}
	if reason == "" || len(reason) > 512 {
		return 0, fmt.Errorf("write barrier reason must contain 1 to 512 bytes")
	}

	tx, err := db.BeginTxx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin PostgreSQL write barrier transition: %w", err)
	}
	defer tx.Rollback()

	var state string
	var generation int64
	var targetWritesStarted bool
	if err := tx.QueryRowContext(ctx, `
		SELECT state, generation, target_writes_started
		FROM migration_write_barrier
		WHERE singleton = TRUE
		FOR UPDATE
	`).Scan(&state, &generation, &targetWritesStarted); err != nil {
		return 0, fmt.Errorf("lock PostgreSQL write barrier state: %w", err)
	}
	if generation != expectedGeneration {
		return generation, ErrMigrationWriteBarrierGenerationConflict
	}
	if to == migrationWriteBarrierOpen && targetWritesStarted {
		return generation, ErrMigrationTargetWritesAlreadyEnabled
	}
	if state != from {
		return generation, ErrMigrationWriteBarrierStateConflict
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE migration_write_barrier
		SET state = ?, generation = generation + 1, reason = ?, updated_at = CURRENT_TIMESTAMP
		WHERE singleton = TRUE AND state = ? AND generation = ?
	`, to, reason, from, expectedGeneration)
	if err != nil {
		return generation, fmt.Errorf("update PostgreSQL write barrier state: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return generation, fmt.Errorf("verify PostgreSQL write barrier transition: %w", err)
	}
	if changed != 1 {
		return generation, ErrMigrationWriteBarrierGenerationConflict
	}
	if err := tx.Commit(); err != nil {
		return generation, fmt.Errorf("commit PostgreSQL write barrier transition: %w", err)
	}
	return generation + 1, nil
}

 
// ExecBusiness runs one autocommit-style business mutation inside a barrier
// protected transaction. It is the required path for Store writes that do not
// already compose multiple mutations in an explicit transaction.
func (db *postgresDB) ExecBusiness(ctx context.Context, query string, args ...any) (sql.Result, error) {
	tx, _, err := db.BeginBusinessWrite(ctx, nil)
	if err != nil {
		return nil, err
	}
	result, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit PostgreSQL business write: %w", err)
	}
	return result, nil
}
