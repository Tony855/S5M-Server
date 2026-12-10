package app

import (
	"context"
	"database/sql"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestPostgresWriteBarrierWaitsForActiveWriterAndFailsClosed(t *testing.T) {
	adminURLRaw := os.Getenv("S5M_TEST_DATABASE_URL")
	appURLRaw := os.Getenv("S5M_TEST_APP_DATABASE_URL")
	if adminURLRaw == "" || appURLRaw == "" {
		t.Skip("PostgreSQL write barrier test requires S5M_TEST_DATABASE_URL and S5M_TEST_APP_DATABASE_URL")
	}

	appURL, err := url.Parse(appURLRaw)
	if err != nil || appURL.User == nil {
		t.Fatalf("invalid S5M_TEST_APP_DATABASE_URL: %v", err)
	}
	admin, err := sql.Open("pgx", adminURLRaw)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := admin.PingContext(ctx); err != nil {
		t.Fatal(err)
	}

	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatal(err)
	}
	databaseName := "s5m_write_barrier_" + hex.EncodeToString(suffix[:])
	quotedDatabase := pgx.Identifier{databaseName}.Sanitize()
	quotedOwner := pgx.Identifier{appURL.User.Username()}.Sanitize()
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+quotedDatabase+" OWNER "+quotedOwner); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cleanupCancel()
		_, _ = admin.ExecContext(cleanupCtx, "DROP DATABASE IF EXISTS "+quotedDatabase+" WITH (FORCE)")
	}()

	appURL.Path = "/" + databaseName
	store, err := OpenStore(appURL.String())
	if err != nil {
		t.Fatalf("open isolated PostgreSQL store: %v", err)
	}
	defer store.db.Close()

	initial, err := store.db.ReadMigrationWriteBarrier(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if initial.State != migrationWriteBarrierOpen || initial.Generation != 1 {
		t.Fatalf("initial barrier = %#v, want open generation 1", initial)
	}

	if _, err := store.db.ExecBusiness(ctx, `UPDATE settings SET value='' WHERE key='agent_token'`); err != nil {
		t.Fatalf("clear test Agent token before freeze: %v", err)
	}

	writer, generation, err := store.db.BeginBusinessWrite(ctx, nil)
	if err != nil {
		t.Fatalf("begin admitted writer: %v", err)
	}
	if generation != initial.Generation {
		t.Fatalf("writer generation = %d, want %d", generation, initial.Generation)
	}

	freezeDone := make(chan struct {
		generation int64
		err        error
	}, 1)
	go func() {
		next, freezeErr := store.db.FreezeMigrationWrites(ctx, generation, "integration test freeze")
		freezeDone <- struct {
			generation int64
			err        error
		}{generation: next, err: freezeErr}
	}()

	select {
	case result := <-freezeDone:
		t.Fatalf("freeze completed while a business writer still held FOR SHARE: %#v", result)
	case <-time.After(150 * time.Millisecond):
	}

	if err := writer.Commit(); err != nil {
		t.Fatalf("commit admitted writer: %v", err)
	}

	var frozen struct {
		generation int64
		err        error
	}
	select {
	case frozen = <-freezeDone:
	case <-ctx.Done():
		t.Fatalf("freeze did not finish after writer commit: %v", ctx.Err())
	}
	if frozen.err != nil {
		t.Fatalf("freeze migration writes: %v", frozen.err)
	}
	if frozen.generation != generation+1 {
		t.Fatalf("frozen generation = %d, want %d", frozen.generation, generation+1)
	}

	if _, _, err := store.db.BeginBusinessWrite(ctx, nil); !errors.Is(err, ErrMigrationWritesFrozen) {
		t.Fatalf("begin while frozen error = %v, want ErrMigrationWritesFrozen", err)
	}

	if err := store.initializeSettings(); err != nil {
		t.Fatalf("initializeSettings should not mutate while frozen: %v", err)
	}
	var frozenToken string
	if err := store.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key='agent_token'`).Scan(&frozenToken); err != nil {
		t.Fatal(err)
	}
	if frozenToken != "" {
		t.Fatalf("startup initialization changed security settings while frozen: %q", frozenToken)
	}
	if _, err := store.db.FreezeMigrationWrites(ctx, generation, "stale freeze"); !errors.Is(err, ErrMigrationWriteBarrierGenerationConflict) {
		t.Fatalf("stale freeze error = %v, want generation conflict", err)
	}

	if _, err := store.db.ExecBusiness(ctx, `INSERT INTO settings(key,value) VALUES('barrier-denied-write','must-not-exist')`); !errors.Is(err, ErrMigrationWritesFrozen) {
		t.Fatalf("ExecBusiness while frozen error = %v, want ErrMigrationWritesFrozen", err)
	}
	var deniedWrites int
	if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM settings WHERE key='barrier-denied-write'`).Scan(&deniedWrites); err != nil {
		t.Fatal(err)
	}
	if deniedWrites != 0 {
		t.Fatalf("frozen barrier allowed %d business writes", deniedWrites)
	}

	// Exercise the Store API surface while frozen, not only the low-level
	// transaction primitive. Each entry point must fail before issuing DML.
	storeWrites := []struct {
		name string
		run  func() error
	}{
		{"CreateSettingIfAbsent", func() error { _, err := store.CreateSettingIfAbsent("barrier-store-write", "x"); return err }},
		{"UpdateSettings", func() error { return store.UpdateSettings(map[string]string{"barrier-store-write": "x"}) }},
		{"CreateUser", func() error { return store.CreateUser("barrier-user", "hash", "admin") }},
		{"UpdatePassword", func() error { return store.UpdatePassword(1, "old", "new") }},
		{"CreateInstance", func() error { return store.CreateInstance(&Instance{Name: "barrier", MachineCode: "barrier-node", APIURL: "http://127.0.0.1"}) }},
		{"DeleteInstance", func() error { return store.DeleteInstance(1) }},
		{"SetMachineProxyMode", func() error { return store.SetMachineProxyMode("barrier-node", "rule") }},
		{"CreateProxy", func() error { return store.CreateProxy(&Proxy{Name: "barrier", Type: "socks5", Server: "127.0.0.1", Port: 1080, MachineCode: "barrier-node", Extra: map[string]any{}}) }},
		{"UpdateProxy", func() error { return store.UpdateProxy(&Proxy{ID: 1, Name: "barrier", Type: "socks5", Server: "127.0.0.1", Port: 1080, MachineCode: "barrier-node", Extra: map[string]any{}}) }},
		{"DeleteProxy", func() error { return store.DeleteProxy(1) }},
		{"DeleteProxies", func() error { return store.DeleteProxies([]int64{1}) }},
		{"BindProxiesToMachine", func() error { return store.BindProxiesToMachine([]int64{1}, "barrier-node") }},
		{"DeleteSettings", func() error { return store.DeleteSettings([]string{"barrier-store-write"}) }},
		{"DeleteAgentBinding", func() error { return store.DeleteAgentBinding("barrier-node") }},
		{"SaveNodeConfig", func() error { return store.SaveNodeConfig("barrier-node", "mode: rule") }},
		{"SaveNodeConfigIfEmpty", func() error { return store.SaveNodeConfigIfEmpty("barrier-node", "mode: rule") }},
		{"SaveNodeConfigs", func() error { return store.SaveNodeConfigs(map[string]string{"barrier-node": "mode: rule"}) }},
		{"SaveNodeConfigsIfUnchanged", func() error { return store.SaveNodeConfigsIfUnchanged(map[string]string{"barrier-node": "old"}, map[string]string{"barrier-node": "new"}) }},
		{"QueueAuthorizedAgentCommand", func() error { return store.QueueAuthorizedAgentCommand("barrier-node", `{"id":"blocked"}`) }},
		{"AckAgentCommandWithConfig", func() error { _, _, err := store.AckAgentCommandWithConfig("barrier-node", "blocked", "success", "", "", time.Now().Unix()); return err }},
	}
	for _, write := range storeWrites {
		t.Run("frozen/"+write.name, func(t *testing.T) {
			if err := write.run(); !errors.Is(err, ErrMigrationWritesFrozen) {
				t.Fatalf("%s error = %v, want ErrMigrationWritesFrozen", write.name, err)
			}
		})
	}

	reopenedGeneration, err := store.db.ReopenMigrationWrites(ctx, frozen.generation, "pre-cutover recovery")
	if err != nil {
		t.Fatalf("reopen before target writes: %v", err)
	}
	if reopenedGeneration != frozen.generation+1 {
		t.Fatalf("reopened generation = %d, want %d", reopenedGeneration, frozen.generation+1)
	}
	reopened, err := store.db.ReadMigrationWriteBarrier(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if reopened.State != migrationWriteBarrierOpen || reopened.Generation != reopenedGeneration {
		t.Fatalf("reopened barrier = %#v", reopened)
	}

	// A restore runs through the maintenance database, so prove the cluster-wide
	// advisory lease serializes it with freeze even across separate databases.
	maintenanceConn, err := admin.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := maintenanceConn.ExecContext(ctx, "SELECT pg_advisory_lock_shared($1)", migrationWriteBarrierAdvisoryLockID); err != nil {
		_ = maintenanceConn.Close()
		t.Fatalf("acquire simulated restore maintenance lease: %v", err)
	}
	freezeMaintenanceDone := make(chan error, 1)
	go func() {
		_, freezeErr := store.db.FreezeMigrationWrites(ctx, reopenedGeneration, "wait for restore maintenance lease")
		freezeMaintenanceDone <- freezeErr
	}()
	select {
	case err := <-freezeMaintenanceDone:
		_ = maintenanceConn.Close()
		t.Fatalf("freeze passed an active restore maintenance lease: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	var leaseReleased bool
	if err := maintenanceConn.QueryRowContext(ctx, "SELECT pg_advisory_unlock_shared($1)", migrationWriteBarrierAdvisoryLockID).Scan(&leaseReleased); err != nil {
		_ = maintenanceConn.Close()
		t.Fatalf("release simulated restore maintenance lease: %v", err)
	}
	if !leaseReleased {
		_ = maintenanceConn.Close()
		t.Fatal("simulated restore maintenance lease was not held")
	}
	if err := maintenanceConn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-freezeMaintenanceDone:
		if err != nil {
			t.Fatalf("freeze after maintenance lease release: %v", err)
		}
	case <-ctx.Done():
		t.Fatalf("freeze did not proceed after maintenance lease release: %v", ctx.Err())
	}
	maintenanceFrozen, err := store.db.ReadMigrationWriteBarrier(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if maintenanceFrozen.State != migrationWriteBarrierFrozen {
		t.Fatalf("barrier after maintenance lease drain = %#v", maintenanceFrozen)
	}
	reopenedGeneration, err = store.db.ReopenMigrationWrites(ctx, maintenanceFrozen.Generation, "reopen after maintenance lease test")
	if err != nil {
		t.Fatalf("reopen after maintenance lease test: %v", err)
	}

	// After target writes are authorized, the source must never be reopened.
	frozenAgain, err := store.db.FreezeMigrationWrites(ctx, reopenedGeneration, "second freeze before target")
	if err != nil {
		t.Fatalf("freeze before target authorization: %v", err)
	}
	targetGeneration, err := store.db.MarkMigrationTargetWritesEnabled(ctx, frozenAgain, "target accepted writes")
	if err != nil {
		t.Fatalf("mark target writes enabled: %v", err)
	}
	if _, err := store.db.ReopenMigrationWrites(ctx, targetGeneration, "unsafe source rollback"); !errors.Is(err, ErrMigrationTargetWritesAlreadyEnabled) {
		t.Fatalf("reopen after target writes error = %v, want ErrMigrationTargetWritesAlreadyEnabled", err)
	}
	finalState, err := store.db.ReadMigrationWriteBarrier(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if finalState.State != migrationWriteBarrierFrozen || !finalState.TargetWritesStarted || finalState.Generation != targetGeneration {
		t.Fatalf("source barrier after target authorization = %#v", finalState)
	}

	// Simulate a newly introduced schema version while the source is frozen.
	// Startup must refuse to apply it instead of mutating the source during cutover.
	if _, err := store.db.Exec("DELETE FROM schema_migrations WHERE version=4"); err != nil {
		t.Fatalf("prepare pending migration simulation: %v", err)
	}
	if err := store.migrate(); err == nil {
		t.Fatal("schema migration unexpectedly ran while the source barrier was frozen")
	}
	var unapplied int
	if err := store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM schema_migrations WHERE version=4").Scan(&unapplied); err != nil {
		t.Fatal(err)
	}
	if unapplied != 0 {
		t.Fatalf("frozen source recorded %d newly applied migrations", unapplied)
	}
}
