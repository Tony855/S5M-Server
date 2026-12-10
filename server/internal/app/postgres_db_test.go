package app

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestPostgresPlaceholderRebinding(t *testing.T) {
	query := "UPDATE users SET enabled=? WHERE id=? AND username='?' /* ? */ -- ?\n AND role=?"
	want := "UPDATE users SET enabled=$1 WHERE id=$2 AND username='?' /* ? */ -- ?\n AND role=$3"
	if got := bindPostgres(query); got != want {
		t.Fatalf("bindPostgres() = %q, want %q", got, want)
	}
}

func TestPostgresPlaceholderRebindingPreservesDollarQuotedBodies(t *testing.T) {
	query := "SELECT $$?$$, $tag$?; ?$tag$, ?"
	want := "SELECT $$?$$, $tag$?; ?$tag$, $1"
	if got := bindPostgres(query); got != want {
		t.Fatalf("bindPostgres() = %q, want %q", got, want)
	}
}

func TestSplitPostgresStatementsPreservesQuotedSemicolons(t *testing.T) {
	script := "CREATE TABLE t(v TEXT DEFAULT 'a;b'); SELECT \"x;y\"; SELECT $tag$begin; end$tag$; -- ; ignored" + "\n" + "SELECT 4;"
	got := splitPostgresStatements(script)
	want := []string{"CREATE TABLE t(v TEXT DEFAULT 'a;b')", "SELECT \"x;y\"", "SELECT $tag$begin; end$tag$", "-- ; ignored\nSELECT 4"}
	if len(got) != len(want) { t.Fatalf("splitPostgresStatements() returned %d statements, want %d: %#v", len(got), len(want), got) }
	for i := range want { if got[i] != want[i] { t.Errorf("statement %d = %q, want %q", i, got[i], want[i]) } }
}

func TestSplitPostgresStatementsPreservesNestedComments(t *testing.T) {
	script := "SELECT 1 /* outer ; /* nested ; */ still outer ; */; SELECT 2;"
	got := splitPostgresStatements(script)
	if len(got) != 2 { t.Fatalf("got %d statements, want 2: %#v", len(got), got) }
}

func TestPostgresMigrationsSerializeConcurrentStartup(t *testing.T) {
	adminURL := os.Getenv("S5M_TEST_DATABASE_URL")
	appURLRaw := os.Getenv("S5M_TEST_APP_DATABASE_URL")
	if adminURL == "" || appURLRaw == "" {
		t.Skip("PostgreSQL migration concurrency test requires S5M_TEST_DATABASE_URL and S5M_TEST_APP_DATABASE_URL")
	}
	admin, err := sql.Open("pgx", adminURL)
	if err != nil { t.Fatal(err) }
	defer admin.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := admin.PingContext(ctx); err != nil { t.Fatal(err) }

	appURL, err := url.Parse(appURLRaw)
	if err != nil || appURL.User == nil { t.Fatalf("invalid S5M_TEST_APP_DATABASE_URL: %v", err) }
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil { t.Fatal(err) }
	databaseName := "s5m_migration_lock_" + hex.EncodeToString(suffix[:])
	quotedDatabase := pgx.Identifier{databaseName}.Sanitize()
	quotedOwner := pgx.Identifier{appURL.User.Username()}.Sanitize()
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+quotedDatabase+" OWNER "+quotedOwner); err != nil { t.Fatal(err) }
	defer func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cleanupCancel()
		_, _ = admin.ExecContext(cleanupCtx, "DROP DATABASE IF EXISTS "+quotedDatabase+" WITH (FORCE)")
	}()

	appURL.Path = "/" + databaseName
	db, err := sql.Open("pgx", appURL.String())
	if err != nil { t.Fatal(err) }
	defer db.Close()
	db.SetMaxOpenConns(4)
	if err := db.PingContext(ctx); err != nil { t.Fatal(err) }
	store := &Store{db: &postgresDB{db: db}}

	start := make(chan struct{})
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs <- store.migrate()
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs { if err != nil { t.Errorf("concurrent migration failed: %v", err) } }

	var applied int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM schema_migrations").Scan(&applied); err != nil { t.Fatal(err) }
	if applied != 4 { t.Fatalf("applied migration count = %d, want exactly 4", applied) }
}

func TestPostgresPlaceholderRebindingStandardStringBackslashDoesNotEscapeQuote(t *testing.T) {
	query := `SELECT 'abc\', ?`
	want := `SELECT 'abc\', $1`
	if got := bindPostgres(query); got != want {
		t.Fatalf("bindPostgres() = %q, want %q", got, want)
	}
}

func TestSplitPostgresStatementsStandardStringBackslashDoesNotEscapeQuote(t *testing.T) {
	script := `SELECT 'abc\'; SELECT 2;`
	got := splitPostgresStatements(script)
	if len(got) != 2 {
		t.Fatalf("splitPostgresStatements() = %#v, want two statements", got)
	}
}

func TestOpenStoreRejectsForeignProductIdentity(t *testing.T) {
	adminURL := os.Getenv("S5M_TEST_DATABASE_URL")
	appURLRaw := os.Getenv("S5M_TEST_APP_DATABASE_URL")
	if adminURL == "" || appURLRaw == "" {
		t.Skip("PostgreSQL product identity test requires S5M_TEST_DATABASE_URL and S5M_TEST_APP_DATABASE_URL")
	}
	admin, err := sql.Open("pgx", adminURL)
	if err != nil { t.Fatal(err) }
	defer admin.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := admin.PingContext(ctx); err != nil { t.Fatal(err) }
	appURL, err := url.Parse(appURLRaw)
	if err != nil || appURL.User == nil { t.Fatalf("invalid S5M_TEST_APP_DATABASE_URL: %v", err) }
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil { t.Fatal(err) }
	databaseName := "s5m_product_identity_" + hex.EncodeToString(suffix[:])
	quotedDatabase := pgx.Identifier{databaseName}.Sanitize()
	quotedOwner := pgx.Identifier{appURL.User.Username()}.Sanitize()
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+quotedDatabase+" OWNER "+quotedOwner); err != nil { t.Fatal(err) }
	defer func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cleanupCancel()
		_, _ = admin.ExecContext(cleanupCtx, "DROP DATABASE IF EXISTS "+quotedDatabase+" WITH (FORCE)")
	}()
	appURL.Path = "/" + databaseName
	store, err := OpenStore(appURL.String())
	if err != nil { t.Fatalf("OpenStore() on a fresh PostgreSQL database: %v", err) }
	foreignProduct := "s5m_master"
	if databaseProductIdentity == foreignProduct { foreignProduct = "s5m_agent_smartdns" }
	if _, err := store.db.Exec("ALTER TABLE s5m_product_identity DROP CONSTRAINT s5m_product_identity_product_id_check"); err != nil {
		_ = store.db.Close()
		t.Fatalf("prepare foreign product identity fixture: %v", err)
	}
	if _, err := store.db.Exec("UPDATE s5m_product_identity SET product_id=?", foreignProduct); err != nil {
		_ = store.db.Close()
		t.Fatalf("set foreign product identity: %v", err)
	}
	if err := store.db.Close(); err != nil { t.Fatal(err) }
	if _, err := OpenStore(appURL.String()); err == nil || !strings.Contains(err.Error(), "产品身份验证失败") {
		t.Fatalf("OpenStore() error = %v, want foreign product identity rejection", err)
	}
}

func TestPostgresPlaceholderRebindingPreservesEscapeStringLiterals(t *testing.T) {
	query := `SELECT E'abc\'?', ?`
	want := `SELECT E'abc\'?', $1`
	if got := bindPostgres(query); got != want {
		t.Fatalf("bindPostgres() = %q, want %q", got, want)
	}
}

func TestSplitPostgresStatementsPreservesEscapeStringSemicolons(t *testing.T) {
	script := `SELECT E'abc\';def'; SELECT 2;`
	got := splitPostgresStatements(script)
	if len(got) != 2 {
		t.Fatalf("splitPostgresStatements() = %#v, want two statements", got)
	}
}
