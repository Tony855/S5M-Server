package app

import (
	"context"
	"database/sql"
	"strconv"
	"strings"
	"time"
)

// bindPostgres converts database/sql-style '?' parameters to PostgreSQL
// numbered parameters. It ignores question marks inside quoted strings,
// quoted identifiers, dollar-quoted bodies, and SQL comments.
func bindPostgres(query string) string {
	var out strings.Builder
	out.Grow(len(query) + 8)
	next := 1
	for i := 0; i < len(query); {
		switch {
		case query[i] == 39:
			start := i
			escapeString := i > 0 && (query[i-1] == 'E' || query[i-1] == 'e') && (i < 2 || !(query[i-2] == '_' || query[i-2] >= 'a' && query[i-2] <= 'z' || query[i-2] >= 'A' && query[i-2] <= 'Z' || query[i-2] >= '0' && query[i-2] <= '9'))
			i++
			for i < len(query) {
				if query[i] == 39 {
					i++
					if i < len(query) && query[i] == 39 { i++; continue }
					break
				}
				if escapeString && query[i] == 92 && i+1 < len(query) { i += 2; continue }
				i++
			}
			out.WriteString(query[start:i])
		case query[i] == 34:
			start := i
			i++
			for i < len(query) {
				if query[i] == 34 {
					i++
					if i < len(query) && query[i] == 34 { i++; continue }
					break
				}
				i++
			}
			out.WriteString(query[start:i])
		case i+1 < len(query) && query[i:i+2] == "--":
			start := i
			for i < len(query) && query[i] != 10 { i++ }
			out.WriteString(query[start:i])
		case i+1 < len(query) && query[i:i+2] == "/*":
			start := i
			i += 2
			depth := 1
			for i < len(query) && depth > 0 {
				switch {
				case i+1 < len(query) && query[i:i+2] == "/*": depth++; i += 2
				case i+1 < len(query) && query[i:i+2] == "*/": depth--; i += 2
				default: i++
				}
			}
			out.WriteString(query[start:i])
		case query[i] == 36:
			j := i + 1
			for j < len(query) && (query[j] == 95 || query[j] >= 97 && query[j] <= 122 || query[j] >= 65 && query[j] <= 90 || query[j] >= 48 && query[j] <= 57) { j++ }
			if j < len(query) && query[j] == 36 {
				tag := query[i:j+1]
				if rel := strings.Index(query[j+1:], tag); rel >= 0 {
					end := j + 1 + rel + len(tag)
					out.WriteString(query[i:end])
					i = end
					continue
				}
			}
			out.WriteByte(query[i])
			i++
		case query[i] == 63:
			out.WriteByte(36)
			out.WriteString(strconv.Itoa(next))
			next++
			i++
		default:
			out.WriteByte(query[i])
			i++
		}
	}
	return out.String()
}

// splitPostgresStatements splits SQL scripts only at top-level semicolons.
// It preserves quoted strings/identifiers, dollar-quoted bodies, and nested
// comments so migration statements are not corrupted by embedded semicolons.
func splitPostgresStatements(script string) []string {
	var statements []string
	start := 0
	for i := 0; i < len(script); {
		switch {
		case script[i] == 39:
			escapeString := i > 0 && (script[i-1] == 'E' || script[i-1] == 'e') && (i < 2 || !(script[i-2] == '_' || script[i-2] >= 'a' && script[i-2] <= 'z' || script[i-2] >= 'A' && script[i-2] <= 'Z' || script[i-2] >= '0' && script[i-2] <= '9'))
			i++
			for i < len(script) {
				if escapeString && script[i] == 92 && i+1 < len(script) { i += 2; continue }
				if script[i] == 39 {
					i++
					if i < len(script) && script[i] == 39 { i++; continue }
					break
				}
				i++
			}
		case script[i] == 34:
			i++
			for i < len(script) {
				if script[i] == 34 {
					i++
					if i < len(script) && script[i] == 34 { i++; continue }
					break
				}
				i++
			}
		case i+1 < len(script) && script[i:i+2] == "--":
			for i < len(script) && script[i] != 10 { i++ }
		case i+1 < len(script) && script[i:i+2] == "/*":
			i += 2
			depth := 1
			for i < len(script) && depth > 0 {
				switch {
				case i+1 < len(script) && script[i:i+2] == "/*": depth++; i += 2
				case i+1 < len(script) && script[i:i+2] == "*/": depth--; i += 2
				default: i++
				}
			}
		case script[i] == 36:
			j := i + 1
			for j < len(script) && (script[j] == 95 || script[j] >= 97 && script[j] <= 122 || script[j] >= 65 && script[j] <= 90 || script[j] >= 48 && script[j] <= 57) { j++ }
			if j < len(script) && script[j] == 36 {
				tag := script[i:j+1]
				if rel := strings.Index(script[j+1:], tag); rel >= 0 {
					i = j + 1 + rel + len(tag)
					continue
				}
			}
			i++
		case script[i] == 59:
			if statement := strings.TrimSpace(script[start:i]); statement != "" { statements = append(statements, statement) }
			i++
			start = i
		default:
			i++
		}
	}
	if statement := strings.TrimSpace(script[start:]); statement != "" { statements = append(statements, statement) }
	return statements
}

// postgresDB centralizes PostgreSQL parameter rebinding for the store and
// management handlers. It uses only database/sql and the pgx stdlib driver.
type postgresDB struct{ db *sql.DB }

func (db *postgresDB) Close() error { return db.db.Close() }
func (db *postgresDB) PingContext(ctx context.Context) error { return db.db.PingContext(ctx) }
func (db *postgresDB) SetMaxOpenConns(n int) { db.db.SetMaxOpenConns(n) }
func (db *postgresDB) SetMaxIdleConns(n int) { db.db.SetMaxIdleConns(n) }
func (db *postgresDB) SetConnMaxLifetime(d time.Duration) { db.db.SetConnMaxLifetime(d) }
func (db *postgresDB) SetConnMaxIdleTime(d time.Duration) { db.db.SetConnMaxIdleTime(d) }
func (db *postgresDB) Conn(ctx context.Context) (*sql.Conn, error) { return db.db.Conn(ctx) }

func (db *postgresDB) Exec(query string, args ...any) (sql.Result, error) {
	return db.db.Exec(bindPostgres(query), args...)
}
func (db *postgresDB) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return db.DB.ExecContext(ctx, bindPostgres(query), args...)
}
func (db *postgresDB) Query(query string, args ...any) (*sql.Rows, error) {
	return db.DB.Query(bindPostgres(query), args...)
}
func (db *postgresDB) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return db.DB.QueryContext(ctx, bindPostgres(query), args...)
}
func (db *postgresDB) QueryRow(query string, args ...any) *sql.Row {
	return db.DB.QueryRow(bindPostgres(query), args...)
}
func (db *postgresDB) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return db.DB.QueryRowContext(ctx, bindPostgres(query), args...)
}
func (db *postgresDB) Prepare(query string) (*sql.Stmt, error) {
	return db.DB.Prepare(bindPostgres(query))
}
func (db *postgresDB) Beginx() (*postgresTx, error) {
	tx, err := db.DB.Begin()
	if err != nil { return nil, err }
	return &postgresTx{tx: tx}, nil
}
func (db *postgresDB) BeginTxx(ctx context.Context, opts *sql.TxOptions) (*postgresTx, error) {
	tx, err := db.DB.BeginTx(ctx, opts)
	if err != nil { return nil, err }
	return &postgresTx{Tx: tx}, nil
}

// postgresTx applies identical parameter rebinding inside transactions.
type postgresTx struct{ tx *sql.Tx }

func (tx *postgresTx) Exec(query string, args ...any) (sql.Result, error) {
	return tx.tx.Exec(bindPostgres(query), args...)
}
func (tx *postgresTx) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return tx.Tx.ExecContext(ctx, bindPostgres(query), args...)
}
func (tx *postgresTx) Query(query string, args ...any) (*sql.Rows, error) {
	return tx.Tx.Query(bindPostgres(query), args...)
}
func (tx *postgresTx) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return tx.Tx.QueryContext(ctx, bindPostgres(query), args...)
}
func (tx *postgresTx) QueryRow(query string, args ...any) *sql.Row {
	return tx.Tx.QueryRow(bindPostgres(query), args...)
}
func (tx *postgresTx) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return tx.Tx.QueryRowContext(ctx, bindPostgres(query), args...)
}
func (tx *postgresTx) Prepare(query string) (*sql.Stmt, error) {
	return tx.Tx.Prepare(bindPostgres(query))
}
