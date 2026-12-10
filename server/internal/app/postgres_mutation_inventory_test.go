package app

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPostgresMutationCallsitesAreExplicitlyInventoried is an interim
// regression guard for the known database mutation/transaction call surface.
// It records call-site counts, not runtime safety: it does not implement a
// write barrier and does not classify SQL passed through Query or external tools.
func TestPostgresMutationCallsitesAreExplicitlyInventoried(t *testing.T) {
	allowed := map[string]int{
		"handlers.go:ExecBusiness":                     1,
		"postgres_backup.go:ExecContext":               6,
		"postgres_backup.go:BeginMigrationMaintenance": 2,
		"postgres_backup.go:EndMigrationMaintenance":   2,
		"postgres_db.go:Exec":                          3,
		"postgres_db.go:ExecContext":                   3,
		"postgres_db.go:Prepare":                       2,
		"postgres_db.go:Begin":                         2,
		"postgres_db.go:BeginTx":                       1,
		"postgres_db.go:Rollback":                      1,
		"postgres_db.go:Commit":                        1,
		"postgres_write_barrier.go:BeginTxx":                       4,
		"postgres_write_barrier.go:BeginBusinessWrite":             1,
		"postgres_write_barrier.go:BeginMigrationMaintenanceWrite": 1,
		"postgres_write_barrier.go:Rollback":           5,
		"postgres_write_barrier.go:ExecContext":        3,
		"postgres_write_barrier.go:Commit":             3,
		"store.go:Exec":                                17,
		"store.go:ExecContext":                         5,
		"store.go:BeginTx":                             1,
		"store.go:Rollback":                            14,
		"store.go:Commit":                              13,
		"store.go:Beginx":                         0,
		"store.go:BeginMigrationMaintenanceWrite": 1,
		"store.go:BeginBusinessWrite":                  11,
		"store.go:ExecBusiness":                        11,
		"store.go:Prepare":                             2,
		"store.go:QueryRowReturning":                   2,
		"template.go:Beginx":                           0,
		"template.go:BeginBusinessWrite":               4,
		"template.go:Rollback":                         4,
		"template.go:Exec":                             10,
		"template.go:Commit":                           4,
		"template.go:BeginTxx":                         0,
		"template.go:ExecContext":                      2,
	}
	found := make(map[string]int)

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read app package directory: %v", err)
	}
	fset := token.NewFileSet()
	tracked := map[string]bool{
		"Exec": true, "ExecContext": true, "ExecBusiness": true, "BeginBusinessWrite": true,
		"Begin": true, "BeginTx": true, "Beginx": true, "BeginTxx": true, "BeginMigrationMaintenanceWrite": true,
		"Prepare": true, "QueryRowReturning": true, "BeginMigrationMaintenance": true, "EndMigrationMaintenance": true, "Commit": true, "Rollback": true,
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			selector, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || !tracked[selector.Sel.Name] {
				return true
			}
			found[filepath.Base(name)+":"+selector.Sel.Name]++
			return true
		})
	}

	for key, count := range allowed {
		if found[key] != count {
			t.Errorf("inventoried database callsite %q count = %d, want %d", key, found[key], count)
		}
	}
	for key, count := range found {
		if allowed[key] != count {
			t.Errorf("unreviewed database/transaction callsite %q (count %d); audit and explicitly classify before updating inventory", key, count)
		}
	}
}
