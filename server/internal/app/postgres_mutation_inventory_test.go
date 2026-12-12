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
	allowed := map[string]int{}
	allowed["handlers.go:ExecBusiness"] = 0
	allowed["agent_node_config_handlers.go:ExecBusiness"] = 1
	allowed["postgres_backup.go:ExecContext"] = 0
	allowed["postgres_backup_restore.go:ExecContext"] = 6
	allowed["postgres_backup.go:BeginMigrationMaintenance"] = 0
	allowed["postgres_backup_restore.go:BeginMigrationMaintenance"] = 2
	allowed["postgres_backup.go:EndMigrationMaintenance"] = 0
	allowed["postgres_backup_restore.go:EndMigrationMaintenance"] = 2
	allowed["postgres_db.go:Exec"] = 3
	allowed["postgres_db.go:ExecContext"] = 3
	allowed["postgres_db.go:Prepare"] = 2
	allowed["postgres_db.go:Begin"] = 2
	allowed["postgres_db.go:BeginTx"] = 1
	allowed["postgres_db.go:Rollback"] = 1
	allowed["postgres_db.go:Commit"] = 1
	allowed["postgres_write_barrier.go:BeginTxx"] = 4
	allowed["postgres_write_barrier.go:BeginBusinessWrite"] = 1
	allowed["postgres_write_barrier.go:Rollback"] = 7
	allowed["postgres_write_barrier.go:ExecContext"] = 3
	allowed["postgres_write_barrier.go:Commit"] = 3
	allowed["store.go:Exec"] = 1
	allowed["store_instances.go:Exec"] = 3
	allowed["store_agent_commands.go:Exec"] = 7
	allowed["store.go:ExecContext"] = 0
	allowed["store_migrations.go:ExecContext"] = 5
	allowed["store.go:BeginTx"] = 0
	allowed["store_migrations.go:BeginTx"] = 1
	allowed["store.go:Rollback"] = 0
	allowed["store_instances.go:Rollback"] = 2
	allowed["store_migrations.go:Rollback"] = 2
	allowed["store_agent_commands.go:Rollback"] = 3
	allowed["store.go:Commit"] = 0
	allowed["store_instances.go:Commit"] = 2
	allowed["store_migrations.go:Commit"] = 1
	allowed["store_agent_commands.go:Commit"] = 3
	allowed["store.go:Beginx"] = 0
	allowed["store.go:BeginMigrationMaintenanceWrite"] = 0
	allowed["store_agent_commands.go:BeginMigrationMaintenanceWrite"] = 1
	allowed["store.go:BeginBusinessWrite"] = 0
	allowed["store_instances.go:BeginBusinessWrite"] = 2
	allowed["store_agent_commands.go:BeginBusinessWrite"] = 2
	allowed["store.go:ExecBusiness"] = 0
	allowed["store_instances.go:ExecBusiness"] = 1
	allowed["store_users.go:ExecBusiness"] = 2
	allowed["store_proxies.go:Exec"] = 2
	allowed["store_proxies.go:ExecBusiness"] = 3
	allowed["store_proxies.go:BeginBusinessWrite"] = 3
	allowed["store_proxies.go:Rollback"] = 3
	allowed["store_proxies.go:Commit"] = 3
	allowed["store_proxies.go:QueryRowReturning"] = 1
	allowed["store_node_configs.go:Exec"] = 2
	allowed["store_node_configs.go:ExecBusiness"] = 3
	allowed["store_node_configs.go:BeginBusinessWrite"] = 2
	allowed["store_node_configs.go:Rollback"] = 2
	allowed["store_node_configs.go:Commit"] = 2
	allowed["store_node_configs.go:Prepare"] = 2
	allowed["store.go:Prepare"] = 0
	allowed["store.go:QueryRowReturning"] = 0
	allowed["store_instances.go:QueryRowReturning"] = 1
	allowed["store_settings.go:Exec"] = 2
	allowed["store_settings.go:ExecBusiness"] = 2
	allowed["store_settings.go:BeginBusinessWrite"] = 2
	allowed["store_settings.go:Commit"] = 2
	allowed["store_settings.go:Rollback"] = 2
	allowed["template.go:Beginx"] = 0
	allowed["template.go:BeginBusinessWrite"] = 3
	allowed["template.go:Rollback"] = 3
	allowed["template.go:Exec"] = 6
	allowed["template.go:Commit"] = 3
	allowed["template.go:BeginTxx"] = 0
	allowed["template.go:ExecContext"] = 2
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
