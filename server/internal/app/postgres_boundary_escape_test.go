package app

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

// TestPostgresRawHandleEscapeHatchesAreExplicitlyAllowlisted records the
// remaining raw database/transaction escape hatches. It does not claim they
// are safe: it prevents new call sites from silently expanding the surface
// while the write-barrier refactor removes these legacy escapes.
func TestPostgresRawHandleEscapeHatchesAreExplicitlyAllowlisted(t *testing.T) {
	allowedEmbedded := map[string]int{}
	allowedNamedHandles := map[string]int{
		"postgres_db.go:postgresDB.db:sql.DB":       1,
		"postgres_db.go:postgresTx.tx:sql.Tx":       1,
		"postgres_db.go:postgresStmt.stmt:sql.Stmt": 1,
	}
	allowedRawStatements := map[string]int{}
	foundEmbedded := make(map[string]int)
	foundNamedHandles := make(map[string]int)
	foundRawStatements := make(map[string]int)

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read app package directory: %v", err)
	}
	fset := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, declaration := range file.Decls {
			switch node := declaration.(type) {
			case *ast.GenDecl:
				for _, spec := range node.Specs {
					typeSpec, ok := spec.(*ast.TypeSpec)
					if !ok {
						continue
					}
					structType, ok := typeSpec.Type.(*ast.StructType)
					if !ok {
						continue
					}
					for _, field := range structType.Fields.List {
						star, ok := field.Type.(*ast.StarExpr)
						if !ok {
							continue
						}
						selector, ok := star.X.(*ast.SelectorExpr)
						if !ok {
							continue
						}
						pkg, ok := selector.X.(*ast.Ident)
						if !ok || pkg.Name != "sql" {
							continue
						}
						if selector.Sel.Name == "DB" || selector.Sel.Name == "Tx" || selector.Sel.Name == "Stmt" {
							if len(field.Names) == 0 {
								key := name + ":sql." + selector.Sel.Name
								foundEmbedded[key]++
							} else {
								for _, fieldName := range field.Names {
									key := name + ":" + typeSpec.Name.Name + "." + fieldName.Name + ":sql." + selector.Sel.Name
									foundNamedHandles[key]++
								}
							}
						}
					}
				}
			case *ast.FuncDecl:
				if node.Name.Name != "Prepare" || node.Recv == nil || node.Type.Results == nil {
					continue
				}
				receiver := ""
				if len(node.Recv.List) == 1 {
					switch recv := node.Recv.List[0].Type.(type) {
					case *ast.StarExpr:
						if ident, ok := recv.X.(*ast.Ident); ok {
							receiver = ident.Name
						}
					case *ast.Ident:
						receiver = recv.Name
					}
				}
				for _, result := range node.Type.Results.List {
					star, ok := result.Type.(*ast.StarExpr)
					if !ok {
						continue
					}
					selector, ok := star.X.(*ast.SelectorExpr)
					if !ok {
						continue
					}
					pkg, ok := selector.X.(*ast.Ident)
					if ok && pkg.Name == "sql" && selector.Sel.Name == "Stmt" {
						foundRawStatements[name+":"+receiver+".Prepare"]++
					}
				}
			}
		}
	}

	assertExactInventory := func(label string, got, want map[string]int) {
		t.Helper()
		for key, count := range want {
			if got[key] != count {
				t.Errorf("%s %q count = %d, want %d", label, key, got[key], count)
			}
		}
		for key, count := range got {
			if want[key] != count {
				t.Errorf("unapproved %s escape hatch %q (count %d)", label, key, count)
			}
		}
	}
	assertExactInventory("embedded raw handle", foundEmbedded, allowedEmbedded)
	assertExactInventory("named raw handle", foundNamedHandles, allowedNamedHandles)
	assertExactInventory("raw statement return", foundRawStatements, allowedRawStatements)
}
