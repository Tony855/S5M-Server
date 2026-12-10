package app

import (
	"bytes"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
	"testing"
)

// TestPostgresReadQueryCallsitesDoNotContainDML guards the reviewed Query and
// QueryRow surface against writes hidden behind RETURNING or CTE syntax.
// Dynamic SQL expressions fail closed and require explicit review.
func TestPostgresReadQueryCallsitesDoNotContainDML(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read app package directory: %v", err)
	}
	fset := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if name == "postgres_db.go" { // Wrapper methods intentionally accept caller-supplied SQL.
			continue
		}
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			switch sel.Sel.Name {
			case "Query", "QueryContext", "QueryRow", "QueryRowContext":
			default:
				return true
			}
			var receiver bytes.Buffer
			if err := format.Node(&receiver, fset, sel.X); err != nil {
				t.Errorf("%s: format receiver: %v", name, err)
				return true
			}
			r := receiver.String()
			if !(strings.Contains(r, ".db") || r == "tx" || r == "db" || r == "conn" || r == "admin" || r == "restoreConn" || strings.HasSuffix(r, ".Conn")) {
				return true
			}
			queryArg := 0
			if strings.HasSuffix(sel.Sel.Name, "Context") {
				queryArg = 1
			}
			if len(call.Args) <= queryArg {
				t.Errorf("%s:%d: missing SQL argument for %s.%s", name, fset.Position(call.Pos()).Line, r, sel.Sel.Name)
				return true
			}
			sqlText, ok := staticSQL(call.Args[queryArg])
			if !ok {
				t.Errorf("%s:%d: dynamic SQL passed to %s.%s requires explicit read/write classification", name, fset.Position(call.Pos()).Line, r, sel.Sel.Name)
				return true
			}
			normalized := strings.ToUpper(strings.TrimSpace(sqlText))
			first := normalized
			if i := strings.IndexAny(first, " \t\r\n("); i >= 0 {
				first = first[:i]
			}
			switch first {
			case "INSERT", "UPDATE", "DELETE", "MERGE", "REPLACE", "WITH":
				t.Errorf("%s:%d: mutation-capable SQL (%s...) must not use read-query API %s.%s", name, fset.Position(call.Pos()).Line, first, r, sel.Sel.Name)
			}
			return true
		})
	}
}

func staticSQL(expr ast.Expr) (string, bool) {
	switch value := expr.(type) {
	case *ast.BasicLit:
		if value.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(value.Value)
		return s, err == nil
	case *ast.ParenExpr:
		return staticSQL(value.X)
	case *ast.BinaryExpr:
		if value.Op != token.ADD {
			return "", false
		}
		left, ok := staticSQL(value.X)
		if !ok {
			return "", false
		}
		right, ok := staticSQL(value.Y)
		if !ok {
			return "", false
		}
		return left + right, true
	case *ast.Ident:
		// Constants and variables are deliberately not guessed here.
		return "", false
	default:
		return "", false
	}
}
