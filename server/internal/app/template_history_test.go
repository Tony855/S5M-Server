package app

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func newTemplateTestApp(t *testing.T) (*App, func()) {
	t.Helper()
	store, err := OpenStore(filepath.Join(t.TempDir(), "template-test.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	a := &App{store: store}
	if _, err := store.db.Exec("INSERT INTO settings(key,value) VALUES('agent_token','global'),('agent_machine_node-a','dedicated') ON CONFLICT(key) DO UPDATE SET value=excluded.value"); err != nil {
		store.db.Close()
		t.Fatalf("seed credentials: %v", err)
	}
	return a, func() { _ = store.db.Close() }
}

func TestApplyMihomoTemplateRejectsDeletedVersionWithoutMutation(t *testing.T) {
	a, cleanup := newTemplateTestApp(t)
	defer cleanup()
	if _, err := a.store.db.Exec("INSERT INTO node_configs(machine_code,yaml_text,updated_at) VALUES('node-a','keep-this-config','now')"); err != nil {
		t.Fatalf("seed current config: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/mihomo/template/apply", strings.NewReader("{\"machine_code\":\"node-a\",\"version\":99,\"confirm\":true}"))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	a.handleApplyMihomoTemplate(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404; body=%s", rec.Code, rec.Body.String())
	}
	var yaml string
	if err := a.store.db.QueryRow("SELECT yaml_text FROM node_configs WHERE machine_code='node-a'").Scan(&yaml); err != nil {
		t.Fatalf("read current config: %v", err)
	}
	if yaml != "keep-this-config" {
		t.Fatalf("node config mutated after missing template: %q", yaml)
	}
	var bindings int
	if err := a.store.db.QueryRow("SELECT COUNT(*) FROM node_template_bindings WHERE machine_code='node-a'").Scan(&bindings); err != nil {
		t.Fatalf("count bindings: %v", err)
	}
	if bindings != 0 {
		t.Fatalf("unexpected binding created: %d", bindings)
	}
}

func TestNormalizeTemplateHistorySource(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{name: "empty defaults to independent", in: "", want: "independent"},
		{name: "whitespace defaults to independent", in: " \t ", want: "independent"},
		{name: "canonicalizes template", in: " TEMPLATE ", want: "template"},
		{name: "canonicalizes independent", in: " Independent ", want: "independent"},
		{name: "preserves unknown provenance", in: " Legacy-Unknown ", want: "legacy-unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := normalizeTemplateHistorySource(tc.in); got != tc.want {
				t.Fatalf("normalizeTemplateHistorySource(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}
