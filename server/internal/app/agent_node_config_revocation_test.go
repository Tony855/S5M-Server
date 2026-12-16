package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSaveNodeConfigWaitsForRevocationAndRejectsRevokedBinding(t *testing.T) {
	app, code, _ := websocketTestApp(t)
	const originalYAML = "secret: old\ntun:\n  enable: false\ndns:\n  enable: false\n"
	if err := app.store.SaveNodeConfig(code, originalYAML); err != nil { t.Fatal(err) }
	if err := app.store.SetAgentPolicyReview(code, "review required"); err != nil { t.Fatal(err) }

	// Hold the same per-device lock that handleDeleteAgent holds while it
	// commits revocation. The save request can pass its initial read, but must
	// wait and then revalidate after the binding has been deleted.
	unlock := app.lockAgentWSCommand(code)
	body := `{"config_yaml":"allow-lan: true\nmixed-port: 7890\nsecret: new-secret\ntun:\n  enable: true\ndns:\n  enable: true\n"}`
	req := httptest.NewRequest(http.MethodPut, "/api/v1/nodes/"+code+"/config", strings.NewReader(body))
	req.SetPathValue("code", code)
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		app.handleSaveNodeConfig(rec, req)
		close(done)
	}()

	// Wait until the request has registered behind our held lock. This avoids
	// relying on scheduling order when simulating revoke-before-save.
	deadline := time.Now().Add(3 * time.Second)
	waiting := false
	for time.Now().Before(deadline) {
		app.agentWSCommandMu.Lock()
		lock := app.agentWSCommandLocks[code]
		waiting = lock != nil && lock.refs >= 2
		app.agentWSCommandMu.Unlock()
		if waiting { break }
		time.Sleep(time.Millisecond)
	}
	if !waiting {
		unlock()
		t.Fatal("save handler did not reach the per-device revocation lock")
	}
	if err := app.store.DeleteAgentBinding(code); err != nil {
		unlock()
		t.Fatalf("revoke Agent binding while holding its device lock: %v", err)
	}
	unlock()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("save handler remained blocked after revocation lock was released")
	}
	if rec.Code != http.StatusNotFound {
		t.Fatalf("save after revocation status = %d, body=%s; want 404", rec.Code, rec.Body.String())
	}
	cfg, err := app.store.GetNodeConfig(code)
	if err != nil { t.Fatal(err) }
	if cfg == nil || cfg.YAML != originalYAML {
		t.Fatalf("revoked save changed node YAML: %#v", cfg)
	}
}
