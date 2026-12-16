package app

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestAgentNotePersistsAndAppearsInAgentList(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "agent-note.db"))
	if err != nil { t.Fatalf("OpenStore: %v", err) }
	defer store.db.Close()
	const code = "node_note_01"
	if err := store.UpdateSettings(map[string]string{
		"agent_token": "global-secret",
		"agent_machine_" + code: "device-secret",
	}); err != nil { t.Fatal(err) }
	app := &App{store: store}
	req := httptest.NewRequest(http.MethodPut, "/api/v1/agents/"+code+"/note", strings.NewReader("{\"note\":\"新加坡 VPS\"}"))
	req.SetPathValue("code", code)
	rec := httptest.NewRecorder()
	app.handleUpdateAgentNote(rec, req)
	if rec.Code != http.StatusOK { t.Fatalf("update status=%d body=%s", rec.Code, rec.Body.String()) }

	listReq := httptest.NewRequest(http.MethodGet, "/api/v1/agents", nil)
	listRec := httptest.NewRecorder()
	app.handleGetAgents(listRec, listReq)
	var payload map[string]map[string]any
	if err := json.Unmarshal(listRec.Body.Bytes(), &payload); err != nil { t.Fatal(err) }
	if got := payload[code]["note"]; got != "新加坡 VPS" { t.Fatalf("note=%#v, want persisted note", got) }

	clearReq := httptest.NewRequest(http.MethodPut, "/api/v1/agents/"+code+"/note", strings.NewReader("{\"note\":\"  \"}"))
	clearReq.SetPathValue("code", code)
	clearRec := httptest.NewRecorder()
	app.handleUpdateAgentNote(clearRec, clearReq)
	if clearRec.Code != http.StatusOK { t.Fatalf("clear status=%d body=%s", clearRec.Code, clearRec.Body.String()) }
	if !isInternalSettingKey("agent_note_" + code) { t.Fatal("device remarks must be hidden from generic settings API") }
	if err := store.UpdateSettings(map[string]string{"agent_note_" + code: "temporary"}); err != nil { t.Fatal(err) }
	if err := store.DeleteAgentBinding(code); err != nil { t.Fatalf("DeleteAgentBinding: %v", err) }
	if _, err := store.GetSetting("agent_note_" + code); err != sql.ErrNoRows { t.Fatalf("remark after revoke error=%v, want sql.ErrNoRows", err) }
}

func TestAgentNoteRejectsUnboundAndOversizedValues(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "agent-note-invalid.db"))
	if err != nil { t.Fatalf("OpenStore: %v", err) }
	defer store.db.Close()
	app := &App{store: store}
	req := httptest.NewRequest(http.MethodPut, "/api/v1/agents/not-bound/note", strings.NewReader("{\"note\":\"x\"}"))
	req.SetPathValue("code", "not-bound")
	rec := httptest.NewRecorder()
	app.handleUpdateAgentNote(rec, req)
	if rec.Code != http.StatusNotFound { t.Fatalf("unbound status=%d body=%s", rec.Code, rec.Body.String()) }

	if err := store.UpdateSettings(map[string]string{"agent_token":"global","agent_machine_bound":"dedicated"}); err != nil { t.Fatal(err) }
	long, _ := json.Marshal(strings.Repeat("中", 81))
	req = httptest.NewRequest(http.MethodPut, "/api/v1/agents/bound/note", strings.NewReader("{\"note\":"+string(long)+"}"))
	req.SetPathValue("code", "bound")
	rec = httptest.NewRecorder()
	app.handleUpdateAgentNote(rec, req)
	if rec.Code != http.StatusBadRequest { t.Fatalf("oversized status=%d body=%s", rec.Code, rec.Body.String()) }
}
