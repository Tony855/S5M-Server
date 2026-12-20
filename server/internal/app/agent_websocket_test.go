package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/websocket"
	"gopkg.in/yaml.v3"
)

func websocketTestApp(t *testing.T) (*App, string, string) {
	t.Helper()
	store, err := OpenStore(filepath.Join(t.TempDir(), "agent-ws.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	t.Cleanup(func() { _ = store.db.Close() })

	const code = "ws_node_01"
	const secret = "ws-dedicated-secret"
	app := &App{store: store, jwtKey: []byte("test-ws-signing-key")}
	if err := store.UpdateSettings(map[string]string{
		"agent_token":           "global-secret",
		"agent_machine_" + code: secret,
	}); err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}
	sum := sha256.Sum256([]byte(secret))
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub": code, "role": "agent", "ver": hex.EncodeToString(sum[:]),
	}).SignedString(app.jwtKey)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return app, code, token
}

// acknowledgeConfigSyncForTest completes the protocol handshake for a delivered
// snapshot. A new config.request is not valid until the prior transaction has
// been durably Applied; config.sync also receives its Activated receipt.
func acknowledgeConfigSyncForTest(t *testing.T, conn *websocket.Conn, response map[string]any) {
	t.Helper()
	id, _ := response["id"].(string)
	generation, _ := response["config_generation"].(float64)
	hash, _ := response["sha256"].(string)
	smartDNSHash, _ := response["smartdns_sha256"].(string)
	if id == "" || generation == 0 || hash == "" {
		t.Fatalf("config response lacks transaction identity: %#v", response)
	}
	applyState := "applied"
	if response["type"] == "config.unchanged" {
		applyState = "unchanged"
	} else if response["type"] != "config.sync" {
		t.Fatalf("cannot acknowledge unexpected config response: %#v", response)
	}
	if err := conn.WriteJSON(map[string]any{
		"type": "config.ack", "id": id, "config_generation": uint64(generation),
		"apply_state": applyState, "rollback_state": "none",
		"applied_sha256": hash, "smartdns_applied_sha256": smartDNSHash,
	}); err != nil { t.Fatalf("send config ACK %q: %v", id, err) }
	var ack map[string]any
	if err := conn.ReadJSON(&ack); err != nil { t.Fatalf("read config ACK %q: %v", id, err) }
	if ack["type"] != "config.acknowledged" || ack["id"] != id || ack["ok"] != true {
		t.Fatalf("unexpected config ACK response: %#v", ack)
	}
	if applyState == "unchanged" { return }
	if err := conn.WriteJSON(map[string]any{
		"type": "config.activated", "id": id, "config_generation": uint64(generation),
		"applied_sha256": hash, "smartdns_applied_sha256": smartDNSHash,
	}); err != nil { t.Fatalf("send config Activated receipt %q: %v", id, err) }
	var activated map[string]any
	if err := conn.ReadJSON(&activated); err != nil { t.Fatalf("read config Activated ACK %q: %v", id, err) }
	if activated["type"] != "config.activated.acknowledged" || activated["id"] != id || activated["ok"] != true {
		t.Fatalf("unexpected config Activated ACK: %#v", activated)
	}
}

// floatMap converts JSON-number-like test payloads to float64 values, matching
// encoding/json's decoding behavior on the server.
func floatMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for key, value := range in {
		switch number := value.(type) {
		case int:
			out[key] = float64(number)
		case int64:
			out[key] = float64(number)
		default:
			out[key] = value
		}
	}
	return out
}

func TestAgentWebSocketRejectsUnauthorizedHandshake(t *testing.T) {
	app, _, _ := websocketTestApp(t)
	server := httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()

	_, response, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):], nil)
	if err == nil {
		t.Fatal("unauthorized WebSocket handshake unexpectedly succeeded")
	}
	if response == nil || response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("handshake response = %#v, want HTTP 401", response)
	}
}

func TestAgentWebSocketConfigRequestCannotAllocateChangedGenerationWithoutExplicitApply(t *testing.T) {
	app, code, token := websocketTestApp(t)
	initial := "allow-lan: true\nmixed-port: 7890\nsecret: initial-secret\ntun:\n  enable: false\ndns:\n  enable: false\n"
	if err := app.store.SaveNodeConfig(code, initial); err != nil { t.Fatal(err) }
	server := httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()
	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):], header)
	if err != nil { t.Fatal(err) }
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(3*time.Second))
	var welcome map[string]any
	if err := conn.ReadJSON(&welcome); err != nil || welcome["type"] != "welcome" { t.Fatalf("welcome=%#v err=%v", welcome, err) }
	if err := conn.WriteJSON(map[string]any{"type":"config.request","id":"explicit-apply-initial","config_sha256":""}); err != nil { t.Fatal(err) }
	var first map[string]any
	if err := conn.ReadJSON(&first); err != nil { t.Fatal(err) }
	if first["type"] != "config.sync" { t.Fatalf("initial bootstrap should sync once: %#v", first) }
	acknowledgeConfigSyncForTest(t, conn, first)
	firstGeneration := uint64(first["config_generation"].(float64))

	changed := strings.Replace(initial, "initial-secret", "changed-secret", 1)
	if err := app.store.SaveNodeConfig(code, changed); err != nil { t.Fatal(err) }
	request := func(id string) map[string]any {
		t.Helper()
		if err := conn.WriteJSON(map[string]any{"type":"config.request","id":id,"config_sha256":first["sha256"],"active_config_generation":firstGeneration}); err != nil { t.Fatal(err) }
		var response map[string]any
		if err := conn.ReadJSON(&response); err != nil { t.Fatal(err) }
		return response
	}
	blocked := request("explicit-apply-required")
	if blocked["type"] != "config.failed.wait" { t.Fatalf("changed config.request must wait for explicit Apply: %#v", blocked) }
	settings, err := app.store.GetSettings()
	if err != nil { t.Fatal(err) }
	if settings["agent_config_generation_"+code] != strconv.FormatUint(firstGeneration,10) {
		t.Fatalf("unauthorized config.request advanced generation: %#v", settings)
	}
	if strings.TrimSpace(settings[agentConfigApplyAuthorizationKey(code)]) != "" {
		t.Fatal("unauthorized config.request unexpectedly created or retained Apply authorization")
	}

	if err := app.authorizeAgentConfigApply(code); err != nil { t.Fatalf("explicit Apply authorization: %v", err) }
	applied := request("explicit-apply-authorized")
	if applied["type"] != "config.sync" || applied["yaml"] == first["yaml"] {
		t.Fatalf("authorized Apply did not deliver changed configuration: %#v", applied)
	}
	if uint64(applied["config_generation"].(float64)) != firstGeneration+1 {
		t.Fatalf("authorized Apply generation = %#v, want %d", applied["config_generation"], firstGeneration+1)
	}
	settings, err = app.store.GetSettings()
	if err != nil { t.Fatal(err) }
	if strings.TrimSpace(settings[agentConfigApplyAuthorizationKey(code)]) != "" {
		t.Fatal("Apply authorization was not consumed with the immutable transaction")
	}
}

func TestAgentWebSocketApplyAuthorizationIsInvalidatedBySmartDNSRoutingChange(t *testing.T) {
	app, code, token := websocketTestApp(t)
	initial := "allow-lan: true\nmixed-port: 7890\nsecret: initial-secret\ntun:\n  enable: false\ndns:\n  enable: false\n"
	if err := app.store.SaveNodeConfig(code, initial); err != nil { t.Fatal(err) }
	server := httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()
	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):], header)
	if err != nil { t.Fatal(err) }
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(3*time.Second))
	var welcome map[string]any
	if err := conn.ReadJSON(&welcome); err != nil || welcome["type"] != "welcome" { t.Fatalf("welcome=%#v err=%v", welcome, err) }
	if err := conn.WriteJSON(map[string]any{"type":"config.request", "id":"routing-snapshot-bootstrap", "config_sha256":""}); err != nil { t.Fatal(err) }
	var first map[string]any
	if err := conn.ReadJSON(&first); err != nil { t.Fatal(err) }
	if first["type"] != "config.sync" { t.Fatalf("initial bootstrap should sync: %#v", first) }
	acknowledgeConfigSyncForTest(t, conn, first)
	generation := uint64(first["config_generation"].(float64))

	routingA := `{"mode":"shared","strategy":"fallback","ipv4_proxy_name":"proxy-a","ipv6_proxy_name":"proxy-a"}`
	routingB := `{"mode":"shared","strategy":"fallback","ipv4_proxy_name":"proxy-b","ipv6_proxy_name":"proxy-b"}`
	routingKey := "smartdns_routing_config_"+code
	if err := app.store.UpdateSettings(map[string]string{routingKey:routingA}); err != nil { t.Fatal(err) }
	if err := app.authorizeAgentConfigApply(code); err != nil { t.Fatalf("authorize explicit Apply: %v", err) }

	// Simulate a policy edit after the admin approved the exact routing snapshot
	// but before the Agent requests its next generation.
	if err := app.store.UpdateSettings(map[string]string{routingKey:routingB}); err != nil { t.Fatal(err) }
	if err := conn.WriteJSON(map[string]any{
		"type":"config.request", "id":"routing-snapshot-stale-authorization",
		"config_sha256":first["sha256"], "active_config_generation":generation,
	}); err != nil { t.Fatal(err) }
	var response map[string]any
	if err := conn.ReadJSON(&response); err != nil { t.Fatal(err) }
	if response["type"] != "config.failed.wait" {
		t.Fatalf("stale Apply authorization must not publish changed routing policy: %#v", response)
	}
	settings, err := app.store.GetSettings()
	if err != nil { t.Fatal(err) }
	if settings["agent_config_generation_"+code] != strconv.FormatUint(generation,10) {
		t.Fatalf("stale routing authorization advanced generation: %#v", settings)
	}
}

func TestAgentWebSocketAcceptsHeartbeatAndPersistsStatus(t *testing.T) {
	app, code, token := websocketTestApp(t)
	server := httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()

	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):], header)
	if err != nil {
		t.Fatalf("dial authenticated WebSocket: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))

	var welcome map[string]any
	if err := conn.ReadJSON(&welcome); err != nil {
		t.Fatalf("read welcome: %v", err)
	}
	if welcome["type"] != "welcome" {
		t.Fatalf("welcome type = %#v", welcome["type"])
	}

	status := map[string]any{
		"mihomo_version": "v1.19.3",
		"mihomo_healthy": true,
		"runtime_platform": "routeros_container",
		"tun_supported": false,
		"upload_total":   12,
		"download_total": 34,
		"upload_speed":   1,
		"download_speed": 2,
		"connections":    3,
		"config_sha256":  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"last_error":     "",
	}
	if err := conn.WriteJSON(map[string]any{"type": "heartbeat", "id": "hb-1", "status": floatMap(status)}); err != nil {
		t.Fatalf("send heartbeat: %v", err)
	}
	var ack map[string]any
	if err := conn.ReadJSON(&ack); err != nil {
		t.Fatalf("read heartbeat ACK: %v", err)
	}
	if ack["type"] != "heartbeat.ack" || ack["id"] != "hb-1" || ack["ok"] != true {
		t.Fatalf("unexpected ACK: %#v", ack)
	}

	settings, err := app.store.GetSettings()
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	var saved map[string]any
	if err := json.Unmarshal([]byte(settings["agent_status_"+code]), &saved); err != nil {
		t.Fatalf("decode persisted status: %v", err)
	}
	if saved["mihomo_version"] != "v1.19.3" || saved["received_at"] == nil {
		t.Fatalf("unexpected persisted status: %#v", saved)
	}
	if saved["runtime_platform"] != "routeros_container" || saved["tun_supported"] != false {
		t.Fatalf("runtime capabilities were not persisted: %#v", saved)
	}
	if settings["agent_lastseen_"+code] == "" {
		t.Fatal("heartbeat did not persist last-seen timestamp")
	}
}

func TestAgentWebSocketSupersededConnectionCannotOverwriteStatus(t *testing.T) {
	app, code, token := websocketTestApp(t)
	server := httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()

	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	dial := func() *websocket.Conn {
		t.Helper()
		conn, _, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):], header)
		if err != nil {
			t.Fatalf("dial authenticated WebSocket: %v", err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var welcome map[string]any
		if err := conn.ReadJSON(&welcome); err != nil {
			conn.Close()
			t.Fatalf("read welcome: %v", err)
		}
		if welcome["type"] != "welcome" {
			conn.Close()
			t.Fatalf("welcome type = %#v", welcome["type"])
		}
		return conn
	}

	oldConn := dial()
	defer oldConn.Close()
	newConn := dial()
	defer newConn.Close()

	status := map[string]any{
		"mihomo_version": "stale-connection",
		"mihomo_healthy": true,
		"upload_total":   float64(12),
		"download_total": float64(34),
		"upload_speed":   float64(1),
		"download_speed": float64(2),
		"connections":    float64(3),
		"config_sha256":  strings.Repeat("a", 64),
		"last_error":     "",
	}
	if err := oldConn.WriteJSON(map[string]any{"type": "heartbeat", "id": "hb-old", "status": floatMap(status)}); err != nil {
		t.Fatalf("send heartbeat on superseded connection: %v", err)
	}
	if _, _, err := oldConn.ReadMessage(); !websocket.IsCloseError(err, websocket.CloseNormalClosure) {
		t.Fatalf("superseded connection should close cleanly, got %v", err)
	}

	settings, err := app.store.GetSettings()
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if settings["agent_status_"+code] != "" || settings["agent_lastseen_"+code] != "" {
		t.Fatalf("superseded connection persisted status: %#v", settings)
	}

	freshStatus := map[string]any{}
	for k, v := range status {
		freshStatus[k] = v
	}
	freshStatus["mihomo_version"] = "current-connection"
	if err := newConn.WriteJSON(map[string]any{"type": "heartbeat", "id": "hb-new", "status": floatMap(freshStatus)}); err != nil {
		t.Fatalf("send heartbeat on current connection: %v", err)
	}
	var response map[string]any
	if err := newConn.ReadJSON(&response); err != nil {
		t.Fatalf("read current connection ACK: %v", err)
	}
	if response["type"] != "heartbeat.ack" || response["id"] != "hb-new" {
		t.Fatalf("unexpected current connection response: %#v", response)
	}
	settings, err = app.store.GetSettings()
	if err != nil {
		t.Fatalf("GetSettings after current heartbeat: %v", err)
	}
	var saved map[string]any
	if err := json.Unmarshal([]byte(settings["agent_status_"+code]), &saved); err != nil {
		t.Fatalf("decode current status: %v", err)
	}
	if saved["mihomo_version"] != "current-connection" {
		t.Fatalf("status overwritten by stale connection: %#v", saved)
	}
}

func TestAgentWebSocketGenerationDoesNotResetAfterDisconnect(t *testing.T) {
	app, _, token := websocketTestApp(t)
	server := httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()

	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	dial := func() *websocket.Conn {
		t.Helper()
		conn, _, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):], header)
		if err != nil {
			t.Fatalf("dial authenticated WebSocket: %v", err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var welcome map[string]any
		if err := conn.ReadJSON(&welcome); err != nil {
			conn.Close()
			t.Fatalf("read welcome: %v", err)
		}
		return conn
	}

	oldConn := dial()
	defer oldConn.Close()
	middleConn := dial()
	middleConn.Close()
	latestConn := dial()
	defer latestConn.Close()

	status := map[string]any{
		"mihomo_version": "stale-connection",
		"mihomo_healthy": true,
		"upload_total":   float64(12),
		"download_total": float64(34),
		"upload_speed":   float64(1),
		"download_speed": float64(2),
		"connections":    float64(3),
		"config_sha256":  strings.Repeat("a", 64),
		"last_error":     "",
	}
	if err := oldConn.WriteJSON(map[string]any{"type": "heartbeat", "id": "hb-aba", "status": floatMap(status)}); err != nil {
		t.Fatalf("send heartbeat on stale connection: %v", err)
	}
	if _, _, err := oldConn.ReadMessage(); !websocket.IsCloseError(err, websocket.CloseNormalClosure) {
		t.Fatalf("stale connection should close cleanly, got %v", err)
	}
}

func TestHTTPAgentHeartbeatRejectsInvalidTelemetry(t *testing.T) {
	app, code, token := websocketTestApp(t)
	status := map[string]any{
		"mihomo_version": "v1.19.3",
		"mihomo_healthy": true,
		"upload_total":   float64(-1),
		"download_total": float64(34),
		"upload_speed":   float64(1),
		"download_speed": float64(2),
		"connections":    float64(3),
		"config_sha256":  strings.Repeat("a", 64),
		"last_error":     "",
	}
	body, err := json.Marshal(status)
	if err != nil {
		t.Fatalf("marshal status: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/heartbeat", strings.NewReader(string(body)))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	app.handleAgentHeartbeat(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
	}
	settings, err := app.store.GetSettings()
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if settings["agent_status_"+code] != "" || settings["agent_lastseen_"+code] != "" {
		t.Fatal("invalid HTTP heartbeat must not be persisted")
	}
}

func TestAgentWebSocketHeartbeatRecoversAfterControllerStateReset(t *testing.T) {
	app, code, token := websocketTestApp(t)
	oldStatus := `{"mihomo_version":"old","mihomo_healthy":true,"upload_total":1,"download_total":2,"upload_speed":0,"download_speed":0,"connections":0,"config_sha256":"","last_error":"","received_at":1}`
	if err := app.store.UpdateSettings(map[string]string{
		"agent_status_" + code:   oldStatus,
		"agent_lastseen_" + code: "1",
	}); err != nil {
		t.Fatalf("seed persisted status: %v", err)
	}

	// Simulate a controller restart: persisted settings survive, but in-memory
	// connection generations and heartbeat ordering timestamps do not.
	app.agentHeartbeatAt = nil
	app.agentWSGeneration = nil
	server := httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()

	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):], header)
	if err != nil {
		t.Fatalf("dial authenticated WebSocket: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var welcome map[string]any
	if err := conn.ReadJSON(&welcome); err != nil {
		t.Fatalf("read welcome: %v", err)
	}

	status := map[string]any{
		"mihomo_version": "v1.19.3",
		"mihomo_healthy": true,
		"upload_total":   float64(12),
		"download_total": float64(34),
		"upload_speed":   float64(1),
		"download_speed": float64(2),
		"connections":    float64(3),
		"config_sha256":  strings.Repeat("a", 64),
		"last_error":     "",
	}
	if err := conn.WriteJSON(map[string]any{"type": "heartbeat", "id": "hb-recovery", "status": floatMap(status)}); err != nil {
		t.Fatalf("send heartbeat: %v", err)
	}
	var ack map[string]any
	if err := conn.ReadJSON(&ack); err != nil {
		t.Fatalf("read heartbeat ack: %v", err)
	}
	if ack["type"] != "heartbeat.ack" || ack["id"] != "hb-recovery" || ack["ok"] != true {
		t.Fatalf("unexpected heartbeat ack: %#v", ack)
	}

	settings, err := app.store.GetSettings()
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	var persisted map[string]any
	if err := json.Unmarshal([]byte(settings["agent_status_"+code]), &persisted); err != nil {
		t.Fatalf("decode persisted status: %v", err)
	}
	if persisted["mihomo_version"] != "v1.19.3" {
		t.Fatalf("persisted status was not recovered after state reset: %#v", persisted)
	}
	lastSeen, err := strconv.ParseInt(settings["agent_lastseen_"+code], 10, 64)
	if err != nil || lastSeen <= 1 {
		t.Fatalf("lastseen = %q, want fresh timestamp; err=%v", settings["agent_lastseen_"+code], err)
	}
}

func TestHTTPAgentHeartbeatAcceptsAfterControllerStateReset(t *testing.T) {
	app, code, token := websocketTestApp(t)
	oldStatus := `{"mihomo_version":"old","mihomo_healthy":true,"upload_total":1,"download_total":2,"upload_speed":0,"download_speed":0,"connections":0,"config_sha256":"","last_error":"","received_at":1}`
	if err := app.store.UpdateSettings(map[string]string{
		"agent_status_" + code:   oldStatus,
		"agent_lastseen_" + code: "1",
	}); err != nil {
		t.Fatalf("seed persisted status: %v", err)
	}

	// A controller restart clears in-memory heartbeat ordering state while the
	// persisted node status remains. The first valid heartbeat must recover it.
	app.agentHeartbeatAt = nil
	app.agentWSGeneration = nil
	status := map[string]any{
		"mihomo_version": "v1.19.3",
		"mihomo_healthy": true,
		"upload_total":   float64(12),
		"download_total": float64(34),
		"upload_speed":   float64(1),
		"download_speed": float64(2),
		"connections":    float64(3),
		"config_sha256":  strings.Repeat("a", 64),
		"last_error":     "",
	}
	body, err := json.Marshal(status)
	if err != nil {
		t.Fatalf("marshal status: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/heartbeat", strings.NewReader(string(body)))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	app.handleAgentHeartbeat(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	settings, err := app.store.GetSettings()
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	var persisted map[string]any
	if err := json.Unmarshal([]byte(settings["agent_status_"+code]), &persisted); err != nil {
		t.Fatalf("decode persisted status: %v", err)
	}
	if persisted["mihomo_version"] != "v1.19.3" {
		t.Fatalf("persisted status was not recovered after state reset: %#v", persisted)
	}
	lastSeen, err := strconv.ParseInt(settings["agent_lastseen_"+code], 10, 64)
	if err != nil || lastSeen <= 1 {
		t.Fatalf("lastseen = %q, want fresh timestamp; err=%v", settings["agent_lastseen_"+code], err)
	}
}

func TestHTTPAgentHeartbeatDoesNotOverwriteNewerHeartbeat(t *testing.T) {
	app, code, token := websocketTestApp(t)
	newerStatus := `{"mihomo_version":"newer","mihomo_healthy":true,"upload_total":12,"download_total":34,"upload_speed":1,"download_speed":2,"connections":3,"config_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","last_error":"","received_at":123}`
	if err := app.store.UpdateSettings(map[string]string{
		"agent_status_" + code:   newerStatus,
		"agent_lastseen_" + code: "123",
	}); err != nil {
		t.Fatalf("seed newer status: %v", err)
	}
	app.agentHeartbeatAt = map[string]int64{code: time.Now().Add(time.Minute).UnixNano()}

	status := map[string]any{
		"mihomo_version": "older",
		"mihomo_healthy": true,
		"upload_total":   float64(1),
		"download_total": float64(2),
		"upload_speed":   float64(3),
		"download_speed": float64(4),
		"connections":    float64(1),
		"config_sha256":  strings.Repeat("b", 64),
		"last_error":     "",
	}
	body, err := json.Marshal(status)
	if err != nil {
		t.Fatalf("marshal status: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/heartbeat", strings.NewReader(string(body)))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	app.handleAgentHeartbeat(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409; body=%s", rec.Code, rec.Body.String())
	}
	settings, err := app.store.GetSettings()
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if settings["agent_status_"+code] != newerStatus || settings["agent_lastseen_"+code] != "123" {
		t.Fatalf("stale heartbeat overwrote newer status: %#v", settings)
	}
}

func TestAgentWebSocketRejectsHeartbeatMissingRequiredFields(t *testing.T) {
	app, _, token := websocketTestApp(t)
	server := httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()

	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):], header)
	if err != nil {
		t.Fatalf("dial authenticated WebSocket: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var welcome map[string]any
	if err := conn.ReadJSON(&welcome); err != nil {
		t.Fatalf("read welcome: %v", err)
	}
	if err := conn.WriteJSON(map[string]any{
		"type": "heartbeat", "id": "hb-bad", "status": map[string]any{"mihomo_version": "v1.0.0"},
	}); err != nil {
		t.Fatalf("send invalid heartbeat: %v", err)
	}
	var response map[string]any
	if err := conn.ReadJSON(&response); err != nil {
		t.Fatalf("read validation response: %v", err)
	}
	if response["type"] != "error" || response["id"] != "hb-bad" {
		t.Fatalf("unexpected validation response: %#v", response)
	}
}

func TestValidateAgentWSStatusRejectsInvalidValues(t *testing.T) {
	valid := func() map[string]any {
		return map[string]any{
			"mihomo_version": "v1.19.3",
			"mihomo_healthy": true,
			"upload_total":   float64(12),
			"download_total": float64(34),
			"upload_speed":   float64(1),
			"download_speed": float64(2),
			"connections":    float64(3),
			"config_sha256":  strings.Repeat("a", 64),
			"last_error":     "",
		}
	}
	tests := []struct {
		name    string
		mutate  func(map[string]any)
		wantErr bool
	}{
		{name: "valid", mutate: func(map[string]any) {}},
		{name: "empty hash allowed", mutate: func(s map[string]any) { s["config_sha256"] = "" }},
		{name: "runtime rules verified true without digest", mutate: func(s map[string]any) { s["mihomo_runtime_rules_verified"] = true }, wantErr: true},
		{name: "runtime rules verified true with digest and generation", mutate: func(s map[string]any) { s["mihomo_runtime_rules_verified"] = true; s["runtime_config_sha256"] = strings.Repeat("b", 64); s["runtime_config_generation"] = float64(7) }},
		{name: "runtime config readback wrong type", mutate: func(s map[string]any) { s["mihomo_runtime_config_readback"] = "yes" }, wantErr: true},
		{name: "runtime rules verified with DNS/TUN readback false", mutate: func(s map[string]any) { s["mihomo_runtime_rules_verified"] = true; s["runtime_config_sha256"] = strings.Repeat("b", 64); s["runtime_config_generation"] = float64(7); s["mihomo_runtime_config_readback"] = false }, wantErr: true},
		{name: "runtime rules verified with DNS/TUN readback true", mutate: func(s map[string]any) { s["mihomo_runtime_rules_verified"] = true; s["runtime_config_sha256"] = strings.Repeat("b", 64); s["runtime_config_generation"] = float64(7); s["mihomo_runtime_config_readback"] = true }},
		{name: "runtime rules verified without generation", mutate: func(s map[string]any) { s["mihomo_runtime_rules_verified"] = true; s["runtime_config_sha256"] = strings.Repeat("b", 64) }, wantErr: true},
		{name: "runtime generation zero", mutate: func(s map[string]any) { s["mihomo_runtime_rules_verified"] = true; s["runtime_config_sha256"] = strings.Repeat("b", 64); s["runtime_config_generation"] = float64(0) }, wantErr: true},
		{name: "runtime generation fractional", mutate: func(s map[string]any) { s["runtime_config_generation"] = float64(1.5) }, wantErr: true},
		{name: "runtime generation wrong type", mutate: func(s map[string]any) { s["runtime_config_generation"] = "7" }, wantErr: true},
		{name: "runtime rules verified false", mutate: func(s map[string]any) { s["mihomo_runtime_rules_verified"] = false }},
		{name: "runtime rules readback true without generation attestation", mutate: func(s map[string]any) { s["mihomo_runtime_rules_readback"] = true }},
		{name: "runtime rules readback false", mutate: func(s map[string]any) { s["mihomo_runtime_rules_readback"] = false }},
		{name: "runtime rules readback wrong type", mutate: func(s map[string]any) { s["mihomo_runtime_rules_readback"] = "yes" }, wantErr: true},
		{name: "runtime rules verification wrong type", mutate: func(s map[string]any) { s["mihomo_runtime_rules_verified"] = "yes" }, wantErr: true},
		{name: "runtime config hash valid", mutate: func(s map[string]any) { s["runtime_config_sha256"] = strings.Repeat("b", 64) }},
		{name: "runtime config hash invalid", mutate: func(s map[string]any) { s["runtime_config_sha256"] = "abc" }, wantErr: true},
		{name: "runtime config hash wrong type", mutate: func(s map[string]any) { s["runtime_config_sha256"] = true }, wantErr: true},
		{name: "healthy without version", mutate: func(s map[string]any) { s["mihomo_version"] = "" }, wantErr: true},
		{name: "wrong healthy type", mutate: func(s map[string]any) { s["mihomo_healthy"] = "true" }, wantErr: true},
		{name: "negative counter", mutate: func(s map[string]any) { s["upload_total"] = float64(-1) }, wantErr: true},
		{name: "fractional counter", mutate: func(s map[string]any) { s["download_total"] = float64(1.5) }, wantErr: true},
		{name: "wrong connections type", mutate: func(s map[string]any) { s["connections"] = "many" }, wantErr: true},
		{name: "invalid hash", mutate: func(s map[string]any) { s["config_sha256"] = "abc" }, wantErr: true},
		{name: "oversized error", mutate: func(s map[string]any) { s["last_error"] = strings.Repeat("x", agentWSMaxErrorBytes+1) }, wantErr: true},
		{name: "missing field", mutate: func(s map[string]any) { delete(s, "connections") }, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status := valid()
			tt.mutate(status)
			err := validateAgentWSStatus(status)
			if (err != nil) != tt.wantErr {
				t.Fatalf("validateAgentWSStatus() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestAgentWebSocketDoesNotPersistInvalidStatus(t *testing.T) {
	app, code, token := websocketTestApp(t)
	server := httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()

	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):], header)
	if err != nil {
		t.Fatalf("dial authenticated WebSocket: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var welcome map[string]any
	if err := conn.ReadJSON(&welcome); err != nil {
		t.Fatalf("read welcome: %v", err)
	}
	status := map[string]any{
		"mihomo_version": "v1.19.3",
		"mihomo_healthy": true,
		"upload_total":   float64(12),
		"download_total": float64(34),
		"upload_speed":   float64(1),
		"download_speed": float64(2),
		"connections":    "many",
		"config_sha256":  strings.Repeat("a", 64),
		"last_error":     "",
	}
	if err := conn.WriteJSON(map[string]any{"type": "heartbeat", "id": "hb-invalid", "status": status}); err != nil {
		t.Fatalf("send invalid heartbeat: %v", err)
	}
	var response map[string]any
	if err := conn.ReadJSON(&response); err != nil {
		t.Fatalf("read validation response: %v", err)
	}
	if response["type"] != "error" || response["id"] != "hb-invalid" {
		t.Fatalf("unexpected validation response: %#v", response)
	}
	settings, err := app.store.GetSettings()
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if settings["agent_status_"+code] != "" || settings["agent_lastseen_"+code] != "" {
		t.Fatal("invalid heartbeat must not be persisted")
	}
}

func TestHTTPAgentHeartbeatRejectsMissingRequiredFields(t *testing.T) {
	app, code, token := websocketTestApp(t)
	body := strings.NewReader(`{"mihomo_version":"v1.19.3","mihomo_healthy":true}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/heartbeat", body)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	app.handleAgentHeartbeat(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "心跳缺少必需字段") {
		t.Fatalf("response should explain missing heartbeat field, got %s", rec.Body.String())
	}
	settings, err := app.store.GetSettings()
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if settings["agent_status_"+code] != "" || settings["agent_lastseen_"+code] != "" {
		t.Fatal("invalid HTTP heartbeat must not be persisted")
	}
}

func TestHTTPAgentHeartbeatAcceptsCompleteTelemetry(t *testing.T) {
	app, code, token := websocketTestApp(t)
	status := map[string]any{
		"hostname":       "edge-node-01",
		"os":             "linux",
		"arch":           "amd64",
		"mihomo_version": "v1.19.3",
		"mihomo_healthy": true,
		"upload_total":   float64(12),
		"download_total": float64(34),
		"upload_speed":   float64(1),
		"download_speed": float64(2),
		"connections":    float64(3),
		"config_sha256":  strings.Repeat("a", 64),
		"last_error":     "",
	}
	body, err := json.Marshal(status)
	if err != nil {
		t.Fatalf("marshal status: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/heartbeat", strings.NewReader(string(body)))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	app.handleAgentHeartbeat(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	settings, err := app.store.GetSettings()
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	var persisted map[string]any
	if err := json.Unmarshal([]byte(settings["agent_status_"+code]), &persisted); err != nil {
		t.Fatalf("decode persisted status: %v", err)
	}
	if persisted["received_at"] == nil || persisted["mihomo_version"] != "v1.19.3" {
		t.Fatalf("complete heartbeat not persisted correctly: %#v", persisted)
	}
}

// TestAgentTelemetrySequenceClearedWhenOfflineBindingIsRevoked verifies that
// sequence state is removed even when the Agent has no active WebSocket session.
func TestAgentTelemetrySequenceClearedWhenOfflineBindingIsRevoked(t *testing.T) {
	app, code, _ := websocketTestApp(t)
	app.agentTelemetrySeq = map[string]uint64{code: 42}

	revokeReq := httptest.NewRequest(http.MethodDelete, "/api/v1/agents?code="+code, nil)
	revokeRec := httptest.NewRecorder()
	app.handleDeleteAgent(revokeRec, revokeReq)
	if revokeRec.Code != http.StatusOK {
		t.Fatalf("revoke status = %d, want 200; body=%s", revokeRec.Code, revokeRec.Body.String())
	}
	if _, ok := app.agentTelemetrySeq[code]; ok {
		t.Fatalf("offline Agent telemetry sequence was retained after revocation: %#v", app.agentTelemetrySeq)
	}
	if _, ok := app.agentWSConnections[code]; ok {
		t.Fatal("offline Agent unexpectedly had an active WebSocket session")
	}
}

// TestAgentWebSocketCannotPersistHeartbeatAfterAuthorizationRevocation verifies
// that deleting an Agent binding invalidates its already-open WebSocket session.
func TestAgentWebSocketHostEgressAckRoundTripPersistsExactTuple(t *testing.T) {
	app, code, token := websocketTestApp(t)
	configHash := strings.Repeat("a",64)
	transaction := agentWSConfigTransaction{
		ID:"config-host-e2e",Generation:3,DesiredSHA256:configHash,AppliedSHA256:configHash,
		State:"activated",ApplyState:"applied",
	}
	raw,err:=json.Marshal(transaction)
	if err!=nil { t.Fatal(err) }
	if err:=app.store.UpdateSettings(map[string]string{"agent_config_transaction_"+code:string(raw)});err!=nil { t.Fatal(err) }

	server:=httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()
	header:=http.Header{}
	header.Set("Authorization","Bearer "+token)
	conn,_,err:=websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):],header)
	if err!=nil { t.Fatalf("dial Agent WebSocket: %v",err) }
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(3*time.Second))
	var welcome map[string]any
	if err:=conn.ReadJSON(&welcome);err!=nil || welcome["type"]!="welcome" {
		t.Fatalf("read welcome: %#v err=%v",welcome,err)
	}
	now:=time.Now().Unix()
	message:=map[string]any{
		"type":"host_egress.ack","id":transaction.ID,"config_generation":transaction.Generation,
		"host_egress_transaction_id":"heg-1-0123456789abcdef0123456789abcdef",
		"host_egress_generation":uint64(1),"host_egress_state":"acknowledged",
		"host_attestation_sha256":strings.Repeat("b",64),
		"network_identity_sha256":strings.Repeat("c",64),
		"runtime_config_sha256":configHash,
		"nft_expected_sha256":strings.Repeat("d",64),
		"nft_readback_sha256":strings.Repeat("d",64),
		"host_egress_observed_at":now-20,"host_egress_expires_at":now+100,
	}
	if err:=conn.WriteJSON(message);err!=nil { t.Fatalf("send Host Egress ACK: %v",err) }
	var response map[string]any
	if err:=conn.ReadJSON(&response);err!=nil { t.Fatalf("read Host Egress ACK confirmation: %v",err) }
	if response["type"]!="host_egress.acknowledged" || response["id"]!=transaction.ID ||
		response["config_generation"]!=float64(transaction.Generation) ||
		response["host_egress_generation"]!=float64(1) || response["state"]!="acknowledged" || response["ok"]!=true {
		t.Fatalf("unexpected Host Egress ACK confirmation: %#v",response)
	}
	settings,err:=app.store.GetSettings()
	if err!=nil { t.Fatal(err) }
	var saved agentWSConfigTransaction
	if err:=json.Unmarshal([]byte(settings["agent_config_transaction_"+code]),&saved);err!=nil { t.Fatal(err) }
	if saved.HostEgressTransactionID != message["host_egress_transaction_id"] ||
		saved.HostEgressGeneration != 1 || saved.HostEgressState != "acknowledged" ||
		saved.HostAttestationSHA256 != message["host_attestation_sha256"] ||
		saved.NetworkIdentitySHA256 != message["network_identity_sha256"] ||
		saved.RuntimeConfigSHA256 != message["runtime_config_sha256"] ||
		saved.NFTExpectedSHA256 != message["nft_expected_sha256"] ||
		saved.NFTReadbackSHA256 != message["nft_readback_sha256"] ||
		saved.HostEgressObservedAt != message["host_egress_observed_at"] ||
		saved.HostEgressExpiresAt != message["host_egress_expires_at"] {
		t.Fatalf("Server did not persist the exact ACK tuple: %+v", saved)
	}
}

func TestAgentWebSocketCannotPersistHeartbeatAfterAuthorizationRevocation(t *testing.T) {
	app, code, token := websocketTestApp(t)
	app.agentTelemetryPersistAt = map[string]time.Time{code: time.Now()}
	app.agentTelemetryLogAt = map[string]time.Time{code: time.Now()}
	server := httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()

	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):], header)
	if err != nil {
		t.Fatalf("dial authenticated WebSocket: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var welcome map[string]any
	if err := conn.ReadJSON(&welcome); err != nil {
		t.Fatalf("read welcome: %v", err)
	}

	revokeReq := httptest.NewRequest(http.MethodDelete, "/api/v1/agents?code="+code, nil)
	revokeRec := httptest.NewRecorder()
	app.handleDeleteAgent(revokeRec, revokeReq)
	if revokeRec.Code != http.StatusOK {
		t.Fatalf("revoke status = %d, want 200; body=%s", revokeRec.Code, revokeRec.Body.String())
	}

	status := map[string]any{
		"mihomo_version": "v1.19.3",
		"mihomo_healthy": true,
		"upload_total":   float64(12),
		"download_total": float64(34),
		"upload_speed":   float64(1),
		"download_speed": float64(2),
		"connections":    float64(3),
		"config_sha256":  strings.Repeat("a", 64),
		"last_error":     "",
	}
	if err := conn.WriteJSON(map[string]any{"type": "heartbeat", "id": "hb-revoked", "status": status}); err != nil {
		t.Fatalf("send heartbeat after revocation: %v", err)
	}
	if _, _, err := conn.ReadMessage(); !websocket.IsCloseError(err, websocket.CloseNormalClosure) {
		t.Fatalf("revoked WebSocket should close cleanly, got %v", err)
	}

	settings, err := app.store.GetSettings()
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if settings["agent_status_"+code] != "" || settings["agent_lastseen_"+code] != "" {
		t.Fatalf("revoked Agent heartbeat was persisted: %#v", settings)
	}
	if _, ok := app.agentTelemetryPersistAt[code]; ok {
		t.Fatal("revoked Agent telemetry persistence timestamp was retained")
	}
	if _, ok := app.agentTelemetryLogAt[code]; ok {
		t.Fatal("revoked Agent telemetry log timestamp was retained")
	}
}

// TestHTTPAgentHeartbeatRejectsRevokedAuthorization verifies that a previously
// issued token cannot continue writing telemetry after its machine binding is removed.
func TestHTTPAgentHeartbeatRejectsRevokedAuthorization(t *testing.T) {
	app, code, token := websocketTestApp(t)
	revokeReq := httptest.NewRequest(http.MethodDelete, "/api/v1/agents?code="+code, nil)
	revokeRec := httptest.NewRecorder()
	app.handleDeleteAgent(revokeRec, revokeReq)
	if revokeRec.Code != http.StatusOK {
		t.Fatalf("revoke status = %d, want 200; body=%s", revokeRec.Code, revokeRec.Body.String())
	}

	status := map[string]any{
		"mihomo_version": "v1.19.3",
		"mihomo_healthy": true,
		"upload_total":   float64(12),
		"download_total": float64(34),
		"upload_speed":   float64(1),
		"download_speed": float64(2),
		"connections":    float64(3),
		"config_sha256":  strings.Repeat("a", 64),
		"last_error":     "",
	}
	body, err := json.Marshal(status)
	if err != nil {
		t.Fatalf("marshal status: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/heartbeat", strings.NewReader(string(body)))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	app.handleAgentHeartbeat(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("heartbeat status = %d, want 401; body=%s", rec.Code, rec.Body.String())
	}
	settings, err := app.store.GetSettings()
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if settings["agent_status_"+code] != "" || settings["agent_lastseen_"+code] != "" {
		t.Fatalf("revoked HTTP heartbeat was persisted: %#v", settings)
	}
}

func TestAgentWebSocketCommandRequestReturnsNoneWhenQueueEmpty(t *testing.T) {
	app, _, token := websocketTestApp(t)
	server := httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()

	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):], header)
	if err != nil {
		t.Fatalf("dial authenticated WebSocket: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var welcome map[string]any
	if err := conn.ReadJSON(&welcome); err != nil {
		t.Fatalf("read welcome: %v", err)
	}
	if err := conn.WriteJSON(map[string]any{"type": "command.request", "id": "cmd-poll-1"}); err != nil {
		t.Fatalf("request command: %v", err)
	}
	var response map[string]any
	if err := conn.ReadJSON(&response); err != nil {
		t.Fatalf("read command response: %v", err)
	}
	if response["type"] != "command.none" || response["id"] != "cmd-poll-1" {
		t.Fatalf("unexpected command response: %#v", response)
	}
}

func TestAgentWebSocketDeliversAndAcknowledgesPendingCommand(t *testing.T) {
	app, code, token := websocketTestApp(t)
	pending := map[string]string{
		"id":   "cmd-test-1",
		"type": "update_mihomo",
	}
	raw, err := json.Marshal(pending)
	if err != nil {
		t.Fatalf("marshal pending command: %v", err)
	}
	if err := app.store.UpdateSettings(map[string]string{"agent_command_" + code: string(raw)}); err != nil {
		t.Fatalf("queue pending command: %v", err)
	}

	server := httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()
	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):], header)
	if err != nil {
		t.Fatalf("dial authenticated WebSocket: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))

	var welcome map[string]any
	if err := conn.ReadJSON(&welcome); err != nil {
		t.Fatalf("read welcome: %v", err)
	}
	if err := conn.WriteJSON(map[string]any{"type": "command.request", "id": "poll-1"}); err != nil {
		t.Fatalf("request command: %v", err)
	}
	var delivered map[string]any
	if err := conn.ReadJSON(&delivered); err != nil {
		t.Fatalf("read delivered command: %v", err)
	}
	if delivered["type"] != "command.deliver" || delivered["id"] != "poll-1" {
		t.Fatalf("unexpected command envelope: %#v", delivered)
	}
	command, ok := delivered["command"].(map[string]any)
	if !ok || command["id"] != "cmd-test-1" || command["type"] != "update_mihomo" {
		t.Fatalf("unexpected delivered command: %#v", delivered["command"])
	}

	if err := conn.WriteJSON(map[string]any{
		"type": "command.ack", "id": "cmd-test-1",
		"command_status": "success", "message": "test completed",
	}); err != nil {
		t.Fatalf("send command ACK: %v", err)
	}
	var ack map[string]any
	if err := conn.ReadJSON(&ack); err != nil {
		t.Fatalf("read ACK confirmation: %v", err)
	}
	if ack["type"] != "command.acknowledged" || ack["id"] != "cmd-test-1" || ack["ok"] != true {
		t.Fatalf("unexpected ACK confirmation: %#v", ack)
	}

	settings, err := app.store.GetSettings()
	if err != nil {
		t.Fatalf("read persisted command result: %v", err)
	}
	if settings["agent_command_"+code] != "" {
		t.Fatalf("acknowledged command remains queued: %s", settings["agent_command_"+code])
	}
	var result map[string]any
	if err := json.Unmarshal([]byte(settings["agent_command_result_"+code]), &result); err != nil {
		t.Fatalf("decode persisted command result: %v", err)
	}
	if result["id"] != "cmd-test-1" || result["status"] != "success" || result["message"] != "test completed" {
		t.Fatalf("unexpected persisted command result: %#v", result)
	}
}

func TestAgentWebSocketConfigSyncAndUnchangedHash(t *testing.T) {
	app, code, token := websocketTestApp(t)
	configYAML := strings.TrimSpace("allow-lan: true\nmixed-port: 7890\nsecret: test-secret\ntun:\n  enable: true\ndns:\n  enable: true\n")
	if err := app.store.SaveNodeConfig(code, configYAML); err != nil {
		t.Fatalf("save node config: %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()

	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):], header)
	if err != nil {
		t.Fatalf("dial authenticated WebSocket: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))

	var welcome map[string]any
	if err := conn.ReadJSON(&welcome); err != nil {
		t.Fatalf("read welcome: %v", err)
	}
	if welcome["type"] != "welcome" {
		t.Fatalf("welcome type = %#v, want welcome", welcome["type"])
	}

	requestID := "config-request-1"
	if err := conn.WriteJSON(map[string]any{
		"type": "config.request", "id": requestID, "config_sha256": "",
	}); err != nil {
		t.Fatalf("request initial config: %v", err)
	}
	var first map[string]any
	if err := conn.ReadJSON(&first); err != nil {
		t.Fatalf("read initial config response: %v", err)
	}
	expectedYAML, err := normalizeAgentProxyConfig(configYAML)
	if err != nil {
		t.Fatalf("normalize expected Agent config: %v", err)
	}
	expectedYAML, err = applyAgentRuntimeDNS(expectedYAML, false)
	if err != nil {
		t.Fatalf("apply expected SmartDNS fallback: %v", err)
	}
	sum := sha256.Sum256([]byte(expectedYAML))
	expectedHash := hex.EncodeToString(sum[:])
	if first["type"] != "config.sync" || first["id"] != requestID ||
		first["sha256"] != expectedHash || first["yaml"] != expectedYAML {
		t.Fatalf("unexpected initial config response: %#v", first)
	}

	// Complete both durable phases before requesting the next snapshot. The
	// controller intentionally rejects a new request while the prior generation
	// is still awaiting its Activated receipt.
	generation, ok := first["config_generation"].(float64)
	if !ok || generation < 1 {
		t.Fatalf("config sync response lacks a positive generation: %#v", first)
	}
	acknowledgeConfigSyncForTest(t, conn, first)

	// A reset Agent has lost its local generation. It must not receive a new
	// generation from config.request alone; an administrator explicitly reapplies
	// the saved policy before the Server authorizes the recovery transaction.
	if err := app.authorizeAgentConfigApply(code); err != nil {
		t.Fatalf("authorize explicit Apply after Agent reset: %v", err)
	}
	if err := conn.WriteJSON(map[string]any{
		"type": "config.request", "id": "config-request-after-reset",
		"config_sha256": expectedHash, "active_config_generation": uint64(0),
	}); err != nil {
		t.Fatalf("request config after Agent reset: %v", err)
	}
	var afterReset map[string]any
	if err := conn.ReadJSON(&afterReset); err != nil {
		t.Fatalf("read config response after Agent reset: %v", err)
	}
	if afterReset["type"] != "config.sync" || afterReset["yaml"] != expectedYAML {
		t.Fatalf("reset Agent must receive a full config.sync despite matching bytes: %#v", afterReset)
	}
	resetGeneration, ok := afterReset["config_generation"].(float64)
	if !ok || resetGeneration <= generation {
		t.Fatalf("reset Agent must receive a new generation: first=%v reset=%#v", generation, afterReset)
	}
	acknowledgeConfigSyncForTest(t, conn, afterReset)

	if err := conn.WriteJSON(map[string]any{
		"type": "config.request", "id": "config-request-2", "config_sha256": expectedHash,
		"active_config_generation": uint64(resetGeneration),
	}); err != nil {
		t.Fatalf("request unchanged config: %v", err)
	}
	var second map[string]any
	if err := conn.ReadJSON(&second); err != nil {
		t.Fatalf("read unchanged config response: %v", err)
	}
	if second["type"] != "config.unchanged" || second["id"] != "config-request-2" ||
		second["sha256"] != expectedHash {
		t.Fatalf("unexpected unchanged config response: %#v", second)
	}

	secondGeneration, ok := second["config_generation"].(float64)
	if !ok || secondGeneration != resetGeneration {
		t.Fatalf("unchanged response must retain active generation: active=%v second=%#v", resetGeneration, second)
	}
	if err := conn.WriteJSON(map[string]any{
		"type": "config.ack", "id": "config-request-2", "config_generation": uint64(secondGeneration),
		"apply_state": "unchanged", "applied_sha256": expectedHash,
		"smartdns_applied_sha256": "", "rollback_state": "none",
	}); err != nil {
		t.Fatalf("send unchanged config ACK: %v", err)
	}
	var unchangedACK map[string]any
	if err := conn.ReadJSON(&unchangedACK); err != nil {
		t.Fatalf("read unchanged config ACK confirmation: %v", err)
	}
	if unchangedACK["type"] != "config.acknowledged" || unchangedACK["id"] != "config-request-2" {
		t.Fatalf("unexpected unchanged config ACK confirmation: %#v", unchangedACK)
	}

	settings, err := app.store.GetSettings()
	if err != nil {
		t.Fatalf("read settings: %v", err)
	}
	if settings["agent_lastseen_"+code] != "" {
		t.Fatalf("config request must not refresh heartbeat last-seen timestamp: %q", settings["agent_lastseen_"+code])
	}
	if settings["agent_config_requested_at_"+code] == "" {
		t.Fatal("config request timestamp was not persisted separately")
	}
}

func TestAgentWebSocketReplaysDurableConfigACKAfterResponseLoss(t *testing.T) {
	app, code, token := websocketTestApp(t)
	configYAML := "allow-lan: true\nmixed-port: 7890\nsecret: replay-secret\ntun:\n  enable: true\ndns:\n  enable: true\n"
	if err := app.store.SaveNodeConfig(code, configYAML); err != nil { t.Fatalf("save node config: %v", err) }
	server := httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()
	dial := func() *websocket.Conn {
		header := http.Header{}
		header.Set("Authorization", "Bearer "+token)
		conn, _, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):], header)
		if err != nil { t.Fatalf("dial authenticated WebSocket: %v", err) }
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		var welcome map[string]any
		if err := conn.ReadJSON(&welcome); err != nil || welcome["type"] != "welcome" { t.Fatalf("read welcome: %#v err=%v", welcome, err) }
		return conn
	}
	const requestID = "config-ack-response-lost"
	first := dial()
	if err := first.WriteJSON(map[string]any{"type":"config.request","id":requestID,"config_sha256":""}); err != nil { t.Fatalf("request initial config: %v",err) }
	var syncPayload map[string]any
	if err := first.ReadJSON(&syncPayload); err != nil { t.Fatalf("read initial config: %v",err) }
	if syncPayload["type"] != "config.sync" { t.Fatalf("expected config.sync, got %#v",syncPayload) }
	generation, ok := syncPayload["config_generation"].(float64)
	if !ok || generation == 0 { t.Fatalf("missing config generation: %#v",syncPayload) }
	if err := first.WriteJSON(map[string]any{
		"type":"config.ack","id":requestID,"config_generation":uint64(generation),
		"apply_state":"applied","applied_sha256":syncPayload["sha256"],
		"smartdns_applied_sha256":syncPayload["smartdns_sha256"],"rollback_state":"none",
	}); err != nil { t.Fatalf("send config ACK: %v",err) }
	// Wait for durable persistence, then close without reading config.acknowledged.
	deadline := time.Now().Add(3*time.Second)
	for {
		settings, err := app.store.GetSettings()
		if err != nil { t.Fatal(err) }
		var transaction agentWSConfigTransaction
		if err := json.Unmarshal([]byte(settings["agent_config_transaction_"+code]),&transaction); err != nil { t.Fatalf("decode persisted transaction: %v",err) }
		if transaction.State == "applied" { break }
		if time.Now().After(deadline) { t.Fatal("Master did not persist Applied ACK before timeout") }
		time.Sleep(10*time.Millisecond)
	}
	_ = first.Close()
	second := dial()
	defer second.Close()
	if err := second.WriteJSON(map[string]any{"type":"config.request","id":requestID,"config_sha256":syncPayload["sha256"]}); err != nil { t.Fatalf("retry original config request: %v",err) }
	var recovered map[string]any
	if err := second.ReadJSON(&recovered); err != nil { t.Fatalf("read recovered ACK response: %v",err) }
	if recovered["type"] != "config.acknowledged" || recovered["id"] != requestID ||
		recovered["config_generation"] != generation || recovered["apply_state"] != "acknowledged" ||
		recovered["applied_sha256"] != syncPayload["sha256"] || recovered["ok"] != true {
		t.Fatalf("Master did not replay the durable Applied ACK receipt: %#v",recovered)
	}
	settings, err := app.store.GetSettings()
	if err != nil { t.Fatal(err) }
	var transaction agentWSConfigTransaction
	if err := json.Unmarshal([]byte(settings["agent_config_transaction_"+code]),&transaction); err != nil { t.Fatal(err) }
	if transaction.State != "applied" || transaction.ID != requestID || transaction.Generation != uint64(generation) {
		t.Fatalf("recovery mutated the persisted transaction: %#v",transaction)
	}
}

func TestAgentWebSocketReplaysDurableActivatedReceiptAfterResponseLoss(t *testing.T) {
	app, code, token := websocketTestApp(t)
	const requestID = "activated-ack-response-lost"
	policyHash := strings.Repeat("a", 64)
	transaction := agentWSConfigTransaction{
		ID: requestID, Generation: 17, DesiredSHA256: policyHash,
		State: "applied", ApplyState: "applied", AppliedSHA256: policyHash,
	}
	raw, err := json.Marshal(transaction)
	if err != nil { t.Fatal(err) }
	if err := app.store.UpdateSettings(map[string]string{"agent_config_transaction_"+code: string(raw)}); err != nil {
		t.Fatalf("persist Applied transaction: %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()
	dial := func() *websocket.Conn {
		header := http.Header{}
		header.Set("Authorization", "Bearer "+token)
		conn, _, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):], header)
		if err != nil { t.Fatalf("dial authenticated WebSocket: %v", err) }
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		var welcome map[string]any
		if err := conn.ReadJSON(&welcome); err != nil || welcome["type"] != "welcome" {
			t.Fatalf("read welcome: %#v err=%v", welcome, err)
		}
		return conn
	}
	receipt := map[string]any{
		"type": "config.activated", "id": requestID, "config_generation": uint64(17),
		"applied_sha256": policyHash, "smartdns_applied_sha256": "",
	}
	first := dial()
	if err := first.WriteJSON(receipt); err != nil { t.Fatalf("send first Activated receipt: %v", err) }
	// Wait until the Master has durably committed Activated, then drop the
	// connection without consuming its acknowledgement to model response loss.
	deadline := time.Now().Add(3 * time.Second)
	var activatedAt int64
	for {
		settings, err := app.store.GetSettings()
		if err != nil { t.Fatal(err) }
		var current agentWSConfigTransaction
		if err := json.Unmarshal([]byte(settings["agent_config_transaction_"+code]), &current); err != nil {
			t.Fatalf("decode persisted transaction: %v", err)
		}
		if current.State == "activated" {
			activatedAt = current.ActivatedAt
			break
		}
		if time.Now().After(deadline) { t.Fatal("Master did not persist Activated receipt before timeout") }
		time.Sleep(10 * time.Millisecond)
	}
	_ = first.Close()

	second := dial()
	defer second.Close()
	if err := second.WriteJSON(receipt); err != nil { t.Fatalf("retry original Activated receipt: %v", err) }
	var recovered map[string]any
	if err := second.ReadJSON(&recovered); err != nil { t.Fatalf("read replayed Activated acknowledgement: %v", err) }
	if recovered["type"] != "config.activated.acknowledged" || recovered["id"] != requestID ||
		recovered["config_generation"] != float64(17) || recovered["ok"] != true {
		t.Fatalf("Master did not acknowledge identical Activated retry: %#v", recovered)
	}
	settings, err := app.store.GetSettings()
	if err != nil { t.Fatal(err) }
	var current agentWSConfigTransaction
	if err := json.Unmarshal([]byte(settings["agent_config_transaction_"+code]), &current); err != nil { t.Fatal(err) }
	if current.State != "activated" || current.ActivatedAt != activatedAt || current.Generation != 17 || current.ID != requestID {
		t.Fatalf("identical Activated retry mutated durable transaction: %#v (first activated_at=%d)", current, activatedAt)
	}
}

func TestAgentWebSocketCannotReadConfigAfterAuthorizationRevocation(t *testing.T) {
	app, code, token := websocketTestApp(t)
	const configYAML = "mixed-port: 7890\nsecret: retained-secret\n"
	if err := app.store.SaveNodeConfig(code, configYAML); err != nil {
		t.Fatalf("save node config: %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()

	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):], header)
	if err != nil {
		t.Fatalf("dial authenticated WebSocket: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var welcome map[string]any
	if err := conn.ReadJSON(&welcome); err != nil {
		t.Fatalf("read welcome: %v", err)
	}

	revokeReq := httptest.NewRequest(http.MethodDelete, "/api/v1/agents?code="+code, nil)
	revokeRec := httptest.NewRecorder()
	app.handleDeleteAgent(revokeRec, revokeReq)
	if revokeRec.Code != http.StatusOK {
		t.Fatalf("revoke status = %d, want 200; body=%s", revokeRec.Code, revokeRec.Body.String())
	}

	if err := conn.WriteJSON(map[string]any{"type": "config.request", "id": "cfg-after-revoke"}); err != nil {
		t.Fatalf("send config request after revocation: %v", err)
	}
	if _, _, err := conn.ReadMessage(); !websocket.IsCloseError(err, websocket.CloseNormalClosure) {
		t.Fatalf("revoked Agent connection should close before config delivery, got %v", err)
	}
}

func TestAgentWebSocketSupersededConnectionCannotReadPendingCommand(t *testing.T) {
	app, code, token := websocketTestApp(t)
	pending := `{"id":"cmd-current","type":"update_mihomo"}`
	if err := app.store.UpdateSettings(map[string]string{"agent_command_" + code: pending}); err != nil {
		t.Fatalf("seed pending command: %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()

	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	dial := func() *websocket.Conn {
		t.Helper()
		conn, _, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):], header)
		if err != nil {
			t.Fatalf("dial authenticated WebSocket: %v", err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var welcome map[string]any
		if err := conn.ReadJSON(&welcome); err != nil {
			conn.Close()
			t.Fatalf("read welcome: %v", err)
		}
		return conn
	}
	oldConn := dial()
	defer oldConn.Close()
	newConn := dial()
	defer newConn.Close()

	if err := oldConn.WriteJSON(map[string]any{"type": "command.request", "id": "old-connection"}); err != nil {
		t.Fatalf("send command request on superseded connection: %v", err)
	}
	if _, _, err := oldConn.ReadMessage(); !websocket.IsCloseError(err, websocket.CloseNormalClosure) {
		t.Fatalf("superseded connection should close before command delivery, got %v", err)
	}
}

// TestAgentWebSocketHeartbeatRevalidatesAuthorizationAfterBindingRemoval covers
// the in-flight handshake/revocation window: the socket generation still matches,
// but the Agent binding has already been removed.
func TestAgentWebSocketHeartbeatRevalidatesAuthorizationAfterBindingRemoval(t *testing.T) {
	app, code, token := websocketTestApp(t)
	server := httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()

	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):], header)
	if err != nil {
		t.Fatalf("dial authenticated WebSocket: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var welcome map[string]any
	if err := conn.ReadJSON(&welcome); err != nil {
		t.Fatalf("read welcome: %v", err)
	}

	// SmartDNS configuration is private node state and must be removed with the credential.
	if err := app.store.UpdateSettings(map[string]string{"smartdns_config_" + code: "private resolver config"}); err != nil {
		t.Fatalf("seed SmartDNS config: %v", err)
	}
	// Simulate binding removal after handshake authentication but before the
	// connection-generation invalidation becomes visible to this socket.
	if err := app.store.DeleteAgentBinding(code); err != nil {
		t.Fatalf("DeleteAgentBinding: %v", err)
	}
	status := map[string]any{
		"mihomo_version": "v1.19.3",
		"mihomo_healthy": true,
		"upload_total":   float64(12),
		"download_total": float64(34),
		"upload_speed":   float64(1),
		"download_speed": float64(2),
		"connections":    float64(3),
		"config_sha256":  strings.Repeat("a", 64),
		"last_error":     "",
	}
	if err := conn.WriteJSON(map[string]any{"type": "heartbeat", "id": "hb-revocation-race", "status": status}); err != nil {
		t.Fatalf("send heartbeat after binding removal: %v", err)
	}
	var response map[string]any
	if err := conn.ReadJSON(&response); err != nil {
		t.Fatalf("read response after binding removal: %v", err)
	}
	if response["type"] != "error" || !strings.Contains(response["message"].(string), "授权") {
		t.Fatalf("revoked WebSocket heartbeat should fail authorization, got %#v", response)
	}

	settings, err := app.store.GetSettings()
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if settings["agent_status_"+code] != "" || settings["agent_lastseen_"+code] != "" {
		t.Fatalf("heartbeat after binding removal was persisted: %#v", settings)
	}
	if settings["smartdns_config_"+code] != "" {
		t.Fatalf("SmartDNS config survived Agent binding revocation: %#v", settings)
	}
}

func TestLegacyHTTPAgentEndpointsRejectRevokedBinding(t *testing.T) {
	app, code, token := websocketTestApp(t)
	if err := app.store.UpdateSettings(map[string]string{
		"agent_command_" + code: `{"id":"cmd-after-revoke","type":"update_mihomo"}`,
	}); err != nil {
		t.Fatalf("seed pending command: %v", err)
	}

	revokeReq := httptest.NewRequest(http.MethodDelete, "/api/v1/agents?code="+code, nil)
	revokeRec := httptest.NewRecorder()
	app.handleDeleteAgent(revokeRec, revokeReq)
	if revokeRec.Code != http.StatusOK {
		t.Fatalf("revoke status = %d, want 200; body=%s", revokeRec.Code, revokeRec.Body.String())
	}

	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
	}{
		{name: "config", handler: app.handleAgentConfig},
		{name: "command", handler: app.handleAgentCommand},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/agent/"+tc.name, nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			tc.handler(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401; body=%s", rec.Code, rec.Body.String())
			}
		})
	}

	settings, err := app.store.GetSettings()
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if settings["agent_lastseen_"+code] != "" || settings["agent_command_"+code] != "" {
		t.Fatalf("revoked Agent state was recreated or command remained: %#v", settings)
	}
}

// TestAgentWebSocketSupportsMultipleRuntimeOperationsOnOneSession protects the
// persistent-session contract: heartbeat, config sync, command delivery, and ACK
// must work sequentially without opening a replacement connection.
func TestAgentWebSocketSupportsMultipleRuntimeOperationsOnOneSession(t *testing.T) {
	app, code, token := websocketTestApp(t)
	configYAML := strings.TrimSpace("allow-lan: true\nmixed-port: 7890\nsecret: test-secret\ntun:\n  enable: true\ndns:\n  enable: true\n")
	if err := app.store.SaveNodeConfig(code, configYAML); err != nil {
		t.Fatalf("save node config: %v", err)
	}
	pending, err := json.Marshal(map[string]string{"id": "cmd-session-1", "type": "update_mihomo"})
	if err != nil {
		t.Fatalf("marshal pending command: %v", err)
	}
	if err := app.store.UpdateSettings(map[string]string{"agent_command_" + code: string(pending)}); err != nil {
		t.Fatalf("queue pending command: %v", err)
	}

	server := httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()
	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):], header)
	if err != nil {
		t.Fatalf("dial authenticated WebSocket: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))

	var welcome map[string]any
	if err := conn.ReadJSON(&welcome); err != nil || welcome["type"] != "welcome" {
		t.Fatalf("read welcome: payload=%#v err=%v", welcome, err)
	}

	status := map[string]any{
		"mihomo_version": "v1.19.3", "mihomo_healthy": true,
		"upload_total": float64(12), "download_total": float64(34),
		"upload_speed": float64(1), "download_speed": float64(2),
		"connections": float64(3), "config_sha256": strings.Repeat("a", 64),
		"last_error": "",
	}
	if err := conn.WriteJSON(map[string]any{"type": "heartbeat", "id": "hb-session-1", "status": status}); err != nil {
		t.Fatalf("send heartbeat: %v", err)
	}
	var heartbeatAck map[string]any
	if err := conn.ReadJSON(&heartbeatAck); err != nil {
		t.Fatalf("read heartbeat ACK: %v", err)
	}
	if heartbeatAck["type"] != "heartbeat.ack" || heartbeatAck["id"] != "hb-session-1" {
		t.Fatalf("unexpected heartbeat ACK: %#v", heartbeatAck)
	}

	if err := conn.WriteJSON(map[string]any{"type": "config.request", "id": "cfg-session-1", "config_sha256": ""}); err != nil {
		t.Fatalf("request config: %v", err)
	}
	var configResponse map[string]any
	if err := conn.ReadJSON(&configResponse); err != nil {
		t.Fatalf("read config response: %v", err)
	}
	expectedYAML, err := normalizeAgentProxyConfig(configYAML)
	if err != nil {
		t.Fatalf("normalize expected Agent config: %v", err)
	}
	expectedYAML, err = applyAgentRuntimeDNS(expectedYAML, false)
	if err != nil {
		t.Fatalf("apply expected SmartDNS fallback: %v", err)
	}
	if configResponse["type"] != "config.sync" || configResponse["id"] != "cfg-session-1" || configResponse["yaml"] != expectedYAML {
		t.Fatalf("unexpected config response: %#v", configResponse)
	}

	if err := conn.WriteJSON(map[string]any{"type": "command.request", "id": "poll-session-1"}); err != nil {
		t.Fatalf("request command: %v", err)
	}
	var commandResponse map[string]any
	if err := conn.ReadJSON(&commandResponse); err != nil {
		t.Fatalf("read command response: %v", err)
	}
	command, ok := commandResponse["command"].(map[string]any)
	if commandResponse["type"] != "command.deliver" || commandResponse["id"] != "poll-session-1" ||
		!ok || command["id"] != "cmd-session-1" {
		t.Fatalf("unexpected command response: %#v", commandResponse)
	}

	if err := conn.WriteJSON(map[string]any{
		"type": "command.ack", "id": "cmd-session-1",
		"command_status": "success", "message": "session test passed",
	}); err != nil {
		t.Fatalf("send command ACK: %v", err)
	}
	var commandAck map[string]any
	if err := conn.ReadJSON(&commandAck); err != nil {
		t.Fatalf("read command ACK confirmation: %v", err)
	}
	if commandAck["type"] != "command.acknowledged" || commandAck["id"] != "cmd-session-1" || commandAck["ok"] != true {
		t.Fatalf("unexpected command ACK confirmation: %#v", commandAck)
	}

	// The same socket must remain valid after all operations, not be superseded.
	if err := conn.WriteJSON(map[string]any{"type": "heartbeat", "id": "hb-session-2", "status": status}); err != nil {
		t.Fatalf("send second heartbeat on same session: %v", err)
	}
	var secondAck map[string]any
	if err := conn.ReadJSON(&secondAck); err != nil {
		t.Fatalf("read second heartbeat ACK: %v", err)
	}
	if secondAck["type"] != "heartbeat.ack" || secondAck["id"] != "hb-session-2" {
		t.Fatalf("unexpected second heartbeat ACK: %#v", secondAck)
	}
}

func TestQueueAgentMihomoUpdateValidatesAndPersistsCommand(t *testing.T) {
	app, _, _ := websocketTestApp(t)
	sha := strings.Repeat("a", 64)
	if err := app.queueAgentMihomoUpdate("ws_node_01", "v1.19.33", sha); err != nil {
		t.Fatalf("queueAgentMihomoUpdate: %v", err)
	}
	settings, err := app.store.GetSettings()
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	var command map[string]string
	if err := json.Unmarshal([]byte(settings["agent_command_ws_node_01"]), &command); err != nil {
		t.Fatalf("decode persisted command: %v", err)
	}
	if command["type"] != "update_mihomo" || command["version"] != "v1.19.33" || command["sha256"] != sha || command["id"] == "" {
		t.Fatalf("unexpected persisted command: %#v", command)
	}
	if err := app.queueAgentMihomoUpdate("ws_node_01", "v1.19.33", sha); err == nil || !strings.Contains(err.Error(), "已有待执行命令") {
		t.Fatalf("expected duplicate pending command rejection, got %v", err)
	}
}

func TestQueueAgentMihomoUpdateRejectsInvalidInputAndUnknownAgent(t *testing.T) {
	app, _, _ := websocketTestApp(t)
	cases := []struct {
		name, machineCode, version, sha string
	}{
		{name: "bad machine code", machineCode: "bad code", version: "v1.19.33", sha: strings.Repeat("a", 64)},
		{name: "bad version", machineCode: "ws_node_01", version: "latest", sha: strings.Repeat("a", 64)},
		{name: "bad sha", machineCode: "ws_node_01", version: "v1.19.33", sha: "deadbeef"},
		{name: "unknown agent", machineCode: "unknown", version: "v1.19.33", sha: strings.Repeat("a", 64)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := app.queueAgentMihomoUpdate(tc.machineCode, tc.version, tc.sha); err == nil {
				t.Fatal("expected invalid command to be rejected")
			}
		})
	}
}

// TestAgentWebSocketHeartbeatTTLAllowsLongKernelUpdate guards against the server
// closing an Agent session while a bounded Mihomo download/restart/health check is
// still running and the Agent cannot send another heartbeat until it finishes.
func TestSafeAgentWebSocketErrorRedactsSensitiveDetails(t *testing.T) {
	err := fmt.Errorf("open /opt/s5m-agent/data/config.yaml failed: token=abc123 secret: xyz789: YAML syntax error")
	got := safeAgentWebSocketError("读取节点配置", err)
	if !strings.Contains(got, "读取节点配置失败") || !strings.Contains(got, "YAML syntax error") {
		t.Fatalf("diagnostic lost useful error details: %q", got)
	}
	for _, secret := range []string{"abc123", "xyz789", "/opt/s5m-agent"} {
		if strings.Contains(got, secret) {
			t.Fatalf("diagnostic leaked sensitive value %q: %q", secret, got)
		}
	}
}

func TestSafeAgentWebSocketErrorHandlesEmptyErrorAndBoundsLength(t *testing.T) {
	if got := safeAgentWebSocketError("读取节点配置", nil); got != "读取节点配置失败: 未知错误" {
		t.Fatalf("empty error diagnostic = %q", got)
	}
	got := safeAgentWebSocketError("读取节点配置", fmt.Errorf("%s", strings.Repeat("x", 1000)))
	if len(got) > 650 {
		t.Fatalf("diagnostic exceeds safe bound: %d bytes", len(got))
	}
}

func TestAgentWebSocketHeartbeatTTLAllowsLongKernelUpdate(t *testing.T) {
	if agentWSHeartbeatTTL < 5*time.Minute {
		t.Fatalf("agent WebSocket heartbeat TTL = %s; want at least 5 minutes for kernel updates", agentWSHeartbeatTTL)
	}
}

func TestAckAgentWSCommandRedactsSensitiveResultBeforePersisting(t *testing.T) {
	app, code, _ := websocketTestApp(t)
	pending := `{"id":"cmd-redact","type":"update_mihomo"}`
	if err := app.store.UpdateSettings(map[string]string{"agent_command_" + code: pending}); err != nil {
		t.Fatalf("queue pending command: %v", err)
	}
	message := "token=super-secret failed at /tmp/private/config.yaml"
	if err := app.ackAgentWSCommand(code, "cmd-redact", "failed", message, ""); err != nil {
		t.Fatalf("ack command: %v", err)
	}
	settings, err := app.store.GetSettings()
	if err != nil {
		t.Fatalf("read command result: %v", err)
	}
	var result map[string]any
	if err := json.Unmarshal([]byte(settings["agent_command_result_"+code]), &result); err != nil {
		t.Fatalf("decode command result: %v", err)
	}
	got, _ := result["message"].(string)
	if strings.Contains(got, "super-secret") || strings.Contains(got, "/tmp/private/config.yaml") {
		t.Fatalf("sensitive command result was persisted unredacted: %q", got)
	}
	if !strings.Contains(got, "[已隐藏]") || !strings.Contains(got, "[路径已隐藏]") {
		t.Fatalf("command result lost redaction markers: %q", got)
	}
}

func TestSanitizeAgentWebSocketTextRedactsJSONCredentialsAndBearerTokens(t *testing.T) {
	input := `{"token":"json-secret","api_key":"key-secret"} Authorization: Bearer bearer-secret`
	got := sanitizeAgentWebSocketText(input)
	for _, secret := range []string{"json-secret", "key-secret", "bearer-secret"} {
		if strings.Contains(got, secret) {
			t.Fatalf("sensitive value %q remained in sanitized text: %q", secret, got)
		}
	}
	if strings.Count(got, "[已隐藏]") < 3 {
		t.Fatalf("expected JSON credentials and bearer token to be redacted: %q", got)
	}
}

func TestSanitizeAgentWebSocketTextRedactsQuotedCredentialsWithSpacesAndEscapes(t *testing.T) {
	input := `{"token":"secret with spaces","password":"value with \"quote\"","api_key": "key with spaces"} token='plain value with spaces' Authorization: Bearer bearer-secret`
	got := sanitizeAgentWebSocketText(input)
	for _, secret := range []string{"secret with spaces", "value with", "quote", "key with spaces", "plain value with spaces", "bearer-secret"} {
		if strings.Contains(got, secret) {
			t.Fatalf("sensitive value %q remained in sanitized text: %q", secret, got)
		}
	}
	if strings.Count(got, "[已隐藏]") < 4 {
		t.Fatalf("expected quoted JSON credentials and bearer token to be redacted: %q", got)
	}
}

func TestAgentWebSocketPersistsConfigSyncErrorInHeartbeat(t *testing.T) {
	app, code, token := websocketTestApp(t)
	server := httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()
	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):], header)
	if err != nil {
		t.Fatalf("dial authenticated WebSocket: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var welcome map[string]any
	if err := conn.ReadJSON(&welcome); err != nil {
		t.Fatalf("read welcome: %v", err)
	}
	if welcome["type"] != "welcome" {
		t.Fatalf("unexpected welcome: %#v", welcome)
	}

	const reportedError = "Agent 配置同步失败: Mihomo reload rejected config"
	status := map[string]any{
		"mihomo_version": "v1.19.33", "mihomo_healthy": true,
		"upload_total": float64(12), "download_total": float64(34),
		"upload_speed": float64(1), "download_speed": float64(2),
		"connections": float64(3), "config_sha256": strings.Repeat("a", 64),
		"last_error": reportedError,
	}
	if err := conn.WriteJSON(map[string]any{"type": "heartbeat", "id": "hb-config-error", "status": status}); err != nil {
		t.Fatalf("send heartbeat: %v", err)
	}
	var ack map[string]any
	if err := conn.ReadJSON(&ack); err != nil {
		t.Fatalf("read heartbeat ACK: %v", err)
	}
	if ack["type"] != "heartbeat.ack" || ack["id"] != "hb-config-error" || ack["ok"] != true {
		t.Fatalf("unexpected heartbeat ACK: %#v", ack)
	}
	settings, err := app.store.GetSettings()
	if err != nil {
		t.Fatalf("read persisted Agent settings: %v", err)
	}
	var persisted map[string]any
	if err := json.Unmarshal([]byte(settings["agent_status_"+code]), &persisted); err != nil {
		t.Fatalf("decode persisted Agent status: %v", err)
	}
	if got, _ := persisted["last_error"].(string); got != reportedError {
		t.Fatalf("persisted last_error = %q, want %q", got, reportedError)
	}
	if settings["agent_lastseen_"+code] == "" {
		t.Fatal("heartbeat timestamp was not persisted with error status")
	}

	// A later healthy heartbeat must replace the stale error, not leave the
	// previous failure visible indefinitely in the console.
	recoveredStatus := map[string]any{
		"mihomo_version": "v1.19.33", "mihomo_healthy": true,
		"upload_total": float64(15), "download_total": float64(40),
		"upload_speed": float64(2), "download_speed": float64(3),
		"connections": float64(2), "config_sha256": strings.Repeat("b", 64),
		"last_error": "",
	}
	if err := conn.WriteJSON(map[string]any{"type": "heartbeat", "id": "hb-config-recovered", "status": recoveredStatus}); err != nil {
		t.Fatalf("send recovered heartbeat: %v", err)
	}
	ack = nil
	if err := conn.ReadJSON(&ack); err != nil {
		t.Fatalf("read recovered heartbeat ACK: %v", err)
	}
	if ack["type"] != "heartbeat.ack" || ack["id"] != "hb-config-recovered" || ack["ok"] != true {
		t.Fatalf("unexpected recovered heartbeat ACK: %#v", ack)
	}
	settings, err = app.store.GetSettings()
	if err != nil {
		t.Fatalf("read recovered Agent settings: %v", err)
	}
	if err := json.Unmarshal([]byte(settings["agent_status_"+code]), &persisted); err != nil {
		t.Fatalf("decode recovered Agent status: %v", err)
	}
	if got, _ := persisted["last_error"].(string); got != "" {
		t.Fatalf("stale last_error remained after recovery: %q", got)
	}
}

func TestAgentWebSocketIsClosedImmediatelyAfterAuthorizationRevocation(t *testing.T) {
	app, code, token := websocketTestApp(t)
	server := httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()

	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):], header)
	if err != nil {
		t.Fatalf("dial authenticated WebSocket: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var welcome map[string]any
	if err := conn.ReadJSON(&welcome); err != nil {
		t.Fatalf("read welcome: %v", err)
	}

	revokeReq := httptest.NewRequest(http.MethodDelete, "/api/v1/agents?code="+code, nil)
	revokeRec := httptest.NewRecorder()
	app.handleDeleteAgent(revokeRec, revokeReq)
	if revokeRec.Code != http.StatusOK {
		t.Fatalf("revoke status = %d, want 200; body=%s", revokeRec.Code, revokeRec.Body.String())
	}

	// No heartbeat or further request is sent: revocation itself must close
	// the idle socket rather than waiting for the next message/TTL timeout.
	_, _, err = conn.ReadMessage()
	if err == nil {
		t.Fatal("revoked idle WebSocket remained open")
	}
	if websocket.IsUnexpectedCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway) {
		t.Fatalf("unexpected WebSocket close error: %v", err)
	}
}


func TestSmartDNSControllerCopyChangesOnlyAfterSuccessfulApply(t *testing.T) {
	app, code, _ := websocketTestApp(t)
	const previous = "bind 127.0.0.1:6053\nbind-tcp 127.0.0.1:6053\nserver 8.8.8.8"
	const candidate = "bind 127.0.0.1:6053\nbind-tcp 127.0.0.1:6053\nserver 1.1.1.1"
	if err := app.store.UpdateSettings(map[string]string{"smartdns_config_" + code: previous}); err != nil {
		t.Fatalf("seed previous config: %v", err)
	}
	failedPayload, err := json.Marshal(map[string]string{"id": "smartdns-failed-apply", "type": "configure_smartdns", "config": candidate})
	if err != nil { t.Fatalf("marshal failed command: %v", err) }
	if err := app.store.QueueAgentSmartDNSCommand(code, string(failedPayload)); err != nil {
		t.Fatalf("queue failed apply: %v", err)
	}
	if _, matched, err := app.store.AckAgentCommandWithConfig(code, "smartdns-failed-apply", "failed", "validation failed", "", time.Now().Unix()); err != nil || !matched {
		t.Fatalf("ack failed apply: matched=%v err=%v", matched, err)
	}
	got, err := app.store.GetSetting("smartdns_config_" + code)
	if err != nil || got != previous {
		t.Fatalf("failed apply replaced last-known-good config: got=%q err=%v", got, err)
	}

	successPayload, err := json.Marshal(map[string]string{"id": "smartdns-success-apply", "type": "configure_smartdns", "config": candidate})
	if err != nil { t.Fatalf("marshal successful command: %v", err) }
	if err := app.store.QueueAgentSmartDNSCommand(code, string(successPayload)); err != nil {
		t.Fatalf("queue successful apply: %v", err)
	}
	if _, matched, err := app.store.AckAgentCommandWithConfig(code, "smartdns-success-apply", "success", "applied", "", time.Now().Unix()); err != nil || !matched {
		t.Fatalf("ack successful apply: matched=%v err=%v", matched, err)
	}
	got, err = app.store.GetSetting("smartdns_config_" + code)
	if err != nil || got != candidate {
		t.Fatalf("successful apply did not update controller config: got=%q err=%v", got, err)
	}
}


func TestSmartDNSCommandsCannotQueueAfterAgentBindingRevocation(t *testing.T) {
	app, code, _ := websocketTestApp(t)
	if err := app.store.DeleteAgentBinding(code); err != nil {
		t.Fatalf("revoke Agent binding: %v", err)
	}
	if err := app.store.QueueAgentSmartDNSReadCommand(code, `{"id":"read-after-revoke","type":"read_smartdns_config"}`); err == nil {
		t.Fatal("SmartDNS read command queued after Agent binding revocation")
	}
	if err := app.store.QueueAgentSmartDNSCommand(code, `{"id":"apply-after-revoke","type":"configure_smartdns","config":"candidate"}`); err == nil {
		t.Fatal("SmartDNS apply command queued after Agent binding revocation")
	}
	settings, err := app.store.GetSettings()
	if err != nil {
		t.Fatalf("read settings: %v", err)
	}
	if settings["agent_command_"+code] != "" {
		t.Fatalf("revoked Agent received a pending command: %#v", settings)
	}
}


func TestNewAgentCommandIDUsesUniqueHexadecimalIdentifiers(t *testing.T) {
	seen := make(map[string]struct{}, 256)
	for i := 0; i < 256; i++ {
		id, err := newAgentCommandID()
		if err != nil {
			t.Fatalf("newAgentCommandID: %v", err)
		}
		if len(id) != 32 {
			t.Fatalf("command ID length = %d, want 32", len(id))
		}
		if _, err := hex.DecodeString(id); err != nil {
			t.Fatalf("command ID is not hexadecimal: %q: %v", id, err)
		}
		if _, exists := seen[id]; exists {
			t.Fatalf("duplicate command ID generated: %q", id)
		}
		seen[id] = struct{}{}
	}
}


func TestAgentWebSocketSmartDNSHealthTransitionResyncsWithoutPersistingRuntimeDNS(t *testing.T) {
	app, code, token := websocketTestApp(t)
	persisted, err := app.BuildConfigForMachine(code)
	if err != nil { t.Fatalf("build baseline node config: %v", err) }
	if err := app.store.SaveNodeConfig(code, persisted); err != nil { t.Fatalf("save node config: %v", err) }
	server := httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()
	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):], header)
	if err != nil { t.Fatalf("dial authenticated WebSocket: %v", err) }
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var welcome map[string]any
	if err := conn.ReadJSON(&welcome); err != nil { t.Fatalf("read welcome: %v", err) }
	setHealth := func(healthy bool, id string) {
		t.Helper()
		status := map[string]any{
			"mihomo_version": "v1.19.33",
			"mihomo_healthy": true,
			"upload_total": float64(12),
			"download_total": float64(34),
			"upload_speed": float64(1),
			"download_speed": float64(2),
			"connections": float64(3),
			"config_sha256": strings.Repeat("a", 64),
			"last_error": "",
			"smartdns_available": true,
			"smartdns_domestic_listener": true,
			"smartdns_running": healthy,
			"smartdns_dns_healthy": healthy,
		}
		if err := conn.WriteJSON(map[string]any{"type":"heartbeat", "id":id, "status":status}); err != nil { t.Fatalf("send SmartDNS health heartbeat: %v", err) }
		var ack map[string]any
		if err := conn.ReadJSON(&ack); err != nil { t.Fatalf("read SmartDNS heartbeat ACK: %v", err) }
		if ack["type"] != "heartbeat.ack" || ack["id"] != id || ack["ok"] != true { t.Fatalf("invalid SmartDNS heartbeat ACK: %#v", ack) }
	}

	setHealth(true, "smartdns-health-initial")
	if err := conn.WriteJSON(map[string]any{"type":"config.request", "id":"smartdns-healthy", "config_sha256":""}); err != nil { t.Fatal(err) }
	var healthy map[string]any
	if err := conn.ReadJSON(&healthy); err != nil { t.Fatalf("read healthy config: %v", err) }
	if healthy["type"] != "config.sync" || !strings.Contains(healthy["yaml"].(string), "127.0.0.1:6053") { t.Fatalf("healthy SmartDNS config was not routed locally: %#v", healthy) }
	healthyHash, ok := healthy["sha256"].(string)
	if !ok || healthyHash == "" { t.Fatalf("missing healthy config hash: %#v", healthy) }
	acknowledgeConfigSyncForTest(t, conn, healthy)

	stored, err := app.store.GetNodeConfig(code)
	if err != nil { t.Fatal(err) }
	if stored == nil || stored.YAML != persisted { t.Fatalf("runtime DNS leaked into persisted node config: %#v", stored) }

	setHealth(false, "smartdns-health-lost")
	activeGeneration := uint64(healthy["config_generation"].(float64))
	if err := conn.WriteJSON(map[string]any{"type":"config.request", "id":"smartdns-unhealthy", "config_sha256":healthyHash, "active_config_generation":activeGeneration}); err != nil { t.Fatal(err) }
	var fallback map[string]any
	if err := conn.ReadJSON(&fallback); err != nil { t.Fatalf("read fallback config: %v", err) }
	fallbackYAML, _ := fallback["yaml"].(string)
	if fallback["type"] != "config.sync" || !strings.Contains(fallbackYAML, "https://dns.cloudflare.com/dns-query#REJECT") || !strings.Contains(fallbackYAML, "https://dns.google/dns-query#REJECT") || strings.Contains(fallbackYAML, "127.0.0.1:6053") {
		t.Fatalf("SmartDNS health loss did not trigger independent upstream fallback: %#v", fallback)
	}
	if fallback["sha256"] == healthyHash { t.Fatal("SmartDNS health transition did not change config hash") }
	acknowledgeConfigSyncForTest(t, conn, fallback)
	stored, err = app.store.GetNodeConfig(code)
	if err != nil { t.Fatal(err) }
	if stored == nil || stored.YAML != persisted { t.Fatalf("fallback sync mutated persisted node config: %#v", stored) }

	// When SmartDNS recovers, the next regular config request must switch the
	// runtime DNS back to localhost without persisting that runtime overlay.
	fallbackHash, ok := fallback["sha256"].(string)
	if !ok || fallbackHash == "" { t.Fatalf("missing fallback config hash: %#v", fallback) }
	setHealth(true, "smartdns-health-recovered")
	fallbackGeneration := uint64(fallback["config_generation"].(float64))
	if err := conn.WriteJSON(map[string]any{"type":"config.request", "id":"smartdns-recovered", "config_sha256":fallbackHash, "active_config_generation":fallbackGeneration}); err != nil { t.Fatal(err) }
	var recovered map[string]any
	if err := conn.ReadJSON(&recovered); err != nil { t.Fatalf("read recovered config: %v", err) }
	recoveredYAML, _ := recovered["yaml"].(string)
	if recovered["type"] != "config.sync" || !strings.Contains(recoveredYAML, "127.0.0.1:6053") {
		t.Fatalf("SmartDNS recovery did not restore local DNS routing: %#v", recovered)
	}
	if recovered["sha256"] == fallbackHash { t.Fatal("SmartDNS recovery did not change config hash") }
	stored, err = app.store.GetNodeConfig(code)
	if err != nil { t.Fatal(err) }
	if stored == nil || stored.YAML != persisted { t.Fatalf("recovery sync mutated persisted node config: %#v", stored) }
}


// TestLegacyHTTPAgentConfigETagTracksPersistedConfigChanges verifies that
// conditional polling returns 304 only while the delivered YAML is unchanged.
func TestLegacyHTTPAgentConfigETagTracksPersistedConfigChanges(t *testing.T) {
	app, code, token := websocketTestApp(t)
	firstYAML := "allow-lan: true\nmixed-port: 7890\nsecret: first-secret\ntun:\n  enable: false\n"
	if err := app.store.SaveNodeConfig(code, firstYAML); err != nil {
		t.Fatalf("save initial node config: %v", err)
	}

	request := func(etag string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/agent/config", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		if etag != "" {
			req.Header.Set("If-None-Match", etag)
		}
		rec := httptest.NewRecorder()
		app.handleAgentConfig(rec, req)
		return rec
	}

	first := request("")
	if first.Code != http.StatusOK {
		t.Fatalf("initial config status = %d, want 200; body=%s", first.Code, first.Body.String())
	}
	firstETag := first.Header().Get("ETag")
	if firstETag == "" || first.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("missing cache validators: ETag=%q Cache-Control=%q", firstETag, first.Header().Get("Cache-Control"))
	}
	if !strings.Contains(first.Body.String(), "first-secret") {
		t.Fatalf("initial response did not contain first config: %s", first.Body.String())
	}

	unchanged := request(firstETag)
	if unchanged.Code != http.StatusNotModified || unchanged.Body.Len() != 0 {
		t.Fatalf("unchanged config response = status %d body %q, want empty 304", unchanged.Code, unchanged.Body.String())
	}
	if unchanged.Header().Get("ETag") != firstETag {
		t.Fatalf("304 ETag = %q, want %q", unchanged.Header().Get("ETag"), firstETag)
	}

	for _, validator := range []struct {
		name string
		value string
		wantStatus int
	}{
		{name: "wildcard", value: "*", wantStatus: http.StatusNotModified},
		{name: "weak", value: "W/" + firstETag, wantStatus: http.StatusNotModified},
		{name: "list", value: `"some-other-config", ` + firstETag, wantStatus: http.StatusNotModified},
		{name: "quoted-comma-does-not-match", value: `"some,other-config"`, wantStatus: http.StatusOK},
		{name: "quoted-comma-before-match", value: `"some,other-config", ` + firstETag, wantStatus: http.StatusNotModified},
		{name: "malformed-tag-does-not-match", value: `W/not-an-etag`, wantStatus: http.StatusOK},
	} {
		t.Run("if-none-match-"+validator.name, func(t *testing.T) {
			response := request(validator.value)
			if response.Code != validator.wantStatus {
				t.Fatalf("validator %q response status = %d, want %d; body=%q", validator.value, response.Code, validator.wantStatus, response.Body.String())
			}
			if validator.wantStatus == http.StatusNotModified && response.Body.Len() != 0 {
				t.Fatalf("validator %q returned a non-empty 304 body: %q", validator.value, response.Body.String())
			}
		})
	}

	secondYAML := strings.Replace(firstYAML, "first-secret", "second-secret", 1)
	if err := app.store.SaveNodeConfig(code, secondYAML); err != nil {
		t.Fatalf("save changed node config: %v", err)
	}
	changed := request(firstETag)
	if changed.Code != http.StatusOK {
		t.Fatalf("changed config status = %d, want 200; body=%s", changed.Code, changed.Body.String())
	}
	secondETag := changed.Header().Get("ETag")
	if secondETag == "" || secondETag == firstETag {
		t.Fatalf("config change did not change ETag: old=%q new=%q", firstETag, secondETag)
	}
	if !strings.Contains(changed.Body.String(), "second-secret") || strings.Contains(changed.Body.String(), "first-secret") {
		t.Fatalf("changed response did not deliver the latest config: %s", changed.Body.String())
	}

	latestUnchanged := request(secondETag)
	if latestUnchanged.Code != http.StatusNotModified || latestUnchanged.Body.Len() != 0 {
		t.Fatalf("latest unchanged response = status %d body %q, want empty 304", latestUnchanged.Code, latestUnchanged.Body.String())
	}
}


func TestBrowserEventsWebSocketMessageLimitExceedsNodeYAMLAndKeepsAgentLimit(t *testing.T) {
	if browserEventsMaxMessageBytes != 4<<20 {
		t.Fatalf("browser WebSocket message limit = %d, want 4 MiB", browserEventsMaxMessageBytes)
	}
	if agentWSMaxMessageBytes != 16<<10 {
		t.Fatalf("Agent WebSocket message limit = %d, want 16 KiB", agentWSMaxMessageBytes)
	}
	if browserEventsMaxMessageBytes <= agentWSMaxMessageBytes {
		t.Fatalf("browser WebSocket limit (%d) must exceed Agent limit (%d)", browserEventsMaxMessageBytes, agentWSMaxMessageBytes)
	}
}


func TestBrowserEventsWebSocketAcceptsLargeMessageAndStaysConnected(t *testing.T) {
	app, _, _ := websocketTestApp(t)
	if err := app.store.CreateUser("browser-ws-admin", "test-hash", "admin"); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	const ticket = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	app.browserTickets = map[string]browserWSTicket{
		ticket: {Username: "browser-ws-admin", ExpiresAt: time.Now().Add(time.Minute)},
	}
	server := httptest.NewServer(http.HandlerFunc(app.handleBrowserEventsWebSocket))
	defer server.Close()

	origin := "http" + server.URL[len("http"):]
	header := http.Header{"Origin": []string{origin}}
	conn, response, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):]+"/?ticket="+ticket, header)
	if err != nil {
		t.Fatalf("dial browser WebSocket: err=%v response=%v", err, response)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var welcome map[string]any
	if err := conn.ReadJSON(&welcome); err != nil || welcome["type"] != "connected" {
		t.Fatalf("read connected event: payload=%#v err=%v", welcome, err)
	}

	largePayload := strings.Repeat("x", 64<<10) // 64 KiB, four times the former limit.
	if err := conn.WriteJSON(browserControlMessage{Type: "unsupported.smoke", RequestID: "large", ConfigYAML: largePayload}); err != nil {
		t.Fatalf("write 64 KiB browser message: %v", err)
	}
	var largeResult map[string]any
	if err := conn.ReadJSON(&largeResult); err != nil {
		t.Fatalf("read response to 64 KiB message (connection likely closed by read limit): %v", err)
	}
	if largeResult["type"] != "request.result" || largeResult["request_id"] != "large" {
		t.Fatalf("unexpected large-message response: %#v", largeResult)
	}

	if err := conn.WriteJSON(browserControlMessage{Type: "unsupported.smoke", RequestID: "after-large"}); err != nil {
		t.Fatalf("write follow-up message after large message: %v", err)
	}
	var followup map[string]any
	if err := conn.ReadJSON(&followup); err != nil {
		t.Fatalf("WebSocket did not remain connected after large message: %v", err)
	}
	if followup["type"] != "request.result" || followup["request_id"] != "after-large" {
		t.Fatalf("unexpected follow-up response: %#v", followup)
	}
}

func TestShouldLogAgentTelemetryRateLimitsPerNode(t *testing.T) {
	base := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	if !shouldLogAgentTelemetry(base, time.Time{}, time.Minute) {
		t.Fatal("first telemetry frame should be logged")
	}
	if shouldLogAgentTelemetry(base.Add(59*time.Second), base, time.Minute) {
		t.Fatal("telemetry log should be suppressed inside the interval")
	}
	if !shouldLogAgentTelemetry(base.Add(time.Minute), base, time.Minute) {
		t.Fatal("telemetry log should resume at the interval boundary")
	}
	if shouldLogAgentTelemetry(base.Add(time.Hour), base, 0) {
		t.Fatal("non-positive interval must disable logging")
	}
}



func TestAgentWebSocketHandshakeRevalidatesBindingAfterUpgrade(t *testing.T) {
	app, code, token := websocketTestApp(t)
	server := httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()

	// Hold the per-Agent operation lock so the handler completes its initial
	// JWT check and HTTP upgrade, then blocks before credential revalidation.
	// Production revocation takes this same lock; the global mutex is not the
	// serialization boundary for database authorization checks.
	unlockAgent := app.lockAgentWSCommand(code)
	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	conn, response, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):], header)
	if err != nil {
		unlockAgent()
		t.Fatalf("dial authenticated WebSocket: err=%v response=%v", err, response)
	}
	defer conn.Close()

	// Model revocation winning the per-Agent lock race after the first
	// authentication check but before the upgraded socket can register.
	if err := app.store.DeleteAgentBinding(code); err != nil {
		unlockAgent()
		t.Fatalf("revoke binding during handshake: %v", err)
	}
	unlockAgent()

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var welcome map[string]any
	if err := conn.ReadJSON(&welcome); err == nil {
		t.Fatalf("revoked Agent unexpectedly received WebSocket frame: %#v", welcome)
	}

	settings, err := app.store.GetSettings()
	if err != nil {
		t.Fatalf("read settings: %v", err)
	}
	if settings["agent_lastseen_"+code] != "" || settings["agent_status_"+code] != "" {
		t.Fatalf("revoked handshake mutated Agent state: lastseen=%q status=%q", settings["agent_lastseen_"+code], settings["agent_status_"+code])
	}
}


func TestSmartDNSToggleAckPersistsDesiredStateOnlyAfterSuccess(t *testing.T) {
	app, code, _ := websocketTestApp(t)
	payload, err := json.Marshal(map[string]any{
		"id": "smartdns-toggle-success", "type": "set_smartdns_enabled", "enabled": true,
		"config": "", "mihomo_config": "dns: {}",
	})
	if err != nil { t.Fatal(err) }
	if err := app.store.QueueAuthorizedAgentCommand(code, string(payload)); err != nil { t.Fatalf("queue toggle: %v", err) }
	if _, matched, err := app.store.AckAgentCommandWithConfig(code, "smartdns-toggle-success", "failed", "simulated failure", "", time.Now().Unix()); err != nil || !matched {
		t.Fatalf("failed ACK: matched=%v err=%v", matched, err)
	}
	if _, err := app.store.GetSetting("smartdns_enabled_" + code); err == nil {
		t.Fatal("failed command must not persist desired SmartDNS state")
	}
	payload, err = json.Marshal(map[string]any{
		"id": "smartdns-toggle-success-2", "type": "set_smartdns_enabled", "enabled": true,
		"config": "", "mihomo_config": "dns: {}",
	})
	if err != nil { t.Fatal(err) }
	if err := app.store.QueueAuthorizedAgentCommand(code, string(payload)); err != nil { t.Fatalf("queue second toggle: %v", err) }
	if _, matched, err := app.store.AckAgentCommandWithConfig(code, "smartdns-toggle-success-2", "success", "enabled", "", time.Now().Unix()); err != nil || !matched {
		t.Fatalf("successful ACK: matched=%v err=%v", matched, err)
	}
	got, err := app.store.GetSetting("smartdns_enabled_" + code)
	if err != nil || got != "true" { t.Fatalf("desired state = %q err=%v, want true", got, err) }
	settings, err := app.store.GetSettings()
	if err != nil { t.Fatal(err) }
	var result map[string]any
	if err := json.Unmarshal([]byte(settings["agent_command_result_"+code]), &result); err != nil { t.Fatal(err) }
	if result["enabled"] != true { t.Fatalf("command result did not expose enabled state: %#v", result) }
}


func TestQueueAgentSmartDNSRejectsUnsupportedAndRequiresSavedConfig(t *testing.T) {
	app, code, _ := websocketTestApp(t)
	now := time.Now().Unix()
	status := map[string]any{"received_at": now, "smartdns_available": false}
	raw, _ := json.Marshal(status)
	if err := app.store.UpdateSettings(map[string]string{
		"agent_lastseen_"+code: strconv.FormatInt(now, 10),
		"agent_status_"+code: string(raw),
	}); err != nil { t.Fatal(err) }
	if err := app.queueAgentSmartDNSEnabled(code, false); err == nil || !strings.Contains(err.Error(), "普通 Agent") {
		t.Fatalf("ordinary Agent image should be rejected, got %v", err)
	}
	status["smartdns_available"] = true
	status["smartdns_control_supported"] = true
	status["smartdns_domestic_listener"] = false
	raw, _ = json.Marshal(status)
	if err := app.store.UpdateSettings(map[string]string{"agent_status_"+code: string(raw)}); err != nil { t.Fatal(err) }
	if err := app.queueAgentSmartDNSEnabled(code, true); err == nil || !strings.Contains(err.Error(), "6054") {
		t.Fatalf("enable must reject missing domestic listener, got %v", err)
	}
	status["smartdns_domestic_listener"] = true
	raw, _ = json.Marshal(status)
	if err := app.store.UpdateSettings(map[string]string{"agent_status_"+code: string(raw)}); err != nil { t.Fatal(err) }
	if err := app.queueAgentSmartDNSEnabled(code, true); err == nil || !strings.Contains(err.Error(), "尚无已保存的 SmartDNS 配置") {
		t.Fatalf("enable must require a saved SmartDNS config, got %v", err)
	}
}

func TestQueueAgentSmartDNSDisableIncludesFallbackMihomoConfig(t *testing.T) {
	app, code, _ := websocketTestApp(t)
	now := time.Now().Unix()
	status := map[string]any{"received_at": now, "smartdns_available": true, "smartdns_control_supported": true, "smartdns_domestic_listener": true}
	raw, _ := json.Marshal(status)
	if err := app.store.UpdateSettings(map[string]string{
		"agent_lastseen_"+code: strconv.FormatInt(now, 10),
		"agent_status_"+code: string(raw),
	}); err != nil { t.Fatal(err) }
	if err := app.queueAgentSmartDNSEnabled(code, false); err != nil {
		t.Fatalf("queue disable command: %v", err)
	}
	pendingRaw, err := app.store.GetSetting("agent_command_" + code)
	if err != nil { t.Fatal(err) }
	var command map[string]any
	if err := json.Unmarshal([]byte(pendingRaw), &command); err != nil { t.Fatal(err) }
	if command["type"] != "set_smartdns_enabled" || command["enabled"] != false {
		t.Fatalf("unexpected pending command: %#v", command)
	}
	mihomoConfig, ok := command["mihomo_config"].(string)
	if !ok || !strings.Contains(mihomoConfig, "dns.cloudflare.com/dns-query") ||
		strings.Contains(mihomoConfig, "127.0.0.1:6053") || strings.Contains(mihomoConfig, "127.0.0.1:6054") {
		t.Fatalf("disable command must carry a SmartDNS-free fallback config: %s", mihomoConfig)
	}
}


func TestAgentWebSocketRegistrationWaitsForInFlightCommand(t *testing.T) {
	app, code, token := websocketTestApp(t)
	server := httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()

	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	dial := func() (*websocket.Conn, error) {
		conn, _, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):], header)
		return conn, err
	}
	oldConn, err := dial()
	if err != nil { t.Fatalf("dial original Agent socket: %v", err) }
	defer oldConn.Close()
	_ = oldConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var welcome map[string]any
	if err := oldConn.ReadJSON(&welcome); err != nil { t.Fatalf("read original welcome: %v", err) }

	// Hold the per-Agent command lock to model a command send/ACK already past
	// its authorization check. A replacement session must wait for that operation.
	unlockCommand := app.lockAgentWSCommand(code)
	newConnCh := make(chan *websocket.Conn, 1)
	errCh := make(chan error, 1)
	go func() {
		conn, err := dial()
		if err != nil { errCh <- err; return }
		newConnCh <- conn
	}()

	deadline := time.Now().Add(2 * time.Second)
	waiting := false
	for time.Now().Before(deadline) {
		app.agentWSCommandMu.Lock()
		lock := app.agentWSCommandLocks[code]
		waiting = lock != nil && lock.refs >= 2
		app.agentWSCommandMu.Unlock()
		if waiting { break }
		time.Sleep(5 * time.Millisecond)
	}
	if !waiting {
		unlockCommand()
		t.Fatal("replacement WebSocket did not wait on the in-flight per-Agent command lock")
	}
	app.agentWSMu.Lock()
	generation := app.agentWSGeneration[code]
	app.agentWSMu.Unlock()
	if generation != 1 {
		unlockCommand()
		t.Fatalf("generation advanced while command operation was locked: got %d want 1", generation)
	}

	unlockCommand()
	var newConn *websocket.Conn
	select {
	case err := <-errCh:
		t.Fatalf("dial replacement Agent socket: %v", err)
	case newConn = <-newConnCh:
	case <-time.After(2 * time.Second):
		t.Fatal("replacement Agent socket did not register after command lock release")
	}
	defer newConn.Close()
	_ = newConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err := newConn.ReadJSON(&welcome); err != nil { t.Fatalf("read replacement welcome: %v", err) }
	app.agentWSMu.Lock()
	generation = app.agentWSGeneration[code]
	app.agentWSMu.Unlock()
	if generation != 2 {
		t.Fatalf("replacement generation = %d, want 2", generation)
	}
}

func TestAgentWebSocketConfigRequestDoesNotHoldGlobalLockDuringDatabaseIO(t *testing.T) {
	app, code, token := websocketTestApp(t)
	if err := app.store.SaveNodeConfig(code, "mixed-port: 7890\n"); err != nil {
		t.Fatalf("save node config: %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()

	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):], header)
	if err != nil { t.Fatalf("dial authenticated WebSocket: %v", err) }
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var welcome map[string]any
	if err := conn.ReadJSON(&welcome); err != nil || welcome["type"] != "welcome" {
		t.Fatalf("read welcome: payload=%#v err=%v", welcome, err)
	}

	// Limit this test's pool to one PostgreSQL connection so the config request blocks in its
	// credential/config read after entering the per-Agent critical section.
	app.store.db.SetMaxOpenConns(1)
	waitCountBefore := app.store.db.Stats().WaitCount
	tx, err := app.store.db.Begin()
	if err != nil { t.Fatalf("begin blocking transaction: %v", err) }
	if err := conn.WriteJSON(map[string]any{"type":"config.request", "id":"blocked-config", "config_sha256":""}); err != nil {
		_ = tx.Rollback()
		t.Fatalf("send config request: %v", err)
	}
	deadline := time.Now().Add(time.Second)
	for {
		app.agentWSCommandMu.Lock()
		lock := app.agentWSCommandLocks[code]
		refs := 0
		if lock != nil { refs = lock.refs }
		app.agentWSCommandMu.Unlock()
		if refs > 0 && app.store.db.Stats().WaitCount > waitCountBefore { break }
		if time.Now().After(deadline) { _ = tx.Rollback(); t.Fatal("config request did not block on PostgreSQL inside per-Agent critical section") }
		time.Sleep(time.Millisecond)
	}

	globalLockAcquired := make(chan struct{})
	go func() { app.agentWSMu.Lock(); close(globalLockAcquired); app.agentWSMu.Unlock() }()
	select {
	case <-globalLockAcquired:
		// PostgreSQL is blocked, but unrelated Agent session state remains available.
	case <-time.After(250*time.Millisecond):
		_ = tx.Rollback()
		t.Fatal("config request held agentWSMu while blocked on PostgreSQL")
	}
	if err := tx.Rollback(); err != nil { t.Fatalf("release blocking transaction: %v", err) }
	var response map[string]any
	if err := conn.ReadJSON(&response); err != nil { t.Fatalf("read config response: %v", err) }
	if response["type"] != "config.sync" || response["id"] != "blocked-config" {
		t.Fatalf("unexpected config response: %#v", response)
	}
}


func TestAgentWebSocketManagedSmartDNSRequiresBothHashes(t *testing.T) {
	app, code, token := websocketTestApp(t)
	configYAML := "allow-lan: true\nmixed-port: 7890\nsecret: test-secret\ntun:\n  enable: true\ndns:\n  enable: true\n"
	if err := app.store.SaveNodeConfig(code, configYAML); err != nil {
		t.Fatalf("save node config: %v", err)
	}
	smartDNSYAML := "bind :6053\ncache-size 4096\n"
	if err := app.store.UpdateSettings(map[string]string{"smartdns_config_" + code: smartDNSYAML}); err != nil {
		t.Fatalf("save managed SmartDNS config: %v", err)
	}

	server := httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()
	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):], header)
	if err != nil {
		t.Fatalf("dial authenticated WebSocket: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var welcome map[string]any
	if err := conn.ReadJSON(&welcome); err != nil || welcome["type"] != "welcome" {
		t.Fatalf("read welcome: %#v, err=%v", welcome, err)
	}

	request := func(id, mihomoHash, smartDNSHash string, activeGeneration uint64) map[string]any {
		t.Helper()
		if err := conn.WriteJSON(map[string]any{
			"type": "config.request", "id": id,
			"config_sha256": mihomoHash, "smartdns_config_sha256": smartDNSHash,
			"active_config_generation": activeGeneration,
		}); err != nil {
			t.Fatalf("send %s: %v", id, err)
		}
		var response map[string]any
		if err := conn.ReadJSON(&response); err != nil {
			t.Fatalf("read %s: %v", id, err)
		}
		return response
	}

	first := request("managed-config-1", "", "", 0)
	if first["type"] != "config.sync" || first["smartdns_yaml"] != smartDNSYAML {
		t.Fatalf("managed SmartDNS payload missing: %#v", first)
	}
	smartSum := sha256.Sum256([]byte(smartDNSYAML))
	smartHash := hex.EncodeToString(smartSum[:])
	if first["smartdns_sha256"] != smartHash {
		t.Fatalf("SmartDNS SHA mismatch: got %#v want %s", first["smartdns_sha256"], smartHash)
	}
	acknowledgeConfigSyncForTest(t, conn, first)
	if err := app.authorizeAgentConfigApply(code); err != nil {
		t.Fatalf("authorize explicit Apply for managed SmartDNS resync: %v", err)
	}
	mihomoHash, ok := first["sha256"].(string)
	if !ok || len(mihomoHash) != 64 {
		t.Fatalf("invalid Mihomo hash in response: %#v", first["sha256"])
	}

	// Matching Mihomo alone must not produce unchanged while the managed
	// SmartDNS document is missing or stale on the Agent.
	second := request("managed-config-2", mihomoHash, "", uint64(first["config_generation"].(float64)))
	if second["type"] != "config.sync" || second["smartdns_yaml"] != smartDNSYAML {
		t.Fatalf("Mihomo-only match incorrectly skipped SmartDNS sync: %#v", second)
	}
	acknowledgeConfigSyncForTest(t, conn, second)

	third := request("managed-config-3", mihomoHash, smartHash, uint64(second["config_generation"].(float64)))
	if third["type"] != "config.unchanged" || third["smartdns_sha256"] != smartHash {
		t.Fatalf("both matching hashes should be unchanged: %#v", third)
	}
	acknowledgeConfigSyncForTest(t, conn, third)
}


func TestDecodeAgentWSMessageRejectsAmbiguousJSONMembers(t *testing.T) {
	valid := []byte(`{"type":"heartbeat","status":{"nested":[{"name":"one"},{"name":"two"}]}}`)
	if _, err := decodeAgentWSMessage(valid); err != nil {
		t.Fatalf("same member names in separate nested objects must be accepted: %v", err)
	}
	cases := []struct {
		name string
		data string
	}{
		{name: "duplicate root member", data: `{"type":"heartbeat","type":"heartbeat","status":{}}`},
		{name: "duplicate nested status member", data: `{"type":"heartbeat","status":{"mihomo_healthy":true,"mihomo_healthy":false}}`},
		{name: "case-fold alias", data: `{"type":"heartbeat","TYPE":"heartbeat","status":{}}`},
		{name: "non snake case member", data: `{"type":"heartbeat","status":{"MihomoHealthy":true}}`},
		{name: "multiple JSON values", data: `{"type":"heartbeat","status":{}} {"type":"heartbeat","status":{}}`},
		{name: "non object root", data: `[]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := decodeAgentWSMessage([]byte(tc.data)); err == nil {
				t.Fatal("ambiguous or non-contract JSON was accepted")
			}
		})
	}
}

func TestAgentWebSocketRejectsDuplicateHeartbeatMembersBeforePersistence(t *testing.T) {
	app, code, token := websocketTestApp(t)
	server := httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()

	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):], header)
	if err != nil {
		t.Fatalf("dial authenticated WebSocket: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var welcome map[string]any
	if err := conn.ReadJSON(&welcome); err != nil {
		t.Fatalf("read welcome: %v", err)
	}
	payload := []byte(`{"type":"heartbeat","id":"hb-duplicate","status":{"mihomo_version":"v1.19.3","mihomo_healthy":true,"mihomo_healthy":false,"upload_total":12,"download_total":34,"upload_speed":1,"download_speed":2,"connections":3,"config_sha256":"","last_error":""}}`)
	if err := conn.WriteMessage(websocket.TextMessage, payload); err != nil {
		t.Fatalf("send duplicate-key heartbeat: %v", err)
	}
	_, _, readErr := conn.ReadMessage()
	if readErr == nil {
		t.Fatal("server must close a WebSocket carrying duplicate JSON members")
	}
	settings, err := app.store.GetSettings()
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if settings["agent_status_"+code] != "" || settings["agent_lastseen_"+code] != "" {
		t.Fatal("ambiguous heartbeat must not be persisted")
	}
}

func TestHTTPAgentHeartbeatRejectsDuplicateMembersBeforePersistence(t *testing.T) {
	app, code, token := websocketTestApp(t)
	payload := `{"mihomo_version":"v1.19.3","mihomo_healthy":true,"mihomo_healthy":false,"upload_total":12,"download_total":34,"upload_speed":1,"download_speed":2,"connections":3,"config_sha256":"","last_error":""}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/heartbeat", strings.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+token)
	recorder := httptest.NewRecorder()
	app.handleAgentHeartbeat(recorder, req)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("HTTP heartbeat status = %d, want 400; body=%s", recorder.Code, recorder.Body.String())
	}
	settings, err := app.store.GetSettings()
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if settings["agent_status_"+code] != "" || settings["agent_lastseen_"+code] != "" {
		t.Fatal("ambiguous HTTP heartbeat must not be persisted")
	}
}


func TestBrowserEventsWebSocketIsClosedWhenAuthVersionIsRevoked(t *testing.T) {
	app, _, _ := websocketTestApp(t)
	if err := app.store.CreateUser("browser-revoke-admin", "test-hash", "admin"); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	user, err := app.store.UserByUsername("browser-revoke-admin")
	if err != nil {
		t.Fatalf("UserByUsername: %v", err)
	}
	const ticket = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	app.browserTickets = map[string]browserWSTicket{
		ticket: {Username: user.Username, AuthVersion: user.AuthVersion, ExpiresAt: time.Now().Add(time.Minute)},
	}
	server := httptest.NewServer(http.HandlerFunc(app.handleBrowserEventsWebSocket))
	defer server.Close()

	origin := "http" + server.URL[len("http"):]
	header := http.Header{"Origin": []string{origin}}
	conn, response, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):]+"/?ticket="+ticket, header)
	if err != nil {
		t.Fatalf("dial browser WebSocket: err=%v response=%v", err, response)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var welcome map[string]any
	if err := conn.ReadJSON(&welcome); err != nil || welcome["type"] != "connected" {
		t.Fatalf("read connected event: payload=%#v err=%v", welcome, err)
	}

	app.revokeBrowserEventSessions(user.Username)
	if _, _, err := conn.ReadMessage(); err == nil {
		t.Fatal("browser WebSocket remained open after session revocation")
	}
}

func TestBrowserEventsWebSocketRejectsStaleAuthVersionTicket(t *testing.T) {
	app, _, _ := websocketTestApp(t)
	if err := app.store.CreateUser("browser-stale-ticket-admin", "test-hash", "admin"); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	const ticket = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	app.browserTickets = map[string]browserWSTicket{
		ticket: {Username: "browser-stale-ticket-admin", AuthVersion: 99, ExpiresAt: time.Now().Add(time.Minute)},
	}
	server := httptest.NewServer(http.HandlerFunc(app.handleBrowserEventsWebSocket))
	defer server.Close()

	origin := "http" + server.URL[len("http"):]
	header := http.Header{"Origin": []string{origin}}
	conn, response, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):]+"/?ticket="+ticket, header)
	if err == nil {
		_ = conn.Close()
		t.Fatal("stale auth-version ticket unexpectedly established a WebSocket")
	}
	if response == nil || response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("stale ticket response = %v, want HTTP 401; err=%v", response, err)
	}
}


func TestAgentSmartDNSReadRejectsUnsafeSnapshotAndPreservesLastKnownGood(t *testing.T) {
	app, code, _ := websocketTestApp(t)
	const previous = "bind 127.0.0.1:6053\nbind-tcp 127.0.0.1:6053\nserver-tls 1.1.1.1:853 -host-name cloudflare-dns.com"
	if err := app.store.UpdateSettings(map[string]string{"smartdns_config_" + code: previous}); err != nil {
		t.Fatalf("seed last-known-good config: %v", err)
	}
	const commandID = "read-unsafe-snapshot"
	payload, err := json.Marshal(map[string]string{"id": commandID, "type": "read_smartdns_config"})
	if err != nil {
		t.Fatalf("marshal read command: %v", err)
	}
	if err := app.store.QueueAgentSmartDNSReadCommand(code, string(payload)); err != nil {
		t.Fatalf("queue SmartDNS read: %v", err)
	}

	_, matched, err := app.store.AckAgentCommandWithConfig(code, commandID, "success", "read complete",
		"bind 0.0.0.0:53\ninclude /tmp/evil.conf\nserver 8.8.8.8", time.Now().Unix())
	if err != nil || !matched {
		t.Fatalf("ack invalid snapshot: matched=%v err=%v", matched, err)
	}
	got, err := app.store.GetSetting("smartdns_config_" + code)
	if err != nil || got != previous {
		t.Fatalf("invalid snapshot replaced last-known-good config: got=%q err=%v", got, err)
	}
	resultRaw, err := app.store.GetSetting("agent_command_result_" + code)
	if err != nil {
		t.Fatalf("read command result: %v", err)
	}
	var result map[string]any
	if err := json.Unmarshal([]byte(resultRaw), &result); err != nil {
		t.Fatalf("decode command result: %v", err)
	}
	if result["status"] != "failed" {
		t.Fatalf("invalid snapshot result status = %v, want failed", result["status"])
	}
}


func TestAgentSmartDNSReadPersistsValidatedSnapshot(t *testing.T) {
	app, code, _ := websocketTestApp(t)
	const commandID = "read-valid-snapshot"
	payload, err := json.Marshal(map[string]string{"id": commandID, "type": "read_smartdns_config"})
	if err != nil {
		t.Fatalf("marshal read command: %v", err)
	}
	if err := app.store.QueueAgentSmartDNSReadCommand(code, string(payload)); err != nil {
		t.Fatalf("queue SmartDNS read: %v", err)
	}

	valid := validAgentSmartDNSConfigSnapshotForTest()
	_, matched, err := app.store.AckAgentCommandWithConfig(code, commandID, "success", "read complete", valid, time.Now().Unix())
	if err != nil || !matched {
		t.Fatalf("ack valid snapshot: matched=%v err=%v", matched, err)
	}
	got, err := app.store.GetSetting("smartdns_config_" + code)
	if err != nil || got != valid {
		t.Fatalf("validated snapshot was not persisted: got=%q err=%v", got, err)
	}
	resultRaw, err := app.store.GetSetting("agent_command_result_" + code)
	if err != nil {
		t.Fatalf("read command result: %v", err)
	}
	var result map[string]any
	if err := json.Unmarshal([]byte(resultRaw), &result); err != nil {
		t.Fatalf("decode command result: %v", err)
	}
	if result["status"] != "success" {
		t.Fatalf("valid snapshot result status = %v, want success", result["status"])
	}
}

func TestBrowserEventsWebSocketRejectsDuplicateControlMembersBeforeMutation(t *testing.T) {
	app, code, _ := websocketTestApp(t)
	if err := app.store.CreateUser("browser-duplicate-admin", "test-hash", "admin"); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	user, err := app.store.UserByUsername("browser-duplicate-admin")
	if err != nil {
		t.Fatalf("UserByUsername: %v", err)
	}
	const ticket = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	app.browserTickets = map[string]browserWSTicket{
		ticket: {Username: user.Username, AuthVersion: user.AuthVersion, ExpiresAt: time.Now().Add(time.Minute)},
	}
	server := httptest.NewServer(http.HandlerFunc(app.handleBrowserEventsWebSocket))
	defer server.Close()

	origin := "http" + server.URL[len("http"):]
	header := http.Header{"Origin": []string{origin}}
	conn, response, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):]+"/?ticket="+ticket, header)
	if err != nil {
		t.Fatalf("dial browser WebSocket: err=%v response=%v", err, response)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var welcome map[string]any
	if err := conn.ReadJSON(&welcome); err != nil || welcome["type"] != "connected" {
		t.Fatalf("read connected event: payload=%#v err=%v", welcome, err)
	}

	// The second type member would otherwise be silently selected by encoding/json.
	payload := []byte(`{"type":"monitor.overview.get","type":"agent.binding.revoke","request_id":"duplicate-type","machine_code":"ws_node_01"}`)
	if err := conn.WriteMessage(websocket.TextMessage, payload); err != nil {
		t.Fatalf("send duplicate-member message: %v", err)
	}
	if _, _, err := conn.ReadMessage(); err == nil {
		t.Fatal("browser WebSocket remained open after an ambiguous control message")
	}
	stored, err := app.store.GetSetting("agent_machine_" + code)
	if err != nil || stored == "" {
		t.Fatalf("ambiguous browser request revoked Agent binding: stored=%q err=%v", stored, err)
	}
}

func TestAgentWebSocketProjectsRouterOSCapabilitiesWithoutMutatingSavedYAML(t *testing.T) {
	app, code, token := websocketTestApp(t)
	configYAML := "allow-lan: true\nmixed-port: 7890\nsecret: test-secret\ntun:\n  enable: true\n  auto-route: true\n  dns-hijack:\n    - any:53\ndns:\n  enable: true\n"
	if err := app.store.SaveNodeConfig(code, configYAML); err != nil {
		t.Fatalf("save node config: %v", err)
	}
	if err := app.store.UpdateSettings(map[string]string{
		"agent_status_" + code: fmt.Sprintf(`{"runtime_platform":"routeros_container","tun_supported":false,"received_at":%d}`, time.Now().Unix()),
	}); err != nil {
		t.Fatalf("save RouterOS runtime capabilities: %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()

	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):], header)
	if err != nil {
		t.Fatalf("dial authenticated WebSocket: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var welcome map[string]any
	if err := conn.ReadJSON(&welcome); err != nil || welcome["type"] != "welcome" {
		t.Fatalf("read welcome: %#v, err=%v", welcome, err)
	}
	if err := conn.WriteJSON(map[string]any{
		"type": "config.request", "id": "routeros-capability-config", "config_sha256": "",
	}); err != nil {
		t.Fatalf("request RouterOS config: %v", err)
	}
	var response map[string]any
	if err := conn.ReadJSON(&response); err != nil {
		t.Fatalf("read RouterOS config: %v", err)
	}
	delivered, ok := response["yaml"].(string)
	if !ok || response["type"] != "config.sync" {
		t.Fatalf("unexpected RouterOS config response: %#v", response)
	}
	var decoded map[string]any
	if err := yaml.Unmarshal([]byte(delivered), &decoded); err != nil {
		t.Fatalf("decode delivered RouterOS YAML: %v", err)
	}
	tun, ok := decoded["tun"].(map[string]any)
	if !ok || tun["enable"] != false {
		t.Fatalf("RouterOS runtime projection did not disable TUN: %#v", decoded["tun"])
	}
	if _, exists := tun["auto-route"]; exists {
		t.Fatalf("RouterOS runtime projection retained auto-route: %#v", tun)
	}
	if _, exists := tun["dns-hijack"]; exists {
		t.Fatalf("RouterOS runtime projection retained dns-hijack: %#v", tun)
	}
	sum := sha256.Sum256([]byte(delivered))
	if response["sha256"] != hex.EncodeToString(sum[:]) {
		t.Fatalf("delivered config SHA-256 does not match payload: %#v", response["sha256"])
	}
	saved, err := app.store.GetNodeConfig(code)
	if err != nil {
		t.Fatalf("read saved node YAML: %v", err)
	}
	if saved == nil {
		t.Fatal("saved node YAML disappeared after runtime projection")
	}
	var savedConfig map[string]any
	if err := yaml.Unmarshal([]byte(saved.YAML), &savedConfig); err != nil {
		t.Fatalf("decode saved node YAML: %v", err)
	}
	savedTun, ok := savedConfig["tun"].(map[string]any)
	if !ok || savedTun["enable"] != true || savedTun["auto-route"] != true {
		t.Fatalf("RouterOS runtime projection overwrote the operator's saved TUN policy: %#v", savedConfig["tun"])
	}
	if _, exists := savedTun["dns-hijack"]; !exists {
		t.Fatalf("RouterOS runtime projection removed the operator's saved DNS policy: %#v", savedTun)
	}
	acknowledgeConfigSyncForTest(t, conn, response)
	if err := conn.WriteJSON(map[string]any{
		"type": "config.request", "id": "routeros-capability-unchanged", "config_sha256": response["sha256"],
		"active_config_generation": uint64(response["config_generation"].(float64)),
	}); err != nil {
		t.Fatalf("request unchanged RouterOS config: %v", err)
	}
	var unchanged map[string]any
	if err := conn.ReadJSON(&unchanged); err != nil {
		t.Fatalf("read unchanged RouterOS config response: %v", err)
	}
	if unchanged["type"] != "config.unchanged" || unchanged["sha256"] != response["sha256"] {
		t.Fatalf("RouterOS capability projection is not stable across sync: %#v", unchanged)
	}
	acknowledgeConfigSyncForTest(t, conn, unchanged)
}

func TestSmartDNSEnableCommandsAreIsolatedPerAgentInstance(t *testing.T) {
	app, firstCode, _ := websocketTestApp(t)
	const secondCode = "ws_node_02"
	if err := app.store.UpdateSettings(map[string]string{
		"agent_machine_" + secondCode: "ws-dedicated-secret-02",
		"smartdns_config_" + firstCode: "first-node-config",
		"smartdns_config_" + secondCode: "second-node-config",
	}); err != nil {
		t.Fatalf("seed second Agent instance: %v", err)
	}

	firstCommand, err := json.Marshal(map[string]any{
		"id": "smartdns-first-node", "type": "set_smartdns_enabled",
		"enabled": false, "config": "first-node-config",
	})
	if err != nil { t.Fatal(err) }
	secondCommand, err := json.Marshal(map[string]any{
		"id": "smartdns-second-node", "type": "set_smartdns_enabled",
		"enabled": true, "config": "second-node-config",
	})
	if err != nil { t.Fatal(err) }

	if err := app.store.QueueAuthorizedAgentCommand(firstCode, string(firstCommand)); err != nil {
		t.Fatalf("queue first Agent SmartDNS command: %v", err)
	}
	if err := app.store.QueueAuthorizedAgentCommand(secondCode, string(secondCommand)); err != nil {
		t.Fatalf("queue second Agent SmartDNS command: %v", err)
	}

	settings, err := app.store.GetSettings()
	if err != nil { t.Fatal(err) }
	if settings["agent_command_"+firstCode] == "" || settings["agent_command_"+secondCode] == "" {
		t.Fatalf("each Agent must have its own pending command: %#v", settings)
	}

	if _, matched, err := app.store.AckAgentCommandWithConfig(firstCode, "smartdns-first-node", "success", "disabled", "", time.Now().Unix()); err != nil || !matched {
		t.Fatalf("ack first Agent command: matched=%v err=%v", matched, err)
	}
	settings, err = app.store.GetSettings()
	if err != nil { t.Fatal(err) }
	if settings["smartdns_enabled_"+firstCode] != "false" {
		t.Fatalf("first Agent desired state not updated independently: %q", settings["smartdns_enabled_"+firstCode])
	}
	if settings["smartdns_enabled_"+secondCode] != "" {
		t.Fatalf("first Agent ACK leaked into second Agent state: %q", settings["smartdns_enabled_"+secondCode])
	}
	if settings["agent_command_"+secondCode] == "" {
		t.Fatal("first Agent ACK unexpectedly cleared second Agent pending command")
	}
	if settings["smartdns_config_"+firstCode] != "first-node-config" || settings["smartdns_config_"+secondCode] != "second-node-config" {
		t.Fatalf("per-Agent SmartDNS configs were mixed: first=%q second=%q", settings["smartdns_config_"+firstCode], settings["smartdns_config_"+secondCode])
	}
}


func TestFailedAgentWSConfigCanOnlyAdvanceAfterVerifiedRollbackAndPriorGeneration(t *testing.T) {
	desired := strings.Repeat("a", 64)
	payload, err := json.Marshal(map[string]any{
		"id": "failed-request", "config_generation": uint64(6), "sha256": desired,
	})
	if err != nil {
		t.Fatal(err)
	}
	base := agentWSConfigTransaction{
		ID: "failed-request", Generation: 6, BaseGeneration: 5, BaseGenerationKnown: true, DesiredSHA256: desired,
		State: "failed", RollbackState: "succeeded", Payload: payload,
		SmartDNSHealthKnownAtFailure: true, SmartDNSHealthyAtFailure: false,
	}
	tests := []struct {
		name string
		transaction agentWSConfigTransaction
		requestID string
		activeGeneration uint64
		runtimeMode string
		desiredSHA256 string
		smartDNSSHA256 string
		currentSmartDNSHealthy bool
		clientHash string
		clientSmartDNSHash string
		want bool
	}{
		{name: "verified rollback and recovered SmartDNS", transaction: base, requestID: "next-request", activeGeneration: 5, runtimeMode: "managed", desiredSHA256: desired, currentSmartDNSHealthy: true, want: true},
		{name: "generation gap rolls back to recorded base", transaction: func() agentWSConfigTransaction { x := base; x.Generation = 8; x.BaseGeneration = 6; x.BaseGenerationKnown = true; p, _ := json.Marshal(map[string]any{"id": x.ID, "config_generation": uint64(8), "sha256": desired}); x.Payload = p; return x }(), requestID: "next-request", activeGeneration: 6, runtimeMode: "managed", desiredSHA256: strings.Repeat("c", 64), want: true},
		{name: "generation gap rejects a different active base", transaction: func() agentWSConfigTransaction { x := base; x.Generation = 8; x.BaseGeneration = 6; x.BaseGenerationKnown = true; p, _ := json.Marshal(map[string]any{"id": x.ID, "config_generation": uint64(8), "base_generation": uint64(6), "sha256": desired}); x.Payload = p; return x }(), requestID: "next-request", activeGeneration: 5, runtimeMode: "managed", desiredSHA256: strings.Repeat("c", 64), want: false},
		{name: "known zero base generation remains valid", transaction: func() agentWSConfigTransaction { x := base; x.Generation = 1; x.BaseGeneration = 0; x.BaseGenerationKnown = true; p, _ := json.Marshal(map[string]any{"id": x.ID, "config_generation": uint64(1), "sha256": desired}); x.Payload = p; return x }(), requestID: "next-request", activeGeneration: 0, runtimeMode: "bootstrap_direct", desiredSHA256: strings.Repeat("c", 64), want: true},
		{name: "legacy transaction rejects mismatched restored digest", transaction: func() agentWSConfigTransaction { x := base; x.BaseGeneration = 0; x.BaseGenerationKnown = false; x.AppliedSHA256 = strings.Repeat("e", 64); p, _ := json.Marshal(map[string]any{"id": x.ID, "config_generation": uint64(6), "sha256": desired}); x.Payload = p; return x }(), requestID: "next-request", activeGeneration: 5, runtimeMode: "managed", clientHash: strings.Repeat("f", 64), desiredSHA256: strings.Repeat("c", 64), want: false},
		{name: "legacy transaction accepts exact restored digest", transaction: func() agentWSConfigTransaction { x := base; x.BaseGeneration = 0; x.BaseGenerationKnown = false; x.AppliedSHA256 = strings.Repeat("e", 64); p, _ := json.Marshal(map[string]any{"id": x.ID, "config_generation": uint64(6), "sha256": desired}); x.Payload = p; return x }(), requestID: "next-request", activeGeneration: 5, runtimeMode: "managed", clientHash: strings.Repeat("e", 64), desiredSHA256: strings.Repeat("c", 64), want: true},
		{name: "recorded base generation allows verified rollback", transaction: base, requestID: "next-request", activeGeneration: 5, desiredSHA256: strings.Repeat("c", 64), want: true},
		{name: "changed desired config may retry", transaction: base, requestID: "next-request", activeGeneration: 5, runtimeMode: "managed", desiredSHA256: strings.Repeat("c", 64), want: true},
		{name: "same request must replay original failure", transaction: base, requestID: "failed-request", activeGeneration: 5, runtimeMode: "managed", desiredSHA256: desired, currentSmartDNSHealthy: true, want: false},
		{name: "unchanged config and unhealthy SmartDNS must wait", transaction: base, requestID: "next-request", activeGeneration: 5, runtimeMode: "managed", desiredSHA256: desired, currentSmartDNSHealthy: false, want: false},
		{name: "recovered LKG after failed rollback may resume", transaction: func() agentWSConfigTransaction { x := base; x.RollbackState = "failed"; return x }(), requestID: "next-request", activeGeneration: 5, runtimeMode: "managed", desiredSHA256: strings.Repeat("c", 64), want: true},
		{name: "failed rollback while still Locked remains blocked", transaction: func() agentWSConfigTransaction { x := base; x.RollbackState = "failed"; return x }(), requestID: "next-request", activeGeneration: 0, runtimeMode: "locked", desiredSHA256: desired, currentSmartDNSHealthy: true, want: false},
		{name: "rollback not reported remains blocked", transaction: func() agentWSConfigTransaction { x := base; x.RollbackState = "not_reported"; return x }(), requestID: "next-request", activeGeneration: 5, desiredSHA256: desired, currentSmartDNSHealthy: true, want: false},
		{name: "stale active generation remains blocked", transaction: base, requestID: "next-request", activeGeneration: 4, desiredSHA256: strings.Repeat("c", 64), currentSmartDNSHealthy: true, want: false},
		{name: "future active generation remains blocked", transaction: base, requestID: "next-request", activeGeneration: 6, desiredSHA256: strings.Repeat("c", 64), currentSmartDNSHealthy: true, want: false},
		{name: "healthy at failure does not auto-retry unchanged config", transaction: func() agentWSConfigTransaction { x := base; x.SmartDNSHealthyAtFailure = true; return x }(), requestID: "next-request", activeGeneration: 5, desiredSHA256: desired, currentSmartDNSHealthy: true, want: false},
		{name: "legacy unknown health retries after healthy heartbeat", transaction: func() agentWSConfigTransaction { x := base; x.SmartDNSHealthKnownAtFailure = false; return x }(), requestID: "next-request", activeGeneration: 5, runtimeMode: "managed", desiredSHA256: desired, currentSmartDNSHealthy: true, want: true},
		{name: "changed SmartDNS config may retry", transaction: base, requestID: "next-request", activeGeneration: 5, desiredSHA256: desired, smartDNSSHA256: strings.Repeat("d", 64), want: true},
		{name: "invalid immutable snapshot remains blocked", transaction: func() agentWSConfigTransaction { x := base; x.Payload = []byte(`{}`); return x }(), requestID: "next-request", activeGeneration: 5, desiredSHA256: strings.Repeat("c", 64), currentSmartDNSHealthy: true, want: false},
		{name: "generation zero cannot be superseded", transaction: func() agentWSConfigTransaction { x := base; x.Generation = 0; return x }(), requestID: "next-request", activeGeneration: 0, desiredSHA256: strings.Repeat("c", 64), currentSmartDNSHealthy: true, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clientHash := tt.clientHash
			if clientHash == "" { clientHash = tt.transaction.AppliedSHA256 }
			clientSmartDNSHash := tt.clientSmartDNSHash
			if clientSmartDNSHash == "" { clientSmartDNSHash = tt.transaction.SmartDNSAppliedSHA256 }
			got := failedAgentWSConfigCanBeSuperseded(tt.transaction, tt.requestID, tt.activeGeneration, tt.runtimeMode, clientHash, clientSmartDNSHash, tt.desiredSHA256, tt.smartDNSSHA256, tt.currentSmartDNSHealthy)
			if got != tt.want {
				t.Fatalf("failed transaction supersession = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAgentWSConfigACKRejectsInvalidAndStaleTransactions(t *testing.T) {
	app, code, _ := websocketTestApp(t)
	desired := strings.Repeat("a", 64)
	smartDNS := strings.Repeat("b", 64)
	pending := agentWSConfigTransaction{
		ID: "request-current", Generation: 7, DesiredSHA256: desired,
		SmartDNSSHA256: smartDNS, State: "pending",
	}
	raw, err := json.Marshal(pending)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.store.UpdateSettings(map[string]string{
		"agent_config_transaction_" + code: string(raw),
	}); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		msg agentWSMessage
	}{
		{name: "stale request id", msg: agentWSMessage{ID: "request-old", ConfigGeneration: 7, ApplyState: "applied", AppliedSHA256: desired, SmartDNSAppliedSHA256: smartDNS, RollbackState: "none"}},
		{name: "stale generation", msg: agentWSMessage{ID: "request-current", ConfigGeneration: 6, ApplyState: "applied", AppliedSHA256: desired, SmartDNSAppliedSHA256: smartDNS, RollbackState: "none"}},
		{name: "wrong desired hash", msg: agentWSMessage{ID: "request-current", ConfigGeneration: 7, ApplyState: "applied", AppliedSHA256: strings.Repeat("c", 64), SmartDNSAppliedSHA256: smartDNS, RollbackState: "none"}},
		{name: "wrong SmartDNS hash", msg: agentWSMessage{ID: "request-current", ConfigGeneration: 7, ApplyState: "applied", AppliedSHA256: desired, SmartDNSAppliedSHA256: strings.Repeat("d", 64), RollbackState: "none"}},
		{name: "failed without rollback result", msg: agentWSMessage{ID: "request-current", ConfigGeneration: 7, ApplyState: "failed", RollbackState: "none"}},
		{name: "successful apply with rollback result", msg: agentWSMessage{ID: "request-current", ConfigGeneration: 7, ApplyState: "applied", AppliedSHA256: desired, SmartDNSAppliedSHA256: smartDNS, RollbackState: "succeeded"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := app.ackAgentWSConfig(code, tt.msg); err == nil {
				t.Fatal("invalid config ACK was accepted")
			}
			settings, err := app.store.GetSettings()
			if err != nil {
				t.Fatal(err)
			}
			var current agentWSConfigTransaction
			if err := json.Unmarshal([]byte(settings["agent_config_transaction_"+code]), &current); err != nil {
				t.Fatal(err)
			}
			if current.State != "pending" {
				t.Fatalf("invalid ACK mutated pending transaction: state=%q", current.State)
			}
		})
	}
}

func TestAgentWSActivatedReceiptRequiresExactAppliedTransaction(t *testing.T) {
	app, code, _ := websocketTestApp(t)
	policyHash := strings.Repeat("a", 64)
	smartDNSHash := strings.Repeat("b", 64)
	transaction := agentWSConfigTransaction{
		ID: "request-activated", Generation: 11, DesiredSHA256: policyHash,
		SmartDNSSHA256: smartDNSHash, State: "applied", ApplyState: "applied",
		AppliedSHA256: policyHash, SmartDNSAppliedSHA256: smartDNSHash,
	}
	raw, err := json.Marshal(transaction)
	if err != nil { t.Fatal(err) }
	if err := app.store.UpdateSettings(map[string]string{"agent_config_transaction_"+code:string(raw)}); err != nil { t.Fatal(err) }

	wrong := agentWSMessage{ID:transaction.ID,ConfigGeneration:transaction.Generation,
		AppliedSHA256:strings.Repeat("c",64),SmartDNSAppliedSHA256:smartDNSHash}
	if err := app.ackAgentWSActivated(code,wrong); err == nil { t.Fatal("wrong policy digest activation receipt was accepted") }

	valid := agentWSMessage{ID:transaction.ID,ConfigGeneration:transaction.Generation,
		AppliedSHA256:policyHash,SmartDNSAppliedSHA256:smartDNSHash}
	if err := app.ackAgentWSActivated(code,valid); err != nil { t.Fatalf("persist activation receipt: %v",err) }
	if err := app.ackAgentWSActivated(code,valid); err != nil { t.Fatalf("identical activation retry must be idempotent: %v",err) }

	conflict := valid
	conflict.SmartDNSAppliedSHA256 = strings.Repeat("d",64)
	if err := app.ackAgentWSActivated(code,conflict); err == nil { t.Fatal("conflicting activation retry was accepted") }

	settings, err := app.store.GetSettings()
	if err != nil { t.Fatal(err) }
	var current agentWSConfigTransaction
	if err := json.Unmarshal([]byte(settings["agent_config_transaction_"+code]),&current); err != nil { t.Fatal(err) }
	if current.State != "activated" || current.ActivatedAt == 0 {
		t.Fatalf("activation receipt was not durably recorded: %#v",current)
	}
}

func TestAgentWSConfigACKRecordsFailureAndAllowsOnlyIdenticalRetry(t *testing.T) {
	app, code, _ := websocketTestApp(t)
	pending := agentWSConfigTransaction{
		ID: "request-failed", Generation: 9, DesiredSHA256: strings.Repeat("a", 64),
		SmartDNSSHA256: strings.Repeat("b", 64), State: "pending",
	}
	raw, err := json.Marshal(pending)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.store.UpdateSettings(map[string]string{
		"agent_config_transaction_" + code: string(raw),
		"agent_status_" + code: `{"smartdns_dns_healthy":false}`,
	}); err != nil {
		t.Fatal(err)
	}
	msg := agentWSMessage{
		ID: pending.ID, ConfigGeneration: pending.Generation, ApplyState: "failed",
		RollbackState: "succeeded", Message: "validation failed; previous configuration restored",
	}
	if err := app.ackAgentWSConfig(code, msg); err != nil {
		t.Fatalf("record failed transaction: %v", err)
	}
	if err := app.ackAgentWSConfig(code, msg); err != nil {
		t.Fatalf("identical retry should be idempotent: %v", err)
	}
	conflict := msg
	conflict.RollbackState = "failed"
	if err := app.ackAgentWSConfig(code, conflict); err == nil {
		t.Fatal("conflicting retry was accepted")
	}
	settings, err := app.store.GetSettings()
	if err != nil {
		t.Fatal(err)
	}
	var current agentWSConfigTransaction
	if err := json.Unmarshal([]byte(settings["agent_config_transaction_"+code]), &current); err != nil {
		t.Fatal(err)
	}
	if current.State != "failed" || current.ApplyState != "failed" || current.RollbackState != "succeeded" {
		t.Fatalf("failed transaction was not durably recorded: %#v", current)
	}
	if !current.SmartDNSHealthKnownAtFailure || current.SmartDNSHealthyAtFailure {
		t.Fatalf("failed transaction must retain the observed unhealthy SmartDNS readiness: %#v", current)
	}
}


func TestAgentWebSocketOmitsManagedSmartDNSForUnsupportedImage(t *testing.T) {
	app, code, token := websocketTestApp(t)
	configYAML := "allow-lan: true\nmixed-port: 7890\nsecret: test-secret\ntun:\n  enable: true\ndns:\n  enable: true\n"
	if err := app.store.SaveNodeConfig(code, configYAML); err != nil {
		t.Fatalf("save node config: %v", err)
	}
	status, err := json.Marshal(map[string]any{"smartdns_available": false, "smartdns_control_supported": false, "smartdns_enabled": false})
	if err != nil {
		t.Fatalf("marshal Agent capability: %v", err)
	}
	if err := app.store.UpdateSettings(map[string]string{
		"agent_status_" + code: string(status),
		"smartdns_enabled_" + code: "true",
		"smartdns_config_" + code: "bind :6053\ncache-size 4096\n",
	}); err != nil {
		t.Fatalf("save unsupported image status and stale SmartDNS config: %v", err)
	}

	server := httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()
	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):], header)
	if err != nil {
		t.Fatalf("dial authenticated WebSocket: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var welcome map[string]any
	if err := conn.ReadJSON(&welcome); err != nil || welcome["type"] != "welcome" {
		t.Fatalf("read welcome: %#v, err=%v", welcome, err)
	}
	if err := conn.WriteJSON(map[string]any{"type": "config.request", "id": "no-smartdns-image", "config_sha256": "", "smartdns_config_sha256": ""}); err != nil {
		t.Fatalf("request config: %v", err)
	}
	var response map[string]any
	if err := conn.ReadJSON(&response); err != nil {
		t.Fatalf("read config response: %v", err)
	}
	if response["type"] != "config.sync" {
		t.Fatalf("expected normal Mihomo config sync, got %#v", response)
	}
	if _, exists := response["smartdns_yaml"]; exists {
		t.Fatalf("unsupported image received SmartDNS YAML: %#v", response["smartdns_yaml"])
	}
	if _, exists := response["smartdns_sha256"]; exists {
		t.Fatalf("unsupported image received SmartDNS hash: %#v", response["smartdns_sha256"])
	}
	yamlText, ok := response["yaml"].(string)
	if !ok || strings.Contains(yamlText, "127.0.0.1:6053") || strings.Contains(yamlText, "127.0.0.1:6054") || strings.Contains(yamlText, "PROCESS-NAME,smartdns") {
		t.Fatalf("unsupported image received SmartDNS-dependent Mihomo config: %q", yamlText)
	}
}


func TestAgentWSHostEgressACKPersistsIdempotentlyAndRejectsConflicts(t *testing.T) {
	app, code, _ := websocketTestApp(t)
	configHash := strings.Repeat("a", 64)
	transaction := agentWSConfigTransaction{
		ID: "request-host-egress", Generation: 14, DesiredSHA256: configHash,
		State: "activated", ApplyState: "applied", AppliedSHA256: configHash,
		ActivatedAt: time.Now().Unix(),
	}
	raw, err := json.Marshal(transaction)
	if err != nil { t.Fatal(err) }
	if err := app.store.UpdateSettings(map[string]string{"agent_config_transaction_"+code: string(raw)}); err != nil { t.Fatal(err) }
	now := time.Now().Unix()
	msg := agentWSMessage{
		ID: transaction.ID, ConfigGeneration: transaction.Generation,
		HostEgressTransactionID: "heg-1-host-tx-1", HostEgressGeneration: 1,
		HostEgressState: "acknowledged", HostAttestationSHA256: strings.Repeat("b",64),
		NetworkIdentitySHA256: strings.Repeat("c",64), RuntimeConfigSHA256: configHash,
		NFTExpectedSHA256: strings.Repeat("d",64), NFTReadbackSHA256: strings.Repeat("d",64),
		HostEgressObservedAt: now-20, HostEgressExpiresAt: now+100,
	}
	if err := app.ackAgentWSHostEgress(code,msg); err != nil { t.Fatalf("persist Host Egress ACK: %v",err) }
	if err := app.ackAgentWSHostEgress(code,msg); err != nil { t.Fatalf("identical Host Egress ACK must be idempotent: %v",err) }
	conflict := msg
	conflict.NFTReadbackSHA256 = strings.Repeat("e",64)
	if err := app.ackAgentWSHostEgress(code,conflict); err == nil { t.Fatal("conflicting duplicate ACK was accepted") }
	settings, err := app.store.GetSettings()
	if err != nil { t.Fatal(err) }
	var saved agentWSConfigTransaction
	if err := json.Unmarshal([]byte(settings["agent_config_transaction_"+code]), &saved); err != nil { t.Fatal(err) }
	if saved.HostEgressState != "acknowledged" || saved.HostEgressGeneration != 1 || saved.HostEgressTransactionID != "heg-1-host-tx-1" {
		t.Fatalf("Host Egress ACK was not durably persisted: %#v", saved)
	}
}

func TestAgentWSHostEgressACKExactReplayRemainsIdempotentAfterExpiry(t *testing.T) {
	app, code, _ := websocketTestApp(t)
	configHash := strings.Repeat("a", 64)
	now := time.Now().Unix()
	msg := agentWSMessage{
		ID: "request-expired-replay", ConfigGeneration: 5,
		HostEgressTransactionID: "heg-1-expired-replay", HostEgressGeneration: 1,
		HostEgressState: "acknowledged", HostAttestationSHA256: strings.Repeat("b",64),
		NetworkIdentitySHA256: strings.Repeat("c",64), RuntimeConfigSHA256: configHash,
		NFTExpectedSHA256: strings.Repeat("d",64), NFTReadbackSHA256: strings.Repeat("d",64),
		HostEgressObservedAt: now-600, HostEgressExpiresAt: now-300,
	}
	transaction := agentWSConfigTransaction{
		ID: msg.ID, Generation: msg.ConfigGeneration, DesiredSHA256: configHash,
		State: "activated", ApplyState: "applied", AppliedSHA256: configHash,
		HostEgressTransactionID: msg.HostEgressTransactionID,
		HostEgressGeneration: msg.HostEgressGeneration, HostEgressState: msg.HostEgressState,
		HostAttestationSHA256: msg.HostAttestationSHA256, NetworkIdentitySHA256: msg.NetworkIdentitySHA256,
		RuntimeConfigSHA256: msg.RuntimeConfigSHA256, NFTExpectedSHA256: msg.NFTExpectedSHA256,
		NFTReadbackSHA256: msg.NFTReadbackSHA256, HostEgressObservedAt: msg.HostEgressObservedAt,
		HostEgressExpiresAt: msg.HostEgressExpiresAt,
	}
	raw, err := json.Marshal(transaction)
	if err != nil { t.Fatal(err) }
	if err := app.store.UpdateSettings(map[string]string{
		"agent_config_transaction_"+code: string(raw),
		"host_egress_generation_"+code: "1",
	}); err != nil { t.Fatal(err) }
	if err := app.ackAgentWSHostEgress(code,msg); err != nil {
		t.Fatalf("exact persisted ACK replay must remain idempotent after expiry: %v",err)
	}
}

func TestAgentWSHostEgressACKFailsClosedOnStaleMismatchAndRecovery(t *testing.T) {
	newFixture := func(t *testing.T) (*App, string, agentWSMessage) {
		t.Helper()
		app, code, _ := websocketTestApp(t)
		hash := strings.Repeat("a",64)
		transaction := agentWSConfigTransaction{ID:"host-tx-config",Generation:3,DesiredSHA256:hash,
			State:"activated",ApplyState:"applied",AppliedSHA256:hash}
		raw,_ := json.Marshal(transaction)
		if err:=app.store.UpdateSettings(map[string]string{"agent_config_transaction_"+code:string(raw)});err!=nil{t.Fatal(err)}
		now:=time.Now().Unix()
		msg:=agentWSMessage{ID:transaction.ID,ConfigGeneration:3,HostEgressTransactionID:"heg-1-host-proof-1",
			HostEgressGeneration:1,HostEgressState:"acknowledged",HostAttestationSHA256:strings.Repeat("b",64),
			NetworkIdentitySHA256:strings.Repeat("c",64),RuntimeConfigSHA256:hash,
			NFTExpectedSHA256:strings.Repeat("d",64),NFTReadbackSHA256:strings.Repeat("d",64),
			HostEgressObservedAt:now-10,HostEgressExpiresAt:now+60}
		return app,code,msg
	}
	t.Run("unactivated transaction",func(t *testing.T){
		app,code,msg:=newFixture(t)
		settings,_:=app.store.GetSettings()
		var tx agentWSConfigTransaction
		_ = json.Unmarshal([]byte(settings["agent_config_transaction_"+code]),&tx)
		tx.State="applied"; raw,_:=json.Marshal(tx)
		_ = app.store.UpdateSettings(map[string]string{"agent_config_transaction_"+code:string(raw)})
		if err:=app.ackAgentWSHostEgress(code,msg);err==nil{t.Fatal("unactivated config accepted Host Egress ACK")}
	})
	t.Run("runtime digest mismatch",func(t *testing.T){
		app,code,msg:=newFixture(t);msg.RuntimeConfigSHA256=strings.Repeat("f",64)
		if err:=app.ackAgentWSHostEgress(code,msg);err==nil{t.Fatal("runtime digest mismatch accepted")}
	})
	t.Run("nft readback mismatch",func(t *testing.T){
		app,code,msg:=newFixture(t);msg.NFTReadbackSHA256=strings.Repeat("e",64)
		if err:=app.ackAgentWSHostEgress(code,msg);err==nil{t.Fatal("nft readback mismatch accepted")}
	})
	t.Run("expired evidence",func(t *testing.T){
		app,code,msg:=newFixture(t);msg.HostEgressObservedAt=time.Now().Add(-10*time.Minute).Unix()
		msg.HostEgressExpiresAt=time.Now().Add(-5*time.Minute).Unix()
		if err:=app.ackAgentWSHostEgress(code,msg);err==nil{t.Fatal("expired evidence accepted")}
	})
	t.Run("generation gap",func(t *testing.T){
		app,code,msg:=newFixture(t);msg.HostEgressGeneration=2
		if err:=app.ackAgentWSHostEgress(code,msg);err==nil{t.Fatal("future generation accepted")}
	})
	t.Run("recovery revokes readiness",func(t *testing.T){
		app,code,msg:=newFixture(t)
		if err:=app.ackAgentWSHostEgress(code,msg);err!=nil{t.Fatal(err)}
		msg.HostEgressTransactionID="heg-2-host-proof-2";msg.HostEgressGeneration=2
		msg.HostEgressState="recovery_required"
		msg.HostAttestationSHA256="";msg.NetworkIdentitySHA256="";msg.RuntimeConfigSHA256=""
		msg.NFTExpectedSHA256="";msg.NFTReadbackSHA256="";msg.HostEgressObservedAt=0;msg.HostEgressExpiresAt=0
		if err:=app.ackAgentWSHostEgress(code,msg);err!=nil{t.Fatalf("persist recovery state: %v",err)}
		settings,_:=app.store.GetSettings();var tx agentWSConfigTransaction
		_ = json.Unmarshal([]byte(settings["agent_config_transaction_"+code]),&tx)
		if tx.HostEgressState!="recovery_required"{t.Fatalf("readiness not revoked: %#v",tx)}
	})
}


func TestAgentWSHostEgressGenerationSurvivesNewConfigTransaction(t *testing.T) {
	app, code, _ := websocketTestApp(t)
	hash1 := strings.Repeat("a",64)
	tx1 := agentWSConfigTransaction{ID:"config-one",Generation:1,DesiredSHA256:hash1,AppliedSHA256:hash1,State:"activated",ApplyState:"applied"}
	raw,_:=json.Marshal(tx1)
	if err:=app.store.UpdateSettings(map[string]string{"agent_config_transaction_"+code:string(raw)});err!=nil{t.Fatal(err)}
	now:=time.Now().Unix()
	first:=agentWSMessage{ID:"config-one",ConfigGeneration:1,HostEgressTransactionID:"heg-1-proof-one",HostEgressGeneration:1,
		HostEgressState:"acknowledged",HostAttestationSHA256:strings.Repeat("b",64),NetworkIdentitySHA256:strings.Repeat("c",64),
		RuntimeConfigSHA256:hash1,NFTExpectedSHA256:strings.Repeat("d",64),NFTReadbackSHA256:strings.Repeat("d",64),
		HostEgressObservedAt:now-10,HostEgressExpiresAt:now+60}
	if err:=app.ackAgentWSHostEgress(code,first);err!=nil{t.Fatal(err)}
	hash2:=strings.Repeat("e",64)
	tx2:=agentWSConfigTransaction{ID:"config-two",Generation:2,DesiredSHA256:hash2,AppliedSHA256:hash2,State:"activated",ApplyState:"applied"}
	raw,_=json.Marshal(tx2)
	if err:=app.store.UpdateSettings(map[string]string{"agent_config_transaction_"+code:string(raw)});err!=nil{t.Fatal(err)}
	second:=agentWSMessage{ID:"config-two",ConfigGeneration:2,HostEgressTransactionID:"heg-2-proof-two",HostEgressGeneration:2,
		HostEgressState:"acknowledged",HostAttestationSHA256:strings.Repeat("f",64),NetworkIdentitySHA256:strings.Repeat("1",64),
		RuntimeConfigSHA256:hash2,NFTExpectedSHA256:strings.Repeat("2",64),NFTReadbackSHA256:strings.Repeat("2",64),
		HostEgressObservedAt:now-5,HostEgressExpiresAt:now+65}
	if err:=app.ackAgentWSHostEgress(code,second);err!=nil{t.Fatalf("monotonic host generation must survive a new config transaction: %v",err)}
	settings,err:=app.store.GetSettings();if err!=nil{t.Fatal(err)}
	if settings["host_egress_generation_"+code]!="2"{t.Fatalf("persisted host generation=%q want 2",settings["host_egress_generation_"+code])}
}


func TestAgentWebSocketDoesNotTreatAgentLocalSmartDNSHashAsManaged(t *testing.T) {
	app, code, token := websocketTestApp(t)
	configYAML := "allow-lan: true\nmixed-port: 7890\nsecret: test-secret\ntun:\n  enable: true\ndns:\n  enable: true\n"
	if err := app.store.SaveNodeConfig(code, configYAML); err != nil {
		t.Fatalf("save node config: %v", err)
	}
	status, err := json.Marshal(map[string]any{"smartdns_available": true, "smartdns_control_supported": true, "smartdns_enabled": true})
	if err != nil { t.Fatal(err) }
	if err := app.store.UpdateSettings(map[string]string{"agent_status_" + code: string(status)}); err != nil { t.Fatal(err) }

	server := httptest.NewServer(http.HandlerFunc(app.handleAgentWebSocket))
	defer server.Close()
	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):], header)
	if err != nil { t.Fatalf("dial authenticated WebSocket: %v", err) }
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var welcome map[string]any
	if err := conn.ReadJSON(&welcome); err != nil || welcome["type"] != "welcome" { t.Fatalf("read welcome: %#v, err=%v", welcome, err) }

	localSmartDNSHash := strings.Repeat("a", 64)
	if err := conn.WriteJSON(map[string]any{"type":"config.request", "id":"agent-local-smartdns", "config_sha256":"", "smartdns_config_sha256":localSmartDNSHash}); err != nil { t.Fatal(err) }
	var response map[string]any
	if err := conn.ReadJSON(&response); err != nil { t.Fatalf("read config response: %v", err) }
	if response["type"] != "config.sync" { t.Fatalf("expected config.sync, got %#v", response) }
	if _, exists := response["smartdns_yaml"]; exists { t.Fatalf("Master unexpectedly sent a SmartDNS snapshot: %#v", response) }
	if _, exists := response["smartdns_sha256"]; exists { t.Fatalf("Master unexpectedly assigned a Managed SmartDNS digest: %#v", response) }
}

func TestAgentWSHostEgressACKPersistsPlanV2BindingsAndRejectsConflicts(t *testing.T) {
	app, code, _ := websocketTestApp(t)
	hash := strings.Repeat("a", 64)
	tx := agentWSConfigTransaction{ID:"v2-config",Generation:9,DesiredSHA256:hash,AppliedSHA256:hash,State:"activated",ApplyState:"applied"}
	raw,err:=json.Marshal(tx);if err!=nil{t.Fatal(err)}
	if err:=app.store.UpdateSettings(map[string]string{"agent_config_transaction_"+code:string(raw)});err!=nil{t.Fatal(err)}
	now:=time.Now().Unix()
	msg:=agentWSMessage{
		ID:tx.ID,ConfigGeneration:tx.Generation,
		HostEgressTransactionID:"heg-1-v2-host-proof",HostEgressGeneration:1,
		PlanGeneration:12,PlanSHA256:strings.Repeat("e",64),PolicySHA256:strings.Repeat("f",64),
		HostEgressState:"acknowledged",HostAttestationSHA256:strings.Repeat("b",64),
		NetworkIdentitySHA256:strings.Repeat("c",64),RuntimeConfigSHA256:hash,
		NFTExpectedSHA256:strings.Repeat("d",64),NFTReadbackSHA256:strings.Repeat("d",64),
		HostEgressObservedAt:now-10,HostEgressExpiresAt:now+90,
	}
	if err:=app.ackAgentWSHostEgress(code,msg);err!=nil{t.Fatalf("persist v2 ACK: %v",err)}
	if err:=app.ackAgentWSHostEgress(code,msg);err!=nil{t.Fatalf("exact v2 ACK replay must be idempotent: %v",err)}
	conflict:=msg
	conflict.PlanSHA256=strings.Repeat("0",64)
	if err:=app.ackAgentWSHostEgress(code,conflict);err==nil{t.Fatal("conflicting Plan v2 digest replay was accepted")}
	settings,err:=app.store.GetSettings();if err!=nil{t.Fatal(err)}
	var saved agentWSConfigTransaction
	if err:=json.Unmarshal([]byte(settings["agent_config_transaction_"+code]),&saved);err!=nil{t.Fatal(err)}
	if saved.PlanGeneration!=12||saved.PlanSHA256!=msg.PlanSHA256||saved.PolicySHA256!=msg.PolicySHA256{
		t.Fatalf("Plan v2 ACK tuple was not persisted: %+v",saved)
	}
}

func TestValidateAgentWSStatusPlanV2SchemaBindings(t *testing.T) {
	valid := map[string]any{
		"mihomo_version":"v1.19.3","mihomo_healthy":true,
		"upload_total":float64(0),"download_total":float64(0),
		"upload_speed":float64(0),"download_speed":float64(0),
		"connections":float64(0),"config_sha256":"",
		"last_error":"","mihomo_runtime_rules_verified":true,
		"runtime_config_sha256":strings.Repeat("a",64),
		"runtime_config_generation":float64(8),
		"host_egress_attestation_schema":"s5m.host-egress.payload.v2",
		"plan_generation":float64(12),
		"plan_sha256":strings.Repeat("e",64),
		"policy_sha256":strings.Repeat("f",64),
	}
	if err:=validateAgentWSStatus(valid);err!=nil{t.Fatalf("valid Plan v2 heartbeat rejected: %v",err)}
	cases:=[]struct{name string;mutate func(map[string]any)}{
		{"missing plan generation",func(s map[string]any){delete(s,"plan_generation")}},
		{"invalid plan digest",func(s map[string]any){s["plan_sha256"]=strings.Repeat("E",64)}},
		{"unknown schema",func(s map[string]any){s["host_egress_attestation_schema"]="s5m.host-egress.payload.v3"}},
		{"v1 downgrade fields",func(s map[string]any){s["host_egress_attestation_schema"]="s5m.host-egress.payload.v1"}},
	}
	for _,tc:=range cases{t.Run(tc.name,func(t *testing.T){
		candidate:=map[string]any{}
		for key,value:=range valid{candidate[key]=value}
		tc.mutate(candidate)
		if err:=validateAgentWSStatus(candidate);err==nil{t.Fatal("invalid Plan v2 heartbeat was accepted")}
	})}
}
