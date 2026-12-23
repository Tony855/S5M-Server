package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAgentBootstrapDNSSettingsArePerDeviceAndInvalidateApplyAuthorization(t *testing.T) {
	app, code, _ := websocketTestApp(t)
	otherCode := "ws_node_02"
	if err := app.store.UpdateSettings(map[string]string{
		"agent_machine_" + otherCode: "other-device-token",
		agentConfigApplyAuthorizationKey(code): "approved-before-dns-change",
	}); err != nil {
		t.Fatal(err)
	}
	body := `{"endpoint_ip":"1.1.1.1","tls_server_name":"cloudflare-dns.com","port":443,"path":"/dns-query"}`
	req := httptest.NewRequest(http.MethodPut, "/api/v1/nodes/"+code+"/bootstrap-dns", strings.NewReader(body))
	req.SetPathValue("code", code)
	rec := httptest.NewRecorder()
	app.handleSaveAgentBootstrapDNSSettings(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("save Bootstrap DNS settings: status=%d body=%s", rec.Code, rec.Body.String())
	}
	settings, err := app.store.GetSettings()
	if err != nil {
		t.Fatal(err)
	}
	if settings[agentConfigApplyAuthorizationKey(code)] != "" {
		t.Fatal("changing Bootstrap DNS must invalidate the previous explicit Apply authorization")
	}
	if settings[agentBootstrapDNSSettingsKey(code)] == "" {
		t.Fatal("device Bootstrap DNS settings were not persisted")
	}
	if settings[agentBootstrapDNSSettingsKey(otherCode)] != "" {
		t.Fatal("Bootstrap DNS settings leaked into another device")
	}

	getReq := httptest.NewRequest(http.MethodGet, "/api/v1/nodes/"+code+"/bootstrap-dns", nil)
	getReq.SetPathValue("code", code)
	getRec := httptest.NewRecorder()
	app.handleGetAgentBootstrapDNSSettings(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("get Bootstrap DNS settings: status=%d body=%s", getRec.Code, getRec.Body.String())
	}
	var response struct {
		Configured bool                    `json:"configured"`
		Settings   agentBootstrapDNSSettings `json:"settings"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if !response.Configured || response.Settings.EndpointIP != "1.1.1.1" ||
		response.Settings.TLSServerName != "cloudflare-dns.com" || response.Settings.Path != "/dns-query" {
		t.Fatalf("unexpected persisted device Bootstrap DNS settings: %#v", response)
	}
}

func TestAgentBootstrapDNSSettingsRejectHostnameEndpoint(t *testing.T) {
	app, code, _ := websocketTestApp(t)
	body := `{"endpoint_ip":"cloudflare-dns.com","tls_server_name":"cloudflare-dns.com","port":443,"path":"/dns-query"}`
	req := httptest.NewRequest(http.MethodPut, "/api/v1/nodes/"+code+"/bootstrap-dns", strings.NewReader(body))
	req.SetPathValue("code", code)
	rec := httptest.NewRecorder()
	app.handleSaveAgentBootstrapDNSSettings(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("hostname Bootstrap endpoint must be rejected: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestAgentBootstrapDNSSettingsBecomeGenerationBoundSnapshot(t *testing.T) {
	raw := `{"endpoint_ip":"8.8.8.8","tls_server_name":"dns.google","port":443,"path":"/dns-query"}`
	config, err := buildAgentBootstrapDNSConfig(raw, 29)
	if err != nil {
		t.Fatal(err)
	}
	if config == nil || config.Generation != 29 || config.SHA256 == "" {
		t.Fatalf("unexpected generated Bootstrap DNS snapshot: %#v", config)
	}
	payload, err := json.Marshal(map[string]any{
		"id": "bootstrap-snapshot-29", "config_generation": uint64(29),
		"sha256": strings.Repeat("a", 64), "yaml": "mixed-port: 7890\n",
		"bootstrap_dns": config,
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := agentWSBootstrapDNSDigestFromPayload(payload, 29)
	if err != nil || got != config.SHA256 {
		t.Fatalf("Master snapshot digest mismatch: got=%q want=%q err=%v", got, config.SHA256, err)
	}
	if _, err := buildAgentBootstrapDNSConfig(raw, 0); err == nil {
		t.Fatal("zero generation must not produce a Bootstrap DNS snapshot")
	}
}


func TestAgentBootstrapDNSSnapshotRejectsUnknownNestedFields(t *testing.T) {
	config, err := buildAgentBootstrapDNSConfig(`{"endpoint_ip":"1.1.1.1","tls_server_name":"cloudflare-dns.com","port":443,"path":"/dns-query"}`, 33)
	if err != nil { t.Fatal(err) }
	payload, err := json.Marshal(map[string]any{
		"id": "bootstrap-33", "config_generation": uint64(33),
		"sha256": strings.Repeat("a", 64), "yaml": "mixed-port: 7890\n",
		"bootstrap_dns": map[string]any{
			"schema_version": config.SchemaVersion, "generation": config.Generation,
			"endpoint_ip": config.EndpointIP, "tls_server_name": config.TLSServerName,
			"port": config.Port, "path": config.Path, "sha256": config.SHA256,
			"unexpected": "must-not-be-ignored",
		},
	})
	if err != nil { t.Fatal(err) }
	if _, err := agentWSBootstrapDNSDigestFromPayload(payload, 33); err == nil {
		t.Fatal("unknown Bootstrap DNS fields must be rejected")
	}
}

func TestFailedConfigCanBeSupersededWhenOnlyBootstrapDNSEndpointChanges(t *testing.T) {
	yaml := "mixed-port: 7890\n"
	sum := sha256.Sum256([]byte(yaml))
	policyHash := hex.EncodeToString(sum[:])
	oldConfig, err := buildAgentBootstrapDNSConfig(`{"endpoint_ip":"1.1.1.1","tls_server_name":"cloudflare-dns.com","port":443,"path":"/dns-query"}`, 7)
	if err != nil { t.Fatal(err) }
	payload, err := json.Marshal(map[string]any{
		"type": "config.sync", "id": "failed-bootstrap-7",
		"config_generation": uint64(7), "sha256": policyHash, "yaml": yaml,
		"bootstrap_dns": oldConfig,
	})
	if err != nil { t.Fatal(err) }
	existing := agentWSConfigTransaction{
		ID: "failed-bootstrap-7", Generation: 7, BaseGeneration: 6, BaseGenerationKnown: true,
		DesiredSHA256: policyHash, BootstrapDNSSHA256: oldConfig.SHA256,
		State: "failed", RollbackState: "succeeded", Payload: payload,
	}
	changedConfig, err := buildAgentBootstrapDNSConfig(`{"endpoint_ip":"8.8.8.8","tls_server_name":"dns.google","port":443,"path":"/dns-query"}`, 8)
	if err != nil { t.Fatal(err) }
	if !failedAgentWSConfigCanBeSuperseded(existing, "retry-8", 6, "managed", policyHash, policyHash, changedConfig) {
		t.Fatal("a verified rollback must allow a new explicit Apply when only the Bootstrap DNS endpoint changed")
	}
	unchangedConfig, err := buildAgentBootstrapDNSConfig(`{"endpoint_ip":"1.1.1.1","tls_server_name":"cloudflare-dns.com","port":443,"path":"/dns-query"}`, 8)
	if err != nil { t.Fatal(err) }
	if failedAgentWSConfigCanBeSuperseded(existing, "retry-8", 6, "managed", policyHash, policyHash, unchangedConfig) {
		t.Fatal("an unchanged failed transaction must not be retried only because generation changed")
	}
}


func TestAgentApplyAuthorizationIsBoundToBootstrapDNSSource(t *testing.T) {
	yaml := "mixed-port: 7890\n"
	bootstrapSourceHash := agentConfigSourceHash(`{"endpoint_ip":"1.1.1.1","tls_server_name":"cloudflare-dns.com","port":443,"path":"/dns-query"}`)
	authorization := agentConfigApplyAuthorization{
		NodeYAMLSHA256: agentConfigSourceHash(yaml),
		BootstrapDNSSourceSHA256: bootstrapSourceHash,
		BaseGeneration: 4,
		IssuedAt: time.Now().Unix(),
	}
	raw, err := json.Marshal(authorization)
	if err != nil { t.Fatal(err) }
	if !validAgentConfigApplyAuthorization(string(raw), yaml, 4, bootstrapSourceHash) {
		t.Fatal("authorization for exact Bootstrap DNS settings should be valid")
	}
	if validAgentConfigApplyAuthorization(string(raw), yaml, 4, agentConfigSourceHash("different endpoint")) {
		t.Fatal("authorization must be invalid after Bootstrap DNS settings change")
	}
	if validAgentConfigApplyAuthorization(string(raw), yaml, 4, "") {
		t.Fatal("authorization must not survive removal/change of Bootstrap DNS settings")
	}
}
