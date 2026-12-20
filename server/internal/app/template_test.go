package app

import (
	"encoding/json"
	"strings"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestValidateMihomoTemplate(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		wantErr bool
	}{
		{name: "valid fail-closed starter", yaml: defaultMihomoTemplate},
		{name: "empty", yaml: "  \n", wantErr: true},
		{name: "invalid syntax", yaml: "mixed-port: [\n", wantErr: true},
		{name: "empty document", yaml: "{}\n", wantErr: true},
		{name: "invalid secret type", yaml: "secret: 123\n", wantErr: true},
		{name: "invalid tun type", yaml: "tun: true\n", wantErr: true},
		{name: "invalid dns type", yaml: "dns: true\n", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateMihomoTemplate(tt.yaml)
			if (err != nil) != tt.wantErr {
				t.Fatalf("validateMihomoTemplate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestDefaultMihomoTemplateIsUsableStarter(t *testing.T) {
	if err := validateMihomoTemplate(defaultMihomoTemplate); err != nil {
		t.Fatalf("default Mihomo template should be valid YAML: %v", err)
	}
	for _, want := range []string{
		"allow-lan: false",
		"external-controller: 127.0.0.1:8088",
		"listen: 127.0.0.1:5353",
		"enable: true",
		"respect-rules: true",
		"MATCH,REJECT",
		"DOMAIN,bind.v2net.cc,DIRECT",
	} {
		if !strings.Contains(defaultMihomoTemplate, want) {
			t.Errorf("default template missing %q", want)
		}
	}
	if strings.Contains(defaultMihomoTemplate, "127.0.0.1:6053") || strings.Contains(defaultMihomoTemplate, "MATCH,DIRECT") {
		t.Fatal("starter template must not depend on SmartDNS or use a DIRECT catch-all")
	}
	if strings.Contains(defaultMihomoTemplate, "151.242.11.70") ||
		strings.Contains(defaultMihomoTemplate, "0103da505e81003e") {
		t.Fatal("starter template must not expose a user's proxy endpoint or API secret")
	}

	for _, want := range []string{"proxies: []", "proxy-groups: []", "rules:", "tun:", "auto-route: true"} {
		if !strings.Contains(defaultMihomoTemplate, want) {
			t.Errorf("default template missing baseline section %q", want)
		}
	}
	for _, unwanted := range []string{"mixed-port:", "socks-port:", "redir-port:", "tproxy-port:", "listeners:", "allow-lan: true", "YOUR_PROXY_SERVER", "221111cdn"} {
		if strings.Contains(defaultMihomoTemplate, unwanted) {
			t.Fatalf("default template must not contain placeholder/hard-coded rule %q", unwanted)
		}
	}
}

func TestHashConfigIsStable(t *testing.T) {
	yaml := "mixed-port: 7890\nmode: rule\n"
	if got, want := hashConfig(yaml), hashConfig(yaml); got != want {
		t.Fatalf("hashConfig is not stable: %q != %q", got, want)
	}
	if hashConfig(yaml) == hashConfig(yaml+"# changed\n") {
		t.Fatal("different YAML unexpectedly produced the same hash")
	}
}


func TestPublishMihomoTemplateRejectsMalformedJSON(t *testing.T) {
	a, cleanup := newTemplateTestApp(t)
	defer cleanup()
	if err := a.store.UpdateSettings(map[string]string{"mihomo_template_draft": defaultMihomoTemplate}); err != nil {
		t.Fatalf("seed draft: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/mihomo/template/publish", strings.NewReader("{"))
	rec := httptest.NewRecorder()
	a.handlePublishMihomoTemplate(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
	}
	var count int
	if err := a.store.db.QueryRow("SELECT COUNT(*) FROM mihomo_template_versions").Scan(&count); err != nil {
		t.Fatalf("count versions: %v", err)
	}
	if count != 0 {
		t.Fatalf("malformed publish request created %d versions", count)
	}
}

func TestGetNodeTemplateStatusFailsOnConfigReadError(t *testing.T) {
	a, cleanup := newTemplateTestApp(t)
	defer cleanup()
	if _, err := a.store.db.Exec("INSERT INTO node_template_bindings(machine_code,template_version,config_sha256,source,updated_at) VALUES('node-a',1,'hash','template','now')"); err != nil {
		t.Fatalf("seed binding: %v", err)
	}
	if _, err := a.store.db.Exec("DROP TABLE node_configs"); err != nil {
		t.Fatalf("drop node configs: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/mihomo/template/status", nil)
	rec := httptest.NewRecorder()
	a.handleGetNodeTemplateStatus(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500; body=%s", rec.Code, rec.Body.String())
	}
}


func TestValidateMihomoTemplateRejectsUnsafeDNSAndRoutes(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{name: "catch all direct", yaml: strings.Replace(defaultMihomoTemplate, "MATCH,REJECT", "MATCH,DIRECT", 1)},
		{name: "plaintext DNS", yaml: strings.Replace(defaultMihomoTemplate, "https://dns.cloudflare.com/dns-query", "8.8.8.8", 1)},
		{name: "DNS rules ignored", yaml: strings.Replace(defaultMihomoTemplate, "respect-rules: true", "respect-rules: false", 1)},
		{name: "unapproved direct", yaml: strings.Replace(defaultMihomoTemplate, "IP-CIDR,223.5.5.5/32,DIRECT,no-resolve", "DOMAIN-SUFFIX,example.com,DIRECT", 1)},
		{name: "SmartDNS loopback dependency", yaml: strings.Replace(defaultMihomoTemplate, "https://dns.cloudflare.com/dns-query", "127.0.0.1:6053", 1)},
		{name: "hostname bootstrap", yaml: strings.Replace(defaultMihomoTemplate, "tls://223.5.5.5", "tls://dns.alidns.com", 1)},
		{name: "duplicate DNS key", yaml: strings.Replace(defaultMihomoTemplate, "  enable: true", "  enable: true\n  enable: false", 1)},
		{name: "LAN exposure", yaml: strings.Replace(defaultMihomoTemplate, "allow-lan: false", "allow-lan: true", 1)},
		{name: "public DNS listener", yaml: strings.Replace(defaultMihomoTemplate, "127.0.0.1:5353", "0.0.0.0:5353", 1)},
		{name: "public controller listener", yaml: strings.Replace(defaultMihomoTemplate, "127.0.0.1:8088", "0.0.0.0:8088", 1)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateMihomoTemplate(tc.yaml); err == nil {
				t.Fatal("unsafe template unexpectedly passed validation")
			}
		})
	}
}

func TestValidateMihomoTemplateAllowsOnlyEncryptedBootstrapDirect(t *testing.T) {
	if err := validateMihomoTemplate(defaultMihomoTemplate); err != nil {
		t.Fatalf("safe bootstrap exceptions should be accepted: %v", err)
	}
}


func TestValidateMihomoTemplateDoesNotRequireControllerBinary(t *testing.T) {
	body, err := json.Marshal(map[string]string{"yaml": defaultMihomoTemplate})
	if err != nil { t.Fatalf("marshal request: %v", err) }
	req := httptest.NewRequest(http.MethodPost, "/api/v1/mihomo/template/validate", strings.NewReader(string(body)))
	rec := httptest.NewRecorder()
	(&App{}).handleValidateMihomoTemplate(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil { t.Fatalf("decode response: %v", err) }
	if payload["validated_by"] != "server-static-validator" || payload["runtime_validation"] != "agent-apply" {
		t.Fatalf("validation must be truthful about Agent-side runtime validation: %#v", payload)
	}
}


func TestValidateMihomoTemplateRejectsDirectInLogicalRules(t *testing.T) {
	cases := []struct { name, rule string }{
		{name: "AND", rule: "  - AND,((NETWORK,tcp),(DST-PORT,443)),DIRECT\\n"},
		{name: "OR", rule: "  - OR,((NETWORK,tcp),(NETWORK,udp)),DIRECT\\n"},
		{name: "NOT", rule: "  - NOT,((DOMAIN,example.com)),DIRECT\\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			yaml := strings.Replace(defaultMihomoTemplate, "  - MATCH,REJECT", tc.rule+"  - MATCH,REJECT", 1)
			if err := validateMihomoTemplate(yaml); err == nil {
				t.Fatal("logical DIRECT rule unexpectedly passed template security validation")
			}
		})
	}
}

func TestValidateMihomoTemplateRejectsDirectInsideSubRules(t *testing.T) {
	yaml := strings.Replace(defaultMihomoTemplate, "  - MATCH,REJECT",
		"  - SUB-RULE,(NETWORK,tcp),unsafe-sub\\n  - MATCH,REJECT", 1)
	yaml += "\\nsub-rules:\\n  unsafe-sub:\\n    - DOMAIN,example.com,DIRECT\\n    - MATCH,REJECT\\n"
	if err := validateMihomoTemplate(yaml); err == nil {
		t.Fatal("DIRECT inside sub-rules unexpectedly passed template security validation")
	}
}

func TestValidateMihomoTemplateRejectsUnknownSubRuleReference(t *testing.T) {
	yaml := strings.Replace(defaultMihomoTemplate, "  - MATCH,REJECT",
		"  - SUB-RULE,(NETWORK,tcp),missing-sub\\n  - MATCH,REJECT", 1)
	if err := validateMihomoTemplate(yaml); err == nil {
		t.Fatal("unknown SUB-RULE reference unexpectedly passed validation")
	}
}
