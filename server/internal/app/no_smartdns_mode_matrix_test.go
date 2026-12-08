package app

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// No-SmartDNS is a capability contract, not a business routing mode. Every
// business mode must retain its own rules while using the independent Mihomo
// resolver path and must not reference the SmartDNS-only listeners or process.
func TestNoSmartDNSAgentDNSContractAcrossBusinessModes(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "no-smartdns-mode-matrix.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.db.Close()

	modes := []string{"global", "rule", "split", "return", "game"}
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			machine := "node-" + mode
			if err := store.SetMachineProxyMode(machine, mode); err != nil {
				t.Fatalf("SetMachineProxyMode(%s): %v", mode, err)
			}
			status, err := json.Marshal(map[string]any{
				"smartdns_available": false,
				"smartdns_control_supported": false,
				"smartdns_enabled": false,
			})
			if err != nil {
				t.Fatalf("marshal Agent capability: %v", err)
			}
			if err := store.UpdateSettings(map[string]string{
				"agent_status_" + machine: string(status),
				// A stale/incorrect desired-on value must not override an
				// explicit negative capability report from the Agent.
				"smartdns_enabled_" + machine: "true",
			}); err != nil {
				t.Fatalf("UpdateSettings: %v", err)
			}

			got, err := (&App{store: store}).BuildConfigForMachine(machine)
			if err != nil {
				t.Fatalf("BuildConfigForMachine(%s): %v", mode, err)
			}
			var config map[string]any
			if err := yaml.Unmarshal([]byte(got), &config); err != nil {
				t.Fatalf("decode generated config: %v", err)
			}
			if config["mode"] != mode {
				t.Fatalf("business mode changed: got %#v, want %q", config["mode"], mode)
			}
			for _, forbidden := range []string{
				"127.0.0.1:6053", "127.0.0.1:6054",
				"SMARTDNS-PROXY", "PROCESS-NAME,smartdns",
			} {
				if strings.Contains(got, forbidden) {
					t.Fatalf("no-SmartDNS config contains forbidden reference %q:\n%s", forbidden, got)
				}
			}
			dns, ok := config["dns"].(map[string]any)
			if !ok {
				t.Fatalf("dns mapping missing: %#v", config["dns"])
			}
			if respect, ok := dns["respect-rules"].(bool); !ok || !respect {
				t.Fatalf("dns.respect-rules must remain true: %#v", dns["respect-rules"])
			}
			for _, key := range []string{"nameserver", "fallback"} {
				servers, ok := dns[key].([]any)
				if !ok || len(servers) == 0 {
					t.Fatalf("dns.%s must be a non-empty resolver list: %#v", key, dns[key])
				}
				for _, raw := range servers {
					endpoint, ok := raw.(string)
					if !ok || !(strings.HasPrefix(endpoint, "https://") || strings.HasPrefix(endpoint, "tls://")) {
						t.Errorf("dns.%s contains a non-encrypted endpoint: %#v", key, raw)
					}
				}
			}
			rules, ok := config["rules"].([]any)
			if !ok || len(rules) == 0 {
				t.Fatalf("business routing rules missing for %s mode: %#v", mode, config["rules"])
			}
		})
	}
}
