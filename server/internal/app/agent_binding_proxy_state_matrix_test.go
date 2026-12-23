package app

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// TestAgentBindingAndProxyConfigurationStateMatrix keeps Agent authorization
// and device proxy inventory as independent dimensions. A configured proxy
// must never imply that an unbound Agent is authorized, and a bound Agent
// without an enabled device-owned proxy must remain fail-closed.
func TestAgentBindingAndProxyConfigurationStateMatrix(t *testing.T) {
	tests := []struct {
		name           string
		bound          bool
		proxyConfigured bool
	}{
		{name: "unbound_without_proxy", bound: false, proxyConfigured: false},
		{name: "unbound_with_proxy", bound: false, proxyConfigured: true},
		{name: "bound_without_proxy", bound: true, proxyConfigured: false},
		{name: "bound_with_proxy", bound: true, proxyConfigured: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			app, machineCode, token := websocketTestApp(t)
			settings := map[string]string{}
			if !tt.bound {
				// Revoke only the per-device credential. Keep the generated
				// JWT in the request to prove that a stale token is rejected.
				settings["agent_machine_"+machineCode] = ""
			}
			if err := app.store.UpdateSettings(settings); err != nil {
				t.Fatalf("UpdateSettings: %v", err)
			}

			if tt.proxyConfigured {
				if err := app.store.CreateProxy(&Proxy{
					Name: "matrix-device-proxy",
					Mode: "rule",
					Type: "socks5",
					Server: "192.0.2.10",
					Port: 1080,
					MachineCode: machineCode,
					SourceCIDR: "0.0.0.0/0",
					Enabled: true,
				}); err != nil {
					t.Fatalf("CreateProxy: %v", err)
				}
			}

			req := httptest.NewRequest("GET", "/api/v1/agent/ws", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			gotMachine, authErr := app.agentMachineFromRequest(req)
			if tt.bound {
				if authErr != nil {
					t.Fatalf("bound Agent was rejected: %v", authErr)
				}
				if gotMachine != machineCode {
					t.Fatalf("authorized machine = %q, want %q", gotMachine, machineCode)
				}
			} else if authErr == nil {
				t.Fatalf("unbound Agent was authorized as %q", gotMachine)
			}

			// Config generation is intentionally evaluated separately from
			// authentication: it is an internal/admin operation and must not
			// grant the Agent a WebSocket session or deliver credentials.
			generated, err := app.BuildConfigForMachine(machineCode)
			if err != nil {
				t.Fatalf("BuildConfigForMachine: %v", err)
			}
			if strings.Contains(strings.ToLower(generated), "smartdns") ||
				strings.Contains(generated, "127.0.0.1:6053") ||
				strings.Contains(generated, "127.0.0.1:6054") {
				t.Fatalf("Mihomo-only config must not depend on a SmartDNS process or listener:\\n%s", generated)
			}
			if !strings.Contains(generated, "respect-rules: true") {
				t.Fatalf("Mihomo DNS upstreams must obey proxy routing rules:\\n%s", generated)
			}
			if tt.proxyConfigured {
				if !strings.Contains(generated, "matrix-device-proxy") {
					t.Fatalf("device-owned proxy missing from generated config:\\n%s", generated)
				}
			} else if strings.Contains(generated, "matrix-device-proxy") {
				t.Fatalf("config unexpectedly contains a proxy for an empty device inventory:\\n%s", generated)
			}
		})
	}
}
