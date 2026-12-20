package app

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestNoSmartDNSBusinessModeMatrixKeepsBusinessRulesIndependent(t *testing.T) {
	modes := []string{"global", "rule", "split", "return", "game"}
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			store, err := OpenStore(filepath.Join(t.TempDir(), "no-smartdns-"+mode+".db"))
			if err != nil {
				t.Fatalf("OpenStore: %v", err)
			}
			defer store.db.Close()

			const machine = "node-no-smartdns"
			const secret = "test-secret"
			if err := store.SetMachineProxyMode(machine, mode); err != nil {
				t.Fatalf("SetMachineProxyMode: %v", err)
			}
			if err := store.CreateProxy(&Proxy{
				Name: "global-egress", Type: "socks5", Server: "192.0.2.10",
				Port: 1080, MachineCode: machine, Enabled: true,
			}); err != nil {
				t.Fatalf("CreateProxy: %v", err)
			}
			status, err := json.Marshal(map[string]any{
				"smartdns_available": false,
				"smartdns_control_supported": false,
				"smartdns_enabled": false,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := store.UpdateSettings(map[string]string{
				"agent_status_" + machine: string(status),
				"smartdns_enabled_" + machine: "true",
				"agent_mihomo_secret_" + machine: secret,
			}); err != nil {
				t.Fatalf("UpdateSettings: %v", err)
			}

			app := &App{store: store}
			got, err := app.BuildConfigForMachine(machine)
			if err != nil {
				t.Fatalf("BuildConfigForMachine: %v", err)
			}
			for _, forbidden := range []string{
				"127.0.0.1:6053", "127.0.0.1:6054",
				"SMARTDNS-PROXY", "PROCESS-NAME,smartdns,",
				"AND,((PROCESS-NAME,smartdns),", "IP-CIDR,223.5.5.5/32,DIRECT,no-resolve",
			} {
				if strings.Contains(got, forbidden) {
					t.Fatalf("no-SmartDNS %s config contains %q:\n%s", mode, forbidden, got)
				}
			}
			for _, required := range []string{
				"https://dns.cloudflare.com/dns-query",
				"https://dns.google/dns-query",
				"respect-rules: true",
			} {
				if !strings.Contains(got, required) {
					t.Fatalf("no-SmartDNS %s config lost %q:\n%s", mode, required, got)
				}
			}


			// DNS transport must remain proxy-pinned even when business traffic
			// intentionally ends in MATCH,DIRECT (return/game modes).
			for _, required := range []string{
				"https://dns.cloudflare.com/dns-query#PROXY",
				"https://dns.google/dns-query#PROXY",
			} {
				if !strings.Contains(got, required) {
					t.Fatalf("no-SmartDNS %s DNS upstream is not pinned to PROXY (%q):\\n%s", mode, required, got)
				}
			}

			expected, err := buildConfigFromProxiesWithMode(
				[]Proxy{{Name: "global-egress", Type: "socks5", Server: "192.0.2.10", Port: 1080, MachineCode: machine, Enabled: true}},
				machine, secret, mode, "",
			)
			if err != nil {
				t.Fatalf("build baseline business config: %v", err)
			}
			expected, err = removeGeneratedSmartDNSProcessRules(expected)
			if err != nil {
				t.Fatalf("remove optional SmartDNS process rule from baseline: %v", err)
			}
			var actualDoc, expectedDoc map[string]any
			if err := yaml.Unmarshal([]byte(got), &actualDoc); err != nil {
				t.Fatalf("decode generated config: %v", err)
			}
			if err := yaml.Unmarshal([]byte(expected), &expectedDoc); err != nil {
				t.Fatalf("decode baseline config: %v", err)
			}
			if !reflect.DeepEqual(actualDoc["rules"], expectedDoc["rules"]) {
				t.Fatalf("no-SmartDNS projection changed %s business rules:\nactual: %#v\nexpected: %#v", mode, actualDoc["rules"], expectedDoc["rules"])
			}
		})
	}
}


func TestGlobalBusinessModeUsesOnlyTheSelectedDevicesBoundProxies(t *testing.T) {
	proxies := []Proxy{
		{Name:"node-a-egress",Type:"socks5",Server:"192.0.2.10",Port:1080,MachineCode:"node-a",Enabled:true},
		{Name:"node-b-egress",Type:"socks5",Server:"192.0.2.11",Port:1080,MachineCode:"node-b",Enabled:true},
		{Name:"staged-egress",Type:"socks5",Server:"192.0.2.12",Port:1080,MachineCode:"",Enabled:true},
	}
	for _, tc := range []struct{ machine, own, other string }{
		{machine:"node-a",own:"node-a-egress",other:"node-b-egress"},
		{machine:"node-b",own:"node-b-egress",other:"node-a-egress"},
	} {
		got, err := buildConfigFromProxiesWithMode(proxies, tc.machine, "test-secret", "global", "")
		if err != nil { t.Fatalf("%s config: %v", tc.machine, err) }
		if !strings.Contains(got, tc.own) || !strings.Contains(got, "MATCH,PROXY") {
			t.Fatalf("%s global business mode omitted its bound proxy: %s", tc.machine, got)
		}
		for _, forbidden := range []string{tc.other,"staged-egress"} {
			if strings.Contains(got, forbidden) { t.Fatalf("%s global business mode leaked %q",tc.machine,forbidden) }
		}
	}
	got, err := buildConfigFromProxiesWithMode(proxies, "node-c", "test-secret", "global", "")
	if err != nil { t.Fatal(err) }
	if !strings.Contains(got,"MATCH,REJECT") || strings.Contains(got,"MATCH,DIRECT") {
		t.Fatalf("global mode without a device-owned proxy must remain fail-closed: %s",got)
	}
}
