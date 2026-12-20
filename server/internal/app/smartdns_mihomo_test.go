package app

import (
	"fmt"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestApplySmartDNSSharedFallbackCreatesDynamicFallbackGroup(t *testing.T) {
	input := `mode: rule
proxies:
  - name: node-a
    type: socks5
    server: 192.0.2.1
    port: 1080
  - name: node-b
    type: socks5
    server: 192.0.2.2
    port: 1080
rules:
  - DOMAIN-SUFFIX,v2net.cc,DIRECT
  - PROCESS-NAME,smartdns,node-a
  - SRC-IP-CIDR,192.168.18.23/32,node-b
  - MATCH,REJECT
`
	plan := SmartDNSRoutingPlan{
		Mode: SmartDNSProxyModeShared, Strategy: SmartDNSStrategyFallback,
		GroupName: SmartDNSGroupName, ProxyNames: []string{"node-a", "node-b"},
		IPv4ProxyName: "node-a", IPv6ProxyName: "node-b",
	}
	got, err := applySmartDNSSharedFallback(input, plan)
	if err != nil { t.Fatal(err) }
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(got), &doc); err != nil { t.Fatalf("invalid output YAML: %v", err) }
	groups, ok := doc["proxy-groups"].([]any)
	if !ok || len(groups) != 1 { t.Fatalf("unexpected proxy-groups: %#v", doc["proxy-groups"]) }
	group := groups[0].(map[string]any)
	if group["type"] != "fallback" || group["url"] != "https://www.gstatic.com/generate_204" {
		t.Fatalf("unexpected fallback group: %#v", group)
	}
	names := group["proxies"].([]any)
	if len(names) != 2 || names[0] != "node-a" || names[1] != "node-b" { t.Fatalf("proxy order lost: %#v", names) }
	rules := doc["rules"].([]any)
	if rules[12] != "PROCESS-NAME,smartdns,SMARTDNS-PROXY" { t.Fatalf("SmartDNS rule not redirected: %#v", rules) }
	if rules[13] != "SRC-IP-CIDR,192.168.18.23/32,node-b" { t.Fatalf("ordinary client route changed: %#v", rules) }
}

func TestApplySmartDNSSharedFallbackRejectsBootstrapWithoutProxy(t *testing.T) {
	input := `rules:
  - PROCESS-NAME,smartdns,DIRECT
  - MATCH,REJECT
`
	got, err := applySmartDNSSharedFallback(input, SmartDNSRoutingPlan{Mode: SmartDNSProxyModeShared})
	if err != nil { t.Fatal(err) }
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(got), &doc); err != nil { t.Fatal(err) }
	rules := doc["rules"].([]any)
	if rules[0] != "IN-PORT,7891,REJECT" ||
		rules[1] != "AND,((PROCESS-NAME,smartdns),(NETWORK,udp),(DST-PORT,53)),REJECT" ||
		rules[2] != "AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,53)),REJECT" {
		t.Fatalf("bootstrap DNS must fail closed without a proxy: %#v", rules)
	}
}

func TestApplySmartDNSSharedFallbackRejectsReservedNameCollision(t *testing.T) {
	plan := SmartDNSRoutingPlan{Mode: SmartDNSProxyModeShared, Strategy: SmartDNSStrategyFallback, ProxyNames: []string{"node-a"}, IPv4ProxyName: "node-a", IPv6ProxyName: "node-a"}
	for _, input := range []string{
		"proxy-groups:\n  - name: SMARTDNS-PROXY\n    type: select\n    proxies: [node-a]\nrules:\n  - PROCESS-NAME,smartdns,node-a\n",
	} {
		if _, err := applySmartDNSSharedFallback(input, plan); err == nil { t.Fatalf("expected error for %s", input) }
	}
}

func TestApplySmartDNSSharedFallbackLeavesLegacyDocumentUntouched(t *testing.T) {
	input := "rules:\n  - MATCH,DIRECT\n"
	got, err := applySmartDNSSharedFallback(input, SmartDNSRoutingPlan{Mode: "legacy"})
	if err != nil { t.Fatal(err) }
	if got != input { t.Fatalf("legacy document changed: %q", got) }
	if strings.TrimSpace(got) == "" { t.Fatal("empty legacy document") }
}


func TestApplySmartDNSSharedFallbackInsertsBeforeCustomDomainAndIPRules(t *testing.T) {
	input := `rules:
  - DOMAIN-SUFFIX,v2net.cc,DIRECT
  - DOMAIN,controller.example.com,DIRECT
  - DOMAIN,private.example.com,DIRECT
  - IP-CIDR,192.0.2.0/24,DIRECT,no-resolve
  - MATCH,DIRECT
proxies:
  - name: node-a
    type: socks5
    server: 192.0.2.1
    port: 1080
`
	plan := SmartDNSRoutingPlan{Mode: SmartDNSProxyModeShared, Strategy: SmartDNSStrategyFallback, ProxyNames: []string{"node-a"}, IPv4ProxyName: "node-a", IPv6ProxyName: "node-a"}
	got, err := applySmartDNSSharedFallback(input, plan)
	if err != nil { t.Fatal(err) }
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(got), &doc); err != nil { t.Fatal(err) }
	rules := doc["rules"].([]any)
	want := []string{
		"DOMAIN-SUFFIX,v2net.cc,DIRECT",
		"DOMAIN,controller.example.com,DIRECT",
		"IN-PORT,7891,SMARTDNS-PROXY",
		"AND,((PROCESS-NAME,smartdns),(NETWORK,udp),(DST-PORT,53)),SMARTDNS-PROXY",
		"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,53)),SMARTDNS-PROXY",
		"IP-CIDR,223.5.5.5/32,DIRECT,no-resolve",
		"IP-CIDR,223.6.6.6/32,DIRECT,no-resolve",
		"IP-CIDR,1.12.12.12/32,DIRECT,no-resolve",
		"IP-CIDR,120.53.53.53/32,DIRECT,no-resolve",
		"IP-CIDR6,2400:3200::1/128,DIRECT,no-resolve",
		"IP-CIDR6,2400:3200:baba::1/128,DIRECT,no-resolve",
		"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/0)),node-a",
		"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0)),node-a",
		"PROCESS-NAME,smartdns,SMARTDNS-PROXY",
		"DOMAIN,private.example.com,DIRECT",
		"IP-CIDR,192.0.2.0/24,DIRECT,no-resolve",
		"MATCH,DIRECT",
	}
	if len(rules) != len(want) { t.Fatalf("rules length = %d, want %d: %#v", len(rules), len(want), rules) }
	for i := range want {
		if rules[i] != want[i] { t.Errorf("rules[%d] = %#v, want %#v", i, rules[i], want[i]) }
	}
}

func TestApplySmartDNSSharedFallbackDoesNotSkipArbitraryDomainRule(t *testing.T) {
	input := `rules:
  - DOMAIN,custom.example.com,DIRECT
  - MATCH,DIRECT
proxies:
  - name: node-a
    type: socks5
    server: 192.0.2.1
    port: 1080
`
	plan := SmartDNSRoutingPlan{Mode: SmartDNSProxyModeShared, Strategy: SmartDNSStrategyFallback, ProxyNames: []string{"node-a"}, IPv4ProxyName: "node-a", IPv6ProxyName: "node-a"}
	got, err := applySmartDNSSharedFallback(input, plan)
	if err != nil { t.Fatal(err) }
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(got), &doc); err != nil { t.Fatal(err) }
	rules := doc["rules"].([]any)
	if rules[0] != "IN-PORT,7891,SMARTDNS-PROXY" ||
		rules[1] != "AND,((PROCESS-NAME,smartdns),(NETWORK,udp),(DST-PORT,53)),SMARTDNS-PROXY" ||
		rules[2] != "AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,53)),SMARTDNS-PROXY" ||
		rules[9] != "AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/0)),node-a" ||
		rules[10] != "AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0)),node-a" ||
		rules[11] != "PROCESS-NAME,smartdns,SMARTDNS-PROXY" || rules[12] != "DOMAIN,custom.example.com,DIRECT" {
		t.Fatalf("custom domain rule incorrectly precedes SmartDNS routing: %#v", rules)
	}
}


func TestApplySmartDNSPerClientListenersPinsBothFamiliesToExactOutbounds(t *testing.T) {
	input := `proxies:
  - name: node-v4-a
    type: socks5
    server: 192.0.2.10
    port: 1080
  - name: node-v6-a
    type: socks5
    server: 2001:db8::10
    port: 1080
  - name: node-v4-b
    type: socks5
    server: 192.0.2.11
    port: 1080
  - name: node-v6-b
    type: socks5
    server: 2001:db8::11
    port: 1080
listeners: []
rules:
  - DOMAIN-SUFFIX,v2net.cc,DIRECT
  - MATCH,DIRECT
`
	plan := SmartDNSRoutingPlan{
		Mode: SmartDNSProxyModePerClient,
		ProxyNames: []string{"node-v4-a", "node-v6-a", "node-v4-b", "node-v6-b"},
		Clients: []SmartDNSClientRoute{
			{ClientCIDR: "192.168.18.23/32", IPv4ProxyName: "node-v4-a", IPv6ProxyName: "node-v6-a", IPv4ListenPort: 16080, IPv6ListenPort: 26080},
			{ClientCIDR: "192.168.18.33/32", IPv4ProxyName: "node-v4-b", IPv6ProxyName: "node-v6-b", IPv4ListenPort: 16081, IPv6ListenPort: 26081},
		},
	}
	got, err := applySmartDNSPerClientListeners(input, plan)
	if err != nil { t.Fatal(err) }
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(got), &doc); err != nil { t.Fatal(err) }
	listeners := doc["listeners"].([]any)
	if len(listeners) != 4 { t.Fatalf("got %d listeners, want 4", len(listeners)) }
	want := []struct{ name string; port int; proxy string }{
		{"s5m-smartdns-ipv4-16080",16080,"node-v4-a"},
		{"s5m-smartdns-ipv6-26080",26080,"node-v6-a"},
		{"s5m-smartdns-ipv4-16081",16081,"node-v4-b"},
		{"s5m-smartdns-ipv6-26081",26081,"node-v6-b"},
	}
	for i, expected := range want {
		item := listeners[i].(map[string]any)
		if item["name"] != expected.name || item["type"] != "socks" || item["listen"] != "127.0.0.1" ||
			item["udp"] != true || item["proxy"] != expected.proxy || item["port"] != expected.port {
			t.Fatalf("listener %d is not family-isolated as expected: %#v", i, item)
		}
	}
	rules := doc["rules"].([]any)
	if rules[0] != "DOMAIN-SUFFIX,v2net.cc,DIRECT" || rules[1] != "MATCH,DIRECT" {
		t.Fatalf("existing routing rules were modified: %#v", rules)
	}
}
func TestApplySmartDNSPerClientListenersRejectsUnknownProxyAndPortCollision(t *testing.T) {
	input := `proxies:
  - name: node-a
    type: socks5
    server: 192.0.2.1
    port: 1080
listeners:
  - name: existing
    type: socks
    listen: 127.0.0.1
    port: 16080
    proxy: node-a
rules: [MATCH,DIRECT]
`
	cases := []struct{name string; plan SmartDNSRoutingPlan}{
		{"unknown outbound", SmartDNSRoutingPlan{Mode:SmartDNSProxyModePerClient, ProxyNames:[]string{"missing"}, Clients:[]SmartDNSClientRoute{{ClientCIDR:"192.168.1.2/32",ProxyName:"missing",ListenPort:16081}}}},
		{"port collision", SmartDNSRoutingPlan{Mode:SmartDNSProxyModePerClient, ProxyNames:[]string{"node-a"}, Clients:[]SmartDNSClientRoute{{ClientCIDR:"192.168.1.2/32",ProxyName:"node-a",ListenPort:16080}}}},
	}
	for _, tc := range cases {
		t.Run(tc.name,func(t *testing.T){
			if _,err:=applySmartDNSPerClientListeners(input,tc.plan);err==nil { t.Fatal("expected validation failure") }
		})
	}
}

func TestApplySmartDNSPerClientListenersLeavesLegacyUntouched(t *testing.T) {
	input := "rules:\n  - MATCH,DIRECT\n"
	got, err := applySmartDNSPerClientListeners(input, SmartDNSRoutingPlan{Mode:"legacy"})
	if err != nil { t.Fatal(err) }
	if got != input { t.Fatalf("legacy document changed: %q", got) }
}


func TestApplySmartDNSPerClientListenersAutoPortSkipsExistingListener(t *testing.T) {
	input := `proxies:
  - name: node-a
    type: socks5
    server: 192.0.2.10
    port: 1080
listeners:
  - name: operator-listener
    type: socks
    listen: 127.0.0.1
    port: 16000
rules: [MATCH,DIRECT]
`
	plan := SmartDNSRoutingPlan{
		Mode: SmartDNSProxyModePerClient,
		ProxyNames: []string{"node-a"},
		Clients: []SmartDNSClientRoute{{ClientCIDR: "192.168.1.10/32", ProxyName: "node-a"}},
	}
	got, err := applySmartDNSPerClientListeners(input, plan)
	if err != nil { t.Fatalf("auto port should skip occupied port: %v", err) }
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(got), &doc); err != nil { t.Fatal(err) }
	listeners := doc["listeners"].([]any)
	if len(listeners) != 3 { t.Fatalf("got %d listeners, want existing + IPv4 + IPv6 listeners (3)", len(listeners)) }
	managed := listeners[1].(map[string]any)
	if managed["port"] != 16001 || managed["name"] != "s5m-smartdns-ipv4-16001" { t.Fatalf("auto IPv4 listener = %#v, want port 16001", managed) }
	if managed["listen"] != "127.0.0.1" || managed["proxy"] != "node-a" || managed["udp"] != true { t.Fatalf("managed IPv4 listener is not loopback-only and pinned: %#v", managed) }
	managedV6 := listeners[2].(map[string]any)
	if managedV6["port"] != 26000 || managedV6["name"] != "s5m-smartdns-ipv6-26000" || managedV6["proxy"] != "node-a" { t.Fatalf("managed IPv6 listener is not independently allocated and pinned: %#v", managedV6) }
}


func TestApplySmartDNSPerClientListenersRejectsMalformedExistingListeners(t *testing.T) {
	base := `proxies:
  - name: node-a
    type: socks5
    server: 192.0.2.10
    port: 1080
rules: [MATCH,DIRECT]
`
	plan := SmartDNSRoutingPlan{
		Mode: SmartDNSProxyModePerClient,
		ProxyNames: []string{"node-a"},
		Clients: []SmartDNSClientRoute{{ClientCIDR: "192.168.1.10/32", ProxyName: "node-a"}},
	}
	cases := []struct{name, listeners string}{
		{"listeners is scalar", "listeners: invalid\n"},
		{"listener port is string", "listeners:\n  - name: operator\n    port: \"16000\"\n"},
		{"listener port out of range", "listeners:\n  - name: operator\n    port: 70000\n"},
		{"listener name is not string", "listeners:\n  - name: 123\n    port: 16000\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := strings.Replace(base, "rules:", tc.listeners+"rules:", 1)
			if _, err := applySmartDNSPerClientListeners(input, plan); err == nil {
				t.Fatal("expected malformed existing listener to be rejected")
			}
		})
	}
}


func TestApplySmartDNSPerClientListenersRejectsInvalidAndDuplicateClientCIDRs(t *testing.T) {
	input := `proxies:
  - name: node-a
    type: socks5
    server: 192.0.2.10
    port: 1080
rules: [MATCH,DIRECT]
`
	cases := []struct {
		name string
		cidrs []string
	}{
		{name: "invalid CIDR", cidrs: []string{"not-a-cidr"}},
		{name: "duplicate canonical CIDR", cidrs: []string{"192.168.1.1/24", "192.168.1.0/24"}},
		{name: "duplicate IPv6 CIDR", cidrs: []string{"2001:db8::1/64", "2001:db8::/64"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clients := make([]SmartDNSClientRoute, 0, len(tc.cidrs))
			for _, cidr := range tc.cidrs {
				clients = append(clients, SmartDNSClientRoute{ClientCIDR: cidr, ProxyName: "node-a"})
			}
			plan := SmartDNSRoutingPlan{Mode: SmartDNSProxyModePerClient, ProxyNames: []string{"node-a"}, Clients: clients}
			if _, err := applySmartDNSPerClientListeners(input, plan); err == nil {
				t.Fatal("expected invalid or duplicate client CIDR to be rejected")
			}
		})
	}
}

func TestApplySmartDNSPerClientListenersAcceptsDistinctCanonicalCIDRs(t *testing.T) {
	input := `proxies:
  - name: node-a
    type: socks5
    server: 192.0.2.10
    port: 1080
rules: [MATCH,DIRECT]
`
	plan := SmartDNSRoutingPlan{
			Mode: SmartDNSProxyModePerClient,
			ProxyNames: []string{"node-a"},
			Clients: []SmartDNSClientRoute{
			{ClientCIDR: "192.168.1.1/32", ProxyName: "node-a"},
			{ClientCIDR: "192.168.1.2/32", ProxyName: "node-a"},
		},
	}
	got, err := applySmartDNSPerClientListeners(input, plan)
	if err != nil { t.Fatal(err) }
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(got), &doc); err != nil { t.Fatal(err) }
	if gotListeners := len(doc["listeners"].([]any)); gotListeners != 4 {
		t.Fatalf("got %d listeners, want two families for each of two clients (4)", gotListeners)
	}
}


func TestApplySmartDNSPerClientListenersRejectsDuplicateExistingListenerNamesAndPorts(t *testing.T) {
	base := `proxies:
  - name: node-a
    type: socks5
    server: 192.0.2.10
    port: 1080
listeners:
`
	plan := SmartDNSRoutingPlan{
		Mode: SmartDNSProxyModePerClient,
		ProxyNames: []string{"node-a"},
		Clients: []SmartDNSClientRoute{{ClientCIDR: "192.168.1.10/32", ProxyName: "node-a"}},
	}
	cases := []struct {
		name string
		listeners string
	}{
		{name: "duplicate names", listeners: `  - name: duplicate
    port: 15001
  - name: duplicate
    port: 15002
`},
		{name: "duplicate ports", listeners: `  - name: listener-a
    port: 15001
  - name: listener-b
    port: 15001
`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := base + tc.listeners + "rules: [MATCH,DIRECT]\n"
			if _, err := applySmartDNSPerClientListeners(input, plan); err == nil {
				t.Fatal("expected duplicate existing listener metadata to be rejected")
			}
		})
	}
}


func TestBuildSmartDNSClientRuntimeMappingsAreSharedAndDeterministic(t *testing.T) {
	plan := SmartDNSRoutingPlan{
		Mode: SmartDNSProxyModePerClient,
		Clients: []SmartDNSClientRoute{
			{ClientCIDR: "192.168.1.20/32", ProxyName: "node-b"},
			{ClientCIDR: "192.168.1.10/32", ProxyName: "node-a", ListenPort: 16008},
		},
	}
	usedPorts := map[int]bool{16000: true, 16001: true}
	usedNames := map[string]bool{"operator-listener": true}
	got, err := buildSmartDNSClientRuntimeMappings(plan, usedPorts, usedNames)
	if err != nil { t.Fatal(err) }
	if len(got) != 4 { t.Fatalf("got %d mappings, want 4", len(got)) }
	if got[0].ClientCIDR != "192.168.1.20/32" || got[0].Family != "ipv4" || got[0].ListenerPort != 16002 || got[0].ListenerName != "s5m-smartdns-ipv4-16002" || got[0].ProxyName != "node-b" {
		t.Fatalf("unexpected auto IPv4 mapping: %#v", got[0])
	}
	if got[1].ClientCIDR != "192.168.1.20/32" || got[1].Family != "ipv6" || got[1].ListenerPort != 26000 || got[1].ListenerName != "s5m-smartdns-ipv6-26000" || got[1].ProxyName != "node-b" {
		t.Fatalf("unexpected auto IPv6 mapping: %#v", got[1])
	}
	if got[2].ClientCIDR != "192.168.1.10/32" || got[2].Family != "ipv4" || got[2].ListenerPort != 16008 || got[2].ListenerName != "s5m-smartdns-ipv4-16008" || got[2].ProxyName != "node-a" {
		t.Fatalf("unexpected explicit IPv4 mapping: %#v", got[2])
	}
	if got[3].ClientCIDR != "192.168.1.10/32" || got[3].Family != "ipv6" || got[3].ListenerPort != 26001 || got[3].ListenerName != "s5m-smartdns-ipv6-26001" || got[3].ProxyName != "node-a" {
		t.Fatalf("unexpected auto IPv6 mapping: %#v", got[3])
	}
	// The same resolved value is suitable for both Mihomo listener creation
	// and a downstream SmartDNS proxy-server generator; allocation is not rerun.
	if !usedPorts[16002] || !usedPorts[26000] || !usedPorts[16008] || !usedPorts[26001] {
		t.Fatalf("allocated ports were not reserved: %#v", usedPorts)
	}
}

func TestBuildSmartDNSClientRuntimeMappingsRejectsConflictingExplicitPort(t *testing.T) {
	plan := SmartDNSRoutingPlan{
		Mode: SmartDNSProxyModePerClient,
		Clients: []SmartDNSClientRoute{{ClientCIDR: "192.168.1.10/32", ProxyName: "node-a", ListenPort: 16000}},
	}
	if _, err := buildSmartDNSClientRuntimeMappings(plan, map[int]bool{16000: true}, map[string]bool{}); err == nil {
		t.Fatal("expected explicit port collision to be rejected")
	}
}


func TestBuildSmartDNSClientRuntimeMappingsRejectsSmartDNSServicePorts(t *testing.T) {
	for _, port := range []int{6053, 6054} {
		t.Run(fmt.Sprintf("port-%d", port), func(t *testing.T) {
			plan := SmartDNSRoutingPlan{Mode: SmartDNSProxyModePerClient, Clients: []SmartDNSClientRoute{{ClientCIDR: "192.168.1.10/32", ProxyName: "node-a", ListenPort: port}}}
			if _, err := buildSmartDNSClientRuntimeMappings(plan, map[int]bool{}, map[string]bool{}); err == nil {
				t.Fatalf("SmartDNS service port %d must not be allocated", port)
			}
		})
	}
}

func TestApplySmartDNSPerClientListenersReturnsExactMappingsForSmartDNS(t *testing.T) {
	input := `proxies:
  - name: node-a
    type: socks5
    server: 192.0.2.1
    port: 1080
listeners:
  - name: occupied
    type: socks
    listen: 127.0.0.1
    port: 16000
rules: [MATCH,DIRECT]
`
	plan := SmartDNSRoutingPlan{
		Mode: SmartDNSProxyModePerClient,
		ProxyNames: []string{"node-a"},
		Clients: []SmartDNSClientRoute{{ClientCIDR: "192.168.1.0/24", ProxyName: "node-a"}},
	}
	mihomo, mappings, err := applySmartDNSPerClientListenersWithMappings(input, plan)
	if err != nil { t.Fatal(err) }
	if len(mappings) != 2 { t.Fatalf("got %d mappings, want 2", len(mappings)) }
	if mappings[0].ListenerPort != 16001 || mappings[0].ListenerAddress != "127.0.0.1" ||
		mappings[0].ListenerName != "s5m-smartdns-ipv4-16001" || mappings[0].Family != "ipv4" || mappings[0].ProxyName != "node-a" {
		t.Fatalf("unexpected mapping: %#v", mappings[0])
	}
	smartdns, err := buildSmartDNSPerClientConfig(mappings)
	if err != nil { t.Fatal(err) }
	for _, want := range []string{"127.0.0.1:16001", "s5m-smartdns-ipv4-16001", "s5m-smartdns-ipv6-26000", "192.168.1.0/24"} {
		if !strings.Contains(smartdns, want) { t.Fatalf("SmartDNS config missing %q: %s", want, smartdns) }
	}
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(mihomo), &doc); err != nil { t.Fatal(err) }
	listeners := doc["listeners"].([]any)
	managed := listeners[len(listeners)-2].(map[string]any)
	if managed["port"] != mappings[0].ListenerPort || managed["name"] != mappings[0].ListenerName ||
		managed["listen"] != mappings[0].ListenerAddress || managed["proxy"] != mappings[0].ProxyName {
		t.Fatalf("SmartDNS IPv4 mapping differs from Mihomo listener: listener=%#v mapping=%#v", managed, mappings[0])
	}
	managedV6 := listeners[len(listeners)-1].(map[string]any)
	if managedV6["port"] != mappings[1].ListenerPort || managedV6["name"] != mappings[1].ListenerName ||
		managedV6["listen"] != mappings[1].ListenerAddress || managedV6["proxy"] != mappings[1].ProxyName {
		t.Fatalf("SmartDNS IPv6 mapping differs from Mihomo listener: listener=%#v mapping=%#v", managedV6, mappings[1])
	}
}


// With no eligible outbound, shared fallback mode must install an explicit
// process-level REJECT rule and must not create an empty or DIRECT-capable group.
func TestApplySmartDNSSharedFallbackRejectsWhenNoProxyExists(t *testing.T) {
	input := `rules:
  - DOMAIN-SUFFIX,v2net.cc,DIRECT
  - GEOIP,CN,REJECT
  - MATCH,DIRECT
`
	got, err := applySmartDNSSharedFallback(input, SmartDNSRoutingPlan{
		Mode: SmartDNSProxyModeShared, Strategy: SmartDNSStrategyFallback,
	})
	if err != nil { t.Fatal(err) }
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(got), &doc); err != nil { t.Fatal(err) }
	if _, exists := doc["proxy-groups"]; exists { t.Fatalf("must not create an empty fallback group: %#v", doc["proxy-groups"]) }
	rules := doc["rules"].([]any)
	if rules[12] != "PROCESS-NAME,smartdns,REJECT" {
		t.Fatalf("SmartDNS REJECT rule must precede geography and MATCH rules: %#v", rules)
	}
}


func TestApplySmartDNSSharedFallbackPinsHealthCheckContractAndNeverAddsDirect(t *testing.T) {
	input := `proxies:
  - name: node-a
    type: socks5
    server: 192.0.2.1
    port: 1080
  - name: node-b
    type: socks5
    server: 192.0.2.2
    port: 1080
rules:
  - PROCESS-NAME,smartdns,DIRECT
  - MATCH,DIRECT
`
	plan := SmartDNSRoutingPlan{
		Mode: SmartDNSProxyModeShared,
		Strategy: SmartDNSStrategyFallback,
		ProxyNames: []string{"node-a", "node-b"},
		IPv4ProxyName: "node-a", IPv6ProxyName: "node-b",
	}
	got, err := applySmartDNSSharedFallback(input, plan)
	if err != nil { t.Fatal(err) }
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(got), &doc); err != nil { t.Fatal(err) }
	groups, ok := doc["proxy-groups"].([]any)
	if !ok || len(groups) != 1 { t.Fatalf("unexpected groups: %#v", doc["proxy-groups"]) }
	group, ok := groups[0].(map[string]any)
	if !ok { t.Fatalf("fallback group is not an object: %#v", groups[0]) }
	for key, want := range map[string]any{
		"name": SmartDNSGroupName,
		"type": "fallback",
		"url": "https://www.gstatic.com/generate_204",
		"interval": 30,
		"timeout": 5000,
		"lazy": false,
		"expected-status": 204,
	} {
		if group[key] != want { t.Errorf("fallback %s = %#v, want %#v", key, group[key], want) }
	}
	members, ok := group["proxies"].([]any)
	if !ok || len(members) != 2 || members[0] != "node-a" || members[1] != "node-b" {
		t.Fatalf("fallback members = %#v", group["proxies"])
	}
	rules := doc["rules"].([]any)
	if rules[11] != "PROCESS-NAME,smartdns,SMARTDNS-PROXY" {
		t.Fatalf("SmartDNS process rule was not forced through fallback: %#v", rules)
	}
	for _, raw := range rules {
		rule, _ := raw.(string)
		if strings.HasPrefix(rule, "PROCESS-NAME,smartdns,") && strings.HasSuffix(rule, ",DIRECT") {
			t.Fatalf("SmartDNS rule can leak directly: %q", rule)
		}
	}
}

func TestApplySmartDNSSharedFallbackRewritesEverySmartDNSProcessRule(t *testing.T) {
	input := `rules:
  - PROCESS-NAME,smartdns,DIRECT
  - DOMAIN,example.com,DIRECT
  - PROCESS-NAME,SMARTDNS,node-a
  - MATCH,DIRECT
`
	got, err := applySmartDNSSharedFallback(input, SmartDNSRoutingPlan{
		Mode: SmartDNSProxyModeShared,
		Strategy: SmartDNSStrategyFallback,
		ProxyNames: []string{"node-a"},
		IPv4ProxyName: "node-a", IPv6ProxyName: "node-a",
	})
	if err != nil { t.Fatal(err) }
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(got), &doc); err != nil { t.Fatal(err) }
	rules := doc["rules"].([]any)
	for i, raw := range rules {
		rule, _ := raw.(string)
		if strings.HasPrefix(strings.ToUpper(rule), "PROCESS-NAME,SMARTDNS,") && rule != "PROCESS-NAME,smartdns,SMARTDNS-PROXY" {
			t.Errorf("SmartDNS process rule %d escaped fallback: %q", i, rule)
		}
	}
}


func TestApplySmartDNSSharedFallbackRemovesDuplicateSmartDNSProcessRules(t *testing.T) {
	input := `rules:
  - DOMAIN-SUFFIX,v2net.cc,DIRECT
  - PROCESS-NAME,smartdns,SMARTDNS-PROXY
  - PROCESS-NAME,smartdns,REJECT
  - PROCESS-NAME,smartdns,node-a
  - MATCH,REJECT
proxies:
  - name: node-a
    type: socks5
    server: 192.0.2.1
    port: 1080
`
	plan := SmartDNSRoutingPlan{Mode: SmartDNSProxyModeShared, Strategy: SmartDNSStrategyFallback, ProxyNames: []string{"node-a"}, IPv4ProxyName: "node-a", IPv6ProxyName: "node-a"}
	got, err := applySmartDNSSharedFallback(input, plan)
	if err != nil { t.Fatalf("normalize duplicate SmartDNS rules: %v", err) }
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(got), &doc); err != nil { t.Fatal(err) }
	rules := doc["rules"].([]any)
	count := 0
	for _, raw := range rules {
		rule := raw.(string)
		if strings.HasPrefix(rule, "PROCESS-NAME,smartdns,") {
			count++
			if rule != "PROCESS-NAME,smartdns,SMARTDNS-PROXY" {
				t.Fatalf("unexpected SmartDNS process route: %s", rule)
			}
		}
	}
	if count != 1 { t.Fatalf("expected exactly one SmartDNS process rule, got %d: %#v", count, rules) }
}


func TestApplySmartDNSSharedURLTestSelectsLowestLatencyProxy(t *testing.T) {
	input := `proxies:
  - name: node-a
    type: socks5
    server: 192.0.2.1
    port: 1080
  - name: node-b
    type: socks5
    server: 192.0.2.2
    port: 1080
rules:
  - PROCESS-NAME,smartdns,node-a
  - MATCH,REJECT
`
	plan := SmartDNSRoutingPlan{Mode: SmartDNSProxyModeShared, Strategy: SmartDNSStrategyURLTest, ProxyNames: []string{"node-a", "node-b"}, IPv4ProxyName: "node-a", IPv6ProxyName: "node-b"}
	got, err := applySmartDNSSharedFallback(input, plan)
	if err != nil { t.Fatal(err) }
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(got), &doc); err != nil { t.Fatal(err) }
	groups := doc["proxy-groups"].([]any)
	group := groups[0].(map[string]any)
	for key, want := range map[string]any{
		"type": "url-test", "url": "https://www.gstatic.com/generate_204",
		"interval": 30, "timeout": 5000, "lazy": false, "expected-status": 204, "tolerance": 50,
	} {
		if group[key] != want { t.Errorf("url-test %s = %#v, want %#v", key, group[key], want) }
	}
	rules := doc["rules"].([]any)
	if rules[11] != "PROCESS-NAME,smartdns,SMARTDNS-PROXY" { t.Fatalf("SmartDNS process bypassed auto-select group: %#v", rules) }
}

func TestApplySmartDNSSharedSelectUsesExistingManualProxyGroup(t *testing.T) {
	input := `proxy-groups:
  - name: PROXY
    type: select
    proxies: [node-a, node-b]
rules:
  - PROCESS-NAME,smartdns,node-a
  - MATCH,REJECT
`
	plan := SmartDNSRoutingPlan{Mode: SmartDNSProxyModeShared, Strategy: SmartDNSStrategySelect, GroupName: "PROXY", ProxyNames: []string{"node-a", "node-b"}, IPv4ProxyName: "node-a", IPv6ProxyName: "node-b"}
	got, err := applySmartDNSSharedFallback(input, plan)
	if err != nil { t.Fatal(err) }
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(got), &doc); err != nil { t.Fatal(err) }
	groups := doc["proxy-groups"].([]any)
	if len(groups) != 1 || groups[0].(map[string]any)["name"] != "PROXY" { t.Fatalf("manual selection must reuse PROXY without creating a second group: %#v", groups) }
	rules := doc["rules"].([]any)
	if rules[11] != "PROCESS-NAME,smartdns,PROXY" { t.Fatalf("SmartDNS must follow the selected PROXY egress: %#v", rules) }
}

func TestApplySmartDNSSharedSelectRejectsMissingManualProxyGroup(t *testing.T) {
	input := "proxy-groups: []\nrules:\n  - MATCH,REJECT\n"
	plan := SmartDNSRoutingPlan{Mode: SmartDNSProxyModeShared, Strategy: SmartDNSStrategySelect, GroupName: "PROXY", ProxyNames: []string{"node-a"}, IPv4ProxyName: "node-a", IPv6ProxyName: "node-a"}
	if _, err := applySmartDNSSharedFallback(input, plan); err == nil { t.Fatal("manual selection must fail if the managed PROXY group is absent") }
}

func TestBuildSmartDNSPerClientRuntimeConfigsUsesOneSharedMappingSet(t *testing.T) {
	input := `proxies:
  - name: node-a
    type: socks5
    server: 192.0.2.10
    port: 1080
  - name: node-b
    type: socks5
    server: 192.0.2.11
    port: 1080
listeners:
  - name: operator-listener
    type: socks
    listen: 127.0.0.1
    port: 16000
rules:
  - MATCH,REJECT
`
	cfg := SmartDNSRoutingConfig{Mode: SmartDNSProxyModePerClient, Clients: []SmartDNSClientRoute{
		{ClientCIDR: "192.168.10.0/24", ProxyName: "node-a"},
		{ClientCIDR: "2001:db8:10::/64", ProxyName: "node-b"},
	}}
	mihomo, smartdns, mappings, err := buildSmartDNSPerClientRuntimeConfigs(input, cfg, []SmartDNSProxyRef{
		{Name: "node-a", Enabled: true}, {Name: "node-b", Enabled: true},
	})
	if err != nil { t.Fatalf("build isolated runtime: %v", err) }
	if len(mappings) != 4 { t.Fatalf("got %d mappings, want 4", len(mappings)) }
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(mihomo), &doc); err != nil { t.Fatal(err) }
	listeners := doc["listeners"].([]any)
	if len(listeners) != 5 { t.Fatalf("operator listener was not preserved or managed listeners missing: %#v", listeners) }
	for _, mapping := range mappings {
		found := false
		for _, raw := range listeners {
			item := raw.(map[string]any)
			if item["name"] == mapping.ListenerName {
				found = true
				if item["listen"] != mapping.ListenerAddress || item["port"] != mapping.ListenerPort || item["proxy"] != mapping.ProxyName {
					t.Fatalf("Mihomo listener differs from canonical mapping: %#v vs %#v", item, mapping)
				}
			}
		}
		if !found { t.Fatalf("Mihomo listener %q missing", mapping.ListenerName) }
		if !strings.Contains(smartdns, fmt.Sprintf("proxy-server socks5://127.0.0.1:%d -name %s", mapping.ListenerPort, mapping.ListenerName)) {
			t.Fatalf("SmartDNS config did not consume mapping %#v:\n%s", mapping, smartdns)
		}
	}
	if !strings.Contains(smartdns, "No default upstream") || strings.Contains(smartdns, "server 8.8.8.8") {
		t.Fatalf("per-client resolver must have no global/default upstream:\n%s", smartdns)
	}
}

func TestBuildSmartDNSPerClientRuntimeConfigsFailsClosedOnInvalidRoutes(t *testing.T) {
	input := `proxies:
  - name: node-a
    type: socks5
    server: 192.0.2.10
    port: 1080
rules: [MATCH,REJECT]
`
	cases := []struct {
		name string
		cfg SmartDNSRoutingConfig
		proxies []SmartDNSProxyRef
	}{
		{name: "overlapping CIDRs", cfg: SmartDNSRoutingConfig{Mode: SmartDNSProxyModePerClient, Clients: []SmartDNSClientRoute{
			{ClientCIDR: "192.168.0.0/16", ProxyName: "node-a"},
			{ClientCIDR: "192.168.1.0/24", ProxyName: "node-a"},
		}}, proxies: []SmartDNSProxyRef{{Name:"node-a",Enabled:true}}},
		{name: "disabled proxy", cfg: SmartDNSRoutingConfig{Mode: SmartDNSProxyModePerClient, Clients: []SmartDNSClientRoute{{ClientCIDR:"192.168.1.0/24",ProxyName:"node-a"}}}, proxies: []SmartDNSProxyRef{{Name:"node-a",Enabled:false}}},
		{name: "missing proxy in node YAML", cfg: SmartDNSRoutingConfig{Mode: SmartDNSProxyModePerClient, Clients: []SmartDNSClientRoute{{ClientCIDR:"192.168.1.0/24",ProxyName:"node-b"}}}, proxies: []SmartDNSProxyRef{{Name:"node-b",Enabled:true}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, _, err := buildSmartDNSPerClientRuntimeConfigs(input, tc.cfg, tc.proxies); err == nil {
				t.Fatal("invalid per-client runtime was accepted")
			}
		})
	}
}


func TestBuildSmartDNSPerClientRuntimeConfigsWithIngressRequiresAndUsesAttestedAddresses(t *testing.T) {
	input := `proxies:
  - name: node-v4
    type: socks5
    server: 192.0.2.10
    port: 1080
  - name: node-v6
    type: socks5
    server: 2001:db8::10
    port: 1080
rules: [MATCH,REJECT]
`
	cfg := SmartDNSRoutingConfig{Mode: SmartDNSProxyModePerClient, Clients: []SmartDNSClientRoute{
		{ClientCIDR: "192.168.50.0/24", ProxyName: "node-v4"},
		{ClientCIDR: "2001:db8:50::/64", ProxyName: "node-v6"},
	}}
	proxies := []SmartDNSProxyRef{{Name: "node-v4", Enabled: true}, {Name: "node-v6", Enabled: true}}
	mihomo, smartdns, mappings, err := buildSmartDNSPerClientRuntimeConfigsWithIngress(input, cfg, proxies, "172.31.0.10", "2001:db8:31::10")
	if err != nil { t.Fatalf("build ingress runtime: %v", err) }
	if len(mappings) != 4 || !strings.Contains(mihomo, "s5m-smartdns-ipv4-") || !strings.Contains(mihomo, "s5m-smartdns-ipv6-") {
		t.Fatalf("Mihomo listener mappings were not preserved: %#v", mappings)
	}
	for _, want := range []string{
		"bind 172.31.0.10:6055", "bind-tcp 172.31.0.10:6055",
		"bind [2001:db8:31::10]:6055", "bind-tcp [2001:db8:31::10]:6055",
		"bind 127.0.0.1:6053", "bind 127.0.0.1:6054 -group china-dot", "bind-tcp 127.0.0.1:6054 -group china-dot", "server-https https://dns.alidns.com/dns-query -host-ip 223.5.5.5 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot -exclude-default-group", "No default upstream",
	} {
		if !strings.Contains(smartdns, want) { t.Errorf("generated ingress config missing %q:\\n%s", want, smartdns) }
	}
	if _, _, _, err := buildSmartDNSPerClientRuntimeConfigsWithIngress(input, cfg, proxies, "", "2001:db8:31::10"); err == nil {
		t.Fatal("missing IPv4 ingress address accepted")
	}
}


// The SmartDNS transport policy is independent from the business traffic mode.
// Every business mode must retain exactly one authoritative process-level DNS
// egress rule, while its own terminal business rule remains unchanged.
func TestSharedSmartDNSEgressIndependentOfBusinessRoutingModes(t *testing.T) {
	modes := []string{"global", "rule", "split", "return", "game"}
	proxy := Proxy{
		Name: "dns-egress-node", Type: "socks5",
		Server: "192.0.2.10", Port: 1080,
		MachineCode: "node-a", Enabled: true,
	}
	plan, err := BuildSmartDNSRoutingPlan(
		SmartDNSRoutingConfig{Mode: SmartDNSProxyModeShared},
		[]SmartDNSProxyRef{{Name: proxy.Name, Enabled: true}},
	)
	if err != nil {
		t.Fatalf("build shared DNS plan: %v", err)
	}
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			generated, err := buildConfigFromProxiesWithMode(
				[]Proxy{proxy}, "node-a", "test-secret", mode, "",
			)
			if err != nil {
				t.Fatalf("build %s business policy: %v", mode, err)
			}
			got, err := applySmartDNSSharedFallback(generated, plan)
			if err != nil {
				t.Fatalf("apply independent SmartDNS policy: %v", err)
			}
			var doc map[string]any
			if err := yaml.Unmarshal([]byte(got), &doc); err != nil {
				t.Fatalf("decode merged policy: %v", err)
			}
			rules, ok := doc["rules"].([]any)
			if !ok {
				t.Fatalf("rules missing: %#v", doc["rules"])
			}
			count := 0
			for _, raw := range rules {
				rule, ok := raw.(string)
				if !ok {
					t.Fatalf("non-string rule: %#v", raw)
				}
				if strings.EqualFold(strings.TrimSpace(rule), "PROCESS-NAME,smartdns,SMARTDNS-PROXY") {
					count++
				}
			}
			if count != 1 {
				t.Fatalf("%s mode must have exactly one SmartDNS egress rule, got %d: %#v", mode, count, rules)
			}
			if !strings.Contains(got, "name: SMARTDNS-PROXY") {
				t.Fatalf("%s mode lost the independent DNS proxy group", mode)
			}
		})
	}
}


// Per-client DNS egress must remain pinned to the canonical client mapping
// regardless of the independent business traffic mode.
func TestPerClientSmartDNSEgressIndependentOfBusinessRoutingModes(t *testing.T) {
	modes := []string{"global", "rule", "split", "return", "game"}
	proxies := []Proxy{
		{Name: "dns-egress-a", Type: "socks5", Server: "192.0.2.10", Port: 1080, MachineCode: "node-a", Enabled: true},
		{Name: "dns-egress-b", Type: "socks5", Server: "192.0.2.11", Port: 1080, MachineCode: "node-a", Enabled: true},
	}
	refs := []SmartDNSProxyRef{{Name: "dns-egress-a", Enabled: true}, {Name: "dns-egress-b", Enabled: true}}
	cfg := SmartDNSRoutingConfig{Mode: SmartDNSProxyModePerClient, Clients: []SmartDNSClientRoute{
		{ClientCIDR: "192.168.10.0/24", ProxyName: "dns-egress-a", ListenPort: 16080},
		{ClientCIDR: "2001:db8:10::/64", ProxyName: "dns-egress-b", ListenPort: 16081},
	}}
	var baselineMappings []SmartDNSClientRuntimeMapping
	var baselineSmartDNS string
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			generated, err := buildConfigFromProxiesWithMode(proxies, "node-a", "test-secret", mode, "")
			if err != nil {
				t.Fatalf("build %s business policy: %v", mode, err)
			}
			mihomo, smartdns, mappings, err := buildSmartDNSPerClientRuntimeConfigs(generated, cfg, refs)
			if err != nil {
				t.Fatalf("build per-client DNS runtime: %v", err)
			}
			if len(mappings) != 4 {
				t.Fatalf("got %d mappings, want 4", len(mappings))
			}
			if baselineMappings == nil {
				baselineMappings = append([]SmartDNSClientRuntimeMapping(nil), mappings...)
				baselineSmartDNS = smartdns
			} else {
				if len(mappings) != len(baselineMappings) {
					t.Fatalf("business mode changed mapping count: %#v", mappings)
				}
				for i := range mappings {
					if mappings[i] != baselineMappings[i] {
						t.Fatalf("business mode changed DNS mapping %d: got %#v want %#v", i, mappings[i], baselineMappings[i])
					}
				}
				if smartdns != baselineSmartDNS {
					t.Fatalf("business mode changed per-client SmartDNS upstream config")
				}
			}
			var doc map[string]any
			if err := yaml.Unmarshal([]byte(mihomo), &doc); err != nil {
				t.Fatalf("decode generated Mihomo config: %v", err)
			}
			listeners, ok := doc["listeners"].([]any)
			if !ok || len(listeners) != 4 {
				t.Fatalf("expected exactly four managed family listeners, got %#v", doc["listeners"])
			}
			for i, mapping := range mappings {
				listener, ok := listeners[i].(map[string]any)
				if !ok || listener["listen"] != "127.0.0.1" ||
					listener["port"] != mapping.ListenerPort ||
					listener["proxy"] != mapping.ProxyName ||
					listener["name"] != mapping.ListenerName {
					t.Fatalf("business mode %s changed listener mapping %d: %#v vs %#v", mode, i, listener, mapping)
				}
			}
		})
	}
}


func TestApplySmartDNSSharedFallbackAddsFamilySpecificDoHRoutesBeforeDefault(t *testing.T) {
	input := `proxies:
  - {name: node-v4, type: socks5, server: 192.0.2.10, port: 1080}
  - {name: node-v6, type: socks5, server: 192.0.2.11, port: 1080}
rules:
  - PROCESS-NAME,smartdns,SMARTDNS-PROXY
  - IP-CIDR,223.5.5.5/32,DIRECT,no-resolve
  - IP-CIDR,223.6.6.6/32,DIRECT,no-resolve
  - IP-CIDR,223.5.5.5/32,DIRECT,no-resolve
  - MATCH,REJECT
`
	got, err := applySmartDNSSharedFallback(input, SmartDNSRoutingPlan{
		Mode: SmartDNSProxyModeShared, Strategy: SmartDNSStrategyFallback,
		GroupName: SmartDNSGroupName, ProxyNames: []string{"node-v4", "node-v6"},
		IPv4ProxyName: "node-v4", IPv6ProxyName: "node-v6",
	})
	if err != nil { t.Fatal(err) }
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(got), &doc); err != nil { t.Fatal(err) }
	rules := doc["rules"].([]any)
	want := []string{
		"IN-PORT,7891,SMARTDNS-PROXY",
		"AND,((PROCESS-NAME,smartdns),(NETWORK,udp),(DST-PORT,53)),SMARTDNS-PROXY",
		"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,53)),SMARTDNS-PROXY",
		"IP-CIDR,223.5.5.5/32,DIRECT,no-resolve",
		"IP-CIDR,223.6.6.6/32,DIRECT,no-resolve",
		"IP-CIDR,1.12.12.12/32,DIRECT,no-resolve",
		"IP-CIDR,120.53.53.53/32,DIRECT,no-resolve",
		"IP-CIDR6,2400:3200::1/128,DIRECT,no-resolve",
		"IP-CIDR6,2400:3200:baba::1/128,DIRECT,no-resolve",
		"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/0)),node-v4",
		"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0)),node-v6",
		"PROCESS-NAME,smartdns,SMARTDNS-PROXY",
		"MATCH,REJECT",
	}
	if len(rules) != len(want) { t.Fatalf("unexpected rules: %#v", rules) }
	for i, expected := range want {
		if rules[i] != expected { t.Fatalf("rule %d = %#v, want %q", i, rules[i], expected) }
	}
}


func TestApplySmartDNSSharedFallbackInsertsFamilyRoutesWhenDefaultRuleIsMissing(t *testing.T) {
	input := `rules:
  - DOMAIN,bind.v2net.cc,DIRECT
  - GEOIP,CN,REJECT
  - MATCH,REJECT
`
	got, err := applySmartDNSSharedFallback(input, SmartDNSRoutingPlan{
		Mode: SmartDNSProxyModeShared, Strategy: SmartDNSStrategyFallback,
		ProxyNames: []string{"node-v4", "node-v6"},
		IPv4ProxyName: "node-v4", IPv6ProxyName: "node-v6",
	})
	if err != nil { t.Fatal(err) }
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(got), &doc); err != nil { t.Fatal(err) }
	rules := doc["rules"].([]any)
	if len(rules) < 10 { t.Fatalf("DNS bootstrap and family-specific rules were not inserted: %#v", rules) }
	if rules[0] != "IN-PORT,7891,SMARTDNS-PROXY" ||
		rules[1] != "AND,((PROCESS-NAME,smartdns),(NETWORK,udp),(DST-PORT,53)),SMARTDNS-PROXY" ||
		rules[2] != "AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,53)),SMARTDNS-PROXY" ||
		rules[3] != "IP-CIDR,223.5.5.5/32,DIRECT,no-resolve" ||
		rules[4] != "IP-CIDR,223.6.6.6/32,DIRECT,no-resolve" ||
		rules[5] != "IP-CIDR,1.12.12.12/32,DIRECT,no-resolve" ||
		rules[6] != "IP-CIDR,120.53.53.53/32,DIRECT,no-resolve" ||
		rules[7] != "IP-CIDR6,2400:3200::1/128,DIRECT,no-resolve" ||
		rules[8] != "IP-CIDR6,2400:3200:baba::1/128,DIRECT,no-resolve" ||
		rules[9] != "AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/0)),node-v4" ||
		rules[10] != "AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0)),node-v6" ||
		rules[11] != "PROCESS-NAME,smartdns,SMARTDNS-PROXY" ||
		rules[12] != "DOMAIN,bind.v2net.cc,DIRECT" {
		t.Fatalf("unexpected inserted family route order: %#v", rules)
	}
}


func TestApplySmartDNSSharedFallbackRegeneratesFamilyRoutesWithoutStaleTargets(t *testing.T) {
	input := `proxies:
  - {name: old-v4, type: socks5, server: 192.0.2.10, port: 1080}
  - {name: old-v6, type: socks5, server: 192.0.2.11, port: 1080}
  - {name: new-v4, type: socks5, server: 192.0.2.12, port: 1080}
  - {name: new-v6, type: socks5, server: 192.0.2.13, port: 1080}
rules:
  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/0)),old-v4
  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0)),old-v6
  - PROCESS-NAME,smartdns,SMARTDNS-PROXY
  - PROCESS-NAME,smartdns,old-v4
  - MATCH,REJECT
`

	cases := []struct {
		name string
		ipv4 string
		ipv6 string
		want []string
	}{
		{
			name: "both nodes changed",
			ipv4: "new-v4",
			ipv6: "new-v6",
			want: []string{
				"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/0)),new-v4",
				"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0)),new-v6",
			},
		},
		{
			name: "IPv6 route removed",
			ipv4: "new-v4",
			want: []string{
				"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/0)),new-v4",
				"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0)),REJECT",
			},
		},
		{
			name: "both family overrides removed",
			want: []string{
				"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/0)),REJECT",
				"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0)),REJECT",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := applySmartDNSSharedFallback(input, SmartDNSRoutingPlan{
				Mode: SmartDNSProxyModeShared,
				Strategy: SmartDNSStrategyFallback,
				GroupName: SmartDNSGroupName,
				ProxyNames: []string{"new-v4", "new-v6"},
				IPv4ProxyName: tc.ipv4,
				IPv6ProxyName: tc.ipv6,
			})
			if err != nil {
				t.Fatalf("regenerate family routes: %v", err)
			}
			var doc map[string]any
			if err := yaml.Unmarshal([]byte(got), &doc); err != nil {
				t.Fatalf("decode regenerated Mihomo config: %v", err)
			}
			rules, ok := doc["rules"].([]any)
			if !ok {
				t.Fatalf("rules missing: %#v", doc["rules"])
			}
			var familyRules []string
			processRules := 0
			for _, raw := range rules {
				rule, ok := raw.(string)
				if !ok {
					t.Fatalf("non-string rule: %#v", raw)
				}
				if isSmartDNSFamilyRouteRule(rule) {
					familyRules = append(familyRules, rule)
					if strings.Contains(rule, "old-v4") || strings.Contains(rule, "old-v6") {
						t.Errorf("stale family target survived regeneration: %q", rule)
					}
				}
				if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(rule)), "PROCESS-NAME,SMARTDNS,") {
					processRules++
					if rule != "PROCESS-NAME,smartdns,SMARTDNS-PROXY" {
						t.Errorf("stale process route survived normalization: %q", rule)
					}
				}
			}
			if len(familyRules) != len(tc.want) {
				t.Fatalf("family rules = %#v, want %#v", familyRules, tc.want)
			}
			for i := range tc.want {
				if familyRules[i] != tc.want[i] {
					t.Errorf("family rule %d = %q, want %q", i, familyRules[i], tc.want[i])
				}
			}
			if processRules != 1 {
				t.Fatalf("expected exactly one authoritative SmartDNS process route, got %d: %#v", processRules, rules)
			}
		})
	}
}


func TestApplySmartDNSSharedFallbackRejectsUnassignedDoHFamilies(t *testing.T) {
	input := `rules:
  - PROCESS-NAME,smartdns,DIRECT
  - MATCH,DIRECT
`
	got, err := applySmartDNSSharedFallback(input, SmartDNSRoutingPlan{
		Mode: SmartDNSProxyModeShared,
		Strategy: SmartDNSStrategyFallback,
		ProxyNames: []string{"node-a"},
		GroupName: SmartDNSGroupName,
	})
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(got), &doc); err != nil {
		t.Fatal(err)
	}
	rules := doc["rules"].([]any)
	want := []string{
		"IN-PORT,7891,SMARTDNS-PROXY",
		"AND,((PROCESS-NAME,smartdns),(NETWORK,udp),(DST-PORT,53)),SMARTDNS-PROXY",
		"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,53)),SMARTDNS-PROXY",
		"IP-CIDR,223.5.5.5/32,DIRECT,no-resolve",
		"IP-CIDR,223.6.6.6/32,DIRECT,no-resolve",
		"IP-CIDR,1.12.12.12/32,DIRECT,no-resolve",
		"IP-CIDR,120.53.53.53/32,DIRECT,no-resolve",
		"IP-CIDR6,2400:3200::1/128,DIRECT,no-resolve",
		"IP-CIDR6,2400:3200:baba::1/128,DIRECT,no-resolve",
		"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/0)),REJECT",
		"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0)),REJECT",
		"PROCESS-NAME,smartdns,SMARTDNS-PROXY",
	}
	if len(rules) < len(want) {
		t.Fatalf("DNS bootstrap and family-specific fail-closed rules missing: %#v", rules)
	}
	for i := range want {
		if rules[i] != want[i] {
			t.Fatalf("rules[%d] = %#v, want %#v", i, rules[i], want[i])
		}
	}
}
