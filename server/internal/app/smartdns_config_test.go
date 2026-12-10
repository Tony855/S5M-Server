package app

import (
	"fmt"
	"strings"
	"testing"
)

func TestBuildSmartDNSPerClientConfigUsesExactLoopbackListenerMappings(t *testing.T) {
	mappings := []SmartDNSClientRuntimeMapping{
		{ClientCIDR: "192.168.20.0/24", ProxyName: "node-b", ListenerName: "s5m-smartdns-16001", ListenerAddress: "127.0.0.1", ListenerPort: 16001},
		{ClientCIDR: "192.168.10.0/24", ProxyName: "node-a", ListenerName: "s5m-smartdns-16000", ListenerAddress: "127.0.0.1", ListenerPort: 16000},
	}
	got, err := buildSmartDNSPerClientConfig(mappings)
	if err != nil {
		t.Fatalf("build SmartDNS config: %v", err)
	}
	if len(got) > smartDNSAgentConfigMaxBytes {
		t.Fatalf("generated config size %d exceeds Agent limit %d", len(got), smartDNSAgentConfigMaxBytes)
	}
	for _, want := range []string{
		"bind 127.0.0.1:6053",
		"bind-tcp 127.0.0.1:6053",
		"bind [::1]:6053",
		"bind-tcp [::1]:6053",
		"dualstack-ip-selection no",
		"dualstack-ip-selection-threshold 10",
		"dualstack-ip-allow-force-AAAA yes",
		"proxy-server socks5://127.0.0.1:16000 -name s5m-smartdns-16000",
		"server-tls 1.1.1.1:853 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group s5m-smartdns-group-16000 -proxy s5m-smartdns-16000 -exclude-default-group",
		"server-tls [2606:4700:4700::1111]:853 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group s5m-smartdns-group-16000 -proxy s5m-smartdns-16000 -exclude-default-group",
		"server-tls 8.8.8.8:853 -host-name dns.google -tls-host-verify dns.google -group s5m-smartdns-group-16000 -proxy s5m-smartdns-16000 -exclude-default-group",
		"server-tls [2001:4860:4860::8888]:853 -host-name dns.google -tls-host-verify dns.google -group s5m-smartdns-group-16000 -proxy s5m-smartdns-16000 -exclude-default-group",
		"group-begin s5m-smartdns-group-16000\ngroup-match -client-ip 192.168.10.0/24\ngroup-end",
		"proxy-server socks5://127.0.0.1:16001 -name s5m-smartdns-16001",
		"group-begin s5m-smartdns-group-16001\ngroup-match -client-ip 192.168.20.0/24\ngroup-end",
		"No default upstream",
		"cache-size 16384",
		"prefetch-domain yes",
		"serve-expired yes",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("generated config missing %q:\n%s", want, got)
		}
	}
	if strings.Index(got, "192.168.10.0/24") > strings.Index(got, "192.168.20.0/24") {
		t.Fatalf("generated config is not deterministic by CIDR order:\n%s", got)
	}
}

func TestBuildSmartDNSPerClientConfigRejectsUnsafeMappings(t *testing.T) {
	base := SmartDNSClientRuntimeMapping{
		ClientCIDR: "192.168.10.0/24", ProxyName: "node-a",
		ListenerName: "s5m-smartdns-16000", ListenerAddress: "127.0.0.1", ListenerPort: 16000,
	}
	cases := []struct {
		name string
		edit func(*SmartDNSClientRuntimeMapping)
	}{
		{name: "non-loopback listener", edit: func(m *SmartDNSClientRuntimeMapping) { m.ListenerAddress = "0.0.0.0" }},
		{name: "privileged port", edit: func(m *SmartDNSClientRuntimeMapping) { m.ListenerPort = 53 }},
		{name: "SmartDNS DNS port 6053", edit: func(m *SmartDNSClientRuntimeMapping) { m.ListenerPort = 6053 }},
		{name: "SmartDNS DNS port 6054", edit: func(m *SmartDNSClientRuntimeMapping) { m.ListenerPort = 6054 }},
		{name: "invalid CIDR", edit: func(m *SmartDNSClientRuntimeMapping) { m.ClientCIDR = "not-a-cidr" }},
		{name: "missing proxy", edit: func(m *SmartDNSClientRuntimeMapping) { m.ProxyName = "" }},
		{name: "missing listener name", edit: func(m *SmartDNSClientRuntimeMapping) { m.ListenerName = "" }},
		{name: "listener name and port mismatch", edit: func(m *SmartDNSClientRuntimeMapping) { m.ListenerName = "s5m-smartdns-16001" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := base
			tc.edit(&m)
			if _, err := buildSmartDNSPerClientConfig([]SmartDNSClientRuntimeMapping{m}); err == nil {
				t.Fatal("unsafe mapping accepted")
			}
		})
	}
	if _, err := buildSmartDNSPerClientConfig(nil); err == nil {
		t.Fatal("empty mapping list accepted")
	}
}

func TestBuildSmartDNSPerClientConfigRejectsDuplicateCIDRsAndPorts(t *testing.T) {
	first := SmartDNSClientRuntimeMapping{
		ClientCIDR: "192.168.10.0/24", ProxyName: "node-a",
		ListenerName: "s5m-smartdns-16000", ListenerAddress: "127.0.0.1", ListenerPort: 16000,
	}
	second := SmartDNSClientRuntimeMapping{
		ClientCIDR: "192.168.10.1/24", ProxyName: "node-b",
		ListenerName: "s5m-smartdns-16000", ListenerAddress: "127.0.0.1", ListenerPort: 16000,
	}
	if _, err := buildSmartDNSPerClientConfig([]SmartDNSClientRuntimeMapping{first, second}); err == nil {
		t.Fatal("canonical duplicate CIDR accepted")
	}
	second.ClientCIDR = "192.168.20.0/24"
	if _, err := buildSmartDNSPerClientConfig([]SmartDNSClientRuntimeMapping{first, second}); err == nil {
		t.Fatal("duplicate listener port accepted")
	}
}

func TestBuildSmartDNSPerClientConfigSupportsIPv6ClientCIDR(t *testing.T) {
	mapping := SmartDNSClientRuntimeMapping{
		ClientCIDR: "2001:db8:1234::/64", ProxyName: "node-v6",
		ListenerName: "s5m-smartdns-16010", ListenerAddress: "127.0.0.1", ListenerPort: 16010,
	}
	got, err := buildSmartDNSPerClientConfig([]SmartDNSClientRuntimeMapping{mapping})
	if err != nil {
		t.Fatalf("build IPv6 client config: %v", err)
	}
	for _, want := range []string{
		"bind [::1]:6053", "bind-tcp [::1]:6053",
		"dualstack-ip-allow-force-AAAA yes",
		"group-begin s5m-smartdns-group-16010\ngroup-match -client-ip 2001:db8:1234::/64\ngroup-end",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("generated IPv6 config missing %q:\\n%s", want, got)
		}
	}
}

func TestBuildSmartDNSPerClientConfigRejectsAgentPayloadOverflow(t *testing.T) {
	mappings := make([]SmartDNSClientRuntimeMapping, 0, 64)
	for i := 0; i < 64; i++ {
		port := 16000 + i
		mappings = append(mappings, SmartDNSClientRuntimeMapping{
			ClientCIDR: fmt.Sprintf("10.%d.%d.0/24", i/256, i%256),
			ProxyName: fmt.Sprintf("proxy-%d", i),
			ListenerName: fmt.Sprintf("s5m-smartdns-%d", port),
			ListenerAddress: "127.0.0.1",
			ListenerPort: port,
		})
	}
	if _, err := buildSmartDNSPerClientConfig(mappings); err == nil || !strings.Contains(err.Error(), "超过 Agent 允许的") {
		t.Fatalf("expected clear Agent payload size error, got %v", err)
	}
}


func TestBuildSmartDNSPerClientConfigWithIngressBindsAttestedFamilies(t *testing.T) {
	mappings := []SmartDNSClientRuntimeMapping{
		{ClientCIDR: "192.168.50.0/24", ProxyName: "node-v4", ListenerName: "s5m-smartdns-16000", ListenerAddress: "127.0.0.1", ListenerPort: 16000},
		{ClientCIDR: "2001:db8:50::/64", ProxyName: "node-v6", ListenerName: "s5m-smartdns-16001", ListenerAddress: "127.0.0.1", ListenerPort: 16001},
	}
	got, err := buildSmartDNSPerClientConfigWithIngress(mappings, "172.31.0.10", "2001:db8:31::10")
	if err != nil { t.Fatalf("build ingress config: %v", err) }
	for _, want := range []string{
		"bind 172.31.0.10:6055",
		"bind-tcp 172.31.0.10:6055",
		"bind [2001:db8:31::10]:6055",
		"bind-tcp [2001:db8:31::10]:6055",
		"bind 127.0.0.1:6053",
		"bind-tcp [::1]:6053",
	} {
		if !strings.Contains(got, want) { t.Errorf("ingress config missing %q:\\n%s", want, got) }
	}
}

func TestBuildSmartDNSPerClientConfigWithIngressRejectsUnsafeOrMissingAddresses(t *testing.T) {
	v4 := SmartDNSClientRuntimeMapping{
		ClientCIDR: "192.168.50.0/24", ProxyName: "node-v4",
		ListenerName: "s5m-smartdns-16000", ListenerAddress: "127.0.0.1", ListenerPort: 16000,
	}
	v6 := SmartDNSClientRuntimeMapping{
		ClientCIDR: "2001:db8:50::/64", ProxyName: "node-v6",
		ListenerName: "s5m-smartdns-16001", ListenerAddress: "127.0.0.1", ListenerPort: 16001,
	}
	tests := []struct{name string; mappings []SmartDNSClientRuntimeMapping; v4, v6 string}{
		{"missing IPv4", []SmartDNSClientRuntimeMapping{v4}, "", ""},
		{"missing IPv6", []SmartDNSClientRuntimeMapping{v6}, "", ""},
		{"wildcard IPv4", []SmartDNSClientRuntimeMapping{v4}, "0.0.0.0", ""},
		{"loopback IPv4", []SmartDNSClientRuntimeMapping{v4}, "127.0.0.1", ""},
		{"wrong family", []SmartDNSClientRuntimeMapping{v4}, "2001:db8::1", ""},
		{"extra family", []SmartDNSClientRuntimeMapping{v4}, "172.31.0.10", "2001:db8::10"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := buildSmartDNSPerClientConfigWithIngress(tc.mappings, tc.v4, tc.v6); err == nil {
				t.Fatal("unsafe or incomplete ingress address set accepted")
			}
		})
	}
}

func TestBuildSmartDNSPerClientConfigRejectsNonCanonicalAndMappedCIDRs(t *testing.T) {
	base := SmartDNSClientRuntimeMapping{
		ClientCIDR: "192.168.10.1/24", ProxyName: "node-a",
		ListenerName: "s5m-smartdns-16000", ListenerAddress: "127.0.0.1", ListenerPort: 16000,
	}
	if _, err := buildSmartDNSPerClientConfig([]SmartDNSClientRuntimeMapping{base}); err == nil {
		t.Fatal("non-canonical client CIDR accepted")
	}
	base.ClientCIDR = "::ffff:192.0.2.0/120"
	if _, err := buildSmartDNSPerClientConfig([]SmartDNSClientRuntimeMapping{base}); err == nil {
		t.Fatal("IPv4-mapped IPv6 client CIDR accepted")
	}
}

func TestBuildSmartDNSPerClientConfigWithIngressRejectsNonCanonicalAddress(t *testing.T) {
	mapping := SmartDNSClientRuntimeMapping{
		ClientCIDR: "192.168.50.0/24", ProxyName: "node-v4",
		ListenerName: "s5m-smartdns-16000", ListenerAddress: "127.0.0.1", ListenerPort: 16000,
	}
	if _, err := buildSmartDNSPerClientConfigWithIngress([]SmartDNSClientRuntimeMapping{mapping}, " 172.31.0.10 ", ""); err == nil {
		t.Fatal("non-canonical ingress address accepted")
	}
}
