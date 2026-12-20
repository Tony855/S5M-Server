package app

import (
	"fmt"
	"strings"
	"testing"
)

func testSmartDNSFamilyPair(cidr string, v4Port, v6Port int, v4Proxy, v6Proxy string) []SmartDNSClientRuntimeMapping {
	group := fmt.Sprintf("s5m-smartdns-group-%d-%d", v4Port, v6Port)
	return []SmartDNSClientRuntimeMapping{
		{ClientCIDR: cidr, Family: "ipv4", GroupName: group, ProxyName: v4Proxy, ListenerName: fmt.Sprintf("s5m-smartdns-ipv4-%d", v4Port), ListenerAddress: "127.0.0.1", ListenerPort: v4Port},
		{ClientCIDR: cidr, Family: "ipv6", GroupName: group, ProxyName: v6Proxy, ListenerName: fmt.Sprintf("s5m-smartdns-ipv6-%d", v6Port), ListenerAddress: "127.0.0.1", ListenerPort: v6Port},
	}
}

func TestBuildSmartDNSPerClientConfigUsesExactFamilyListenerPairs(t *testing.T) {
	mappings := append(testSmartDNSFamilyPair("192.168.20.0/24", 16001, 26001, "node-b-v4", "node-b-v6"),
		testSmartDNSFamilyPair("192.168.10.0/24", 16000, 26000, "node-a-v4", "node-a-v6")...)
	got, err := buildSmartDNSPerClientConfig(mappings)
	if err != nil { t.Fatalf("build SmartDNS config: %v", err) }
	if len(got) > smartDNSAgentConfigMaxBytes { t.Fatalf("generated config size %d exceeds Agent limit %d", len(got), smartDNSAgentConfigMaxBytes) }
	for _, want := range []string{
		"bind 127.0.0.1:6053", "bind-tcp 127.0.0.1:6053", "bind [::1]:6053", "bind-tcp [::1]:6053",
		"dualstack-ip-selection no", "dualstack-ip-selection-threshold 10", "dualstack-ip-allow-force-AAAA yes",
		"proxy-server socks5://127.0.0.1:16000 -name s5m-smartdns-ipv4-16000",
		"proxy-server socks5://127.0.0.1:26000 -name s5m-smartdns-ipv6-26000",
		"server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group s5m-smartdns-group-16000-26000 -proxy s5m-smartdns-ipv4-16000 -exclude-default-group",
		"server-https https://cloudflare-dns.com/dns-query -host-ip 2606:4700:4700::1111 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group s5m-smartdns-group-16000-26000 -proxy s5m-smartdns-ipv6-26000 -exclude-default-group",
		"server-https https://dns.google/dns-query -host-ip 8.8.8.8 -host-name dns.google -tls-host-verify dns.google -group s5m-smartdns-group-16000-26000 -proxy s5m-smartdns-ipv4-16000 -exclude-default-group",
		"server-https https://dns.google/dns-query -host-ip 2001:4860:4860::8888 -host-name dns.google -tls-host-verify dns.google -group s5m-smartdns-group-16000-26000 -proxy s5m-smartdns-ipv6-26000 -exclude-default-group",
		"group-begin s5m-smartdns-group-16000-26000\ngroup-match -client-ip 192.168.10.0/24\ngroup-end",
		"group-begin s5m-smartdns-group-16001-26001\ngroup-match -client-ip 192.168.20.0/24\ngroup-end",
		"No default upstream", "cache-size 16384", "prefetch-domain yes", "serve-expired yes",
	} {
		if !strings.Contains(got, want) { t.Errorf("generated config missing %q:\n%s", want, got) }
	}
	if strings.Index(got, "192.168.10.0/24") > strings.Index(got, "192.168.20.0/24") { t.Fatalf("generated config is not deterministic by CIDR order:\n%s", got) }
}

func TestBuildSmartDNSPerClientConfigRejectsUnsafeMappings(t *testing.T) {
	base := testSmartDNSFamilyPair("192.168.10.0/24", 16000, 26000, "node-v4", "node-v6")
	cases := []struct{name string; edit func(*SmartDNSClientRuntimeMapping)}{
		{"non-loopback listener", func(m *SmartDNSClientRuntimeMapping) { m.ListenerAddress = "0.0.0.0" }},
		{"privileged port", func(m *SmartDNSClientRuntimeMapping) { m.ListenerPort = 53 }},
		{"SmartDNS service port", func(m *SmartDNSClientRuntimeMapping) { m.ListenerPort = 6053 }},
		{"invalid CIDR", func(m *SmartDNSClientRuntimeMapping) { m.ClientCIDR = "not-a-cidr" }},
		{"missing proxy", func(m *SmartDNSClientRuntimeMapping) { m.ProxyName = "" }},
		{"missing listener name", func(m *SmartDNSClientRuntimeMapping) { m.ListenerName = "" }},
		{"wrong family listener name", func(m *SmartDNSClientRuntimeMapping) { m.ListenerName = "s5m-smartdns-ipv6-16000" }},
		{"missing group", func(m *SmartDNSClientRuntimeMapping) { m.GroupName = "" }},
	}
	for _, tc := range cases { t.Run(tc.name, func(t *testing.T) { pair := append([]SmartDNSClientRuntimeMapping(nil), base...); tc.edit(&pair[0]); if _, err := buildSmartDNSPerClientConfig(pair); err == nil { t.Fatal("unsafe mapping accepted") } }) }
	if _, err := buildSmartDNSPerClientConfig(nil); err == nil { t.Fatal("empty mapping list accepted") }
	if _, err := buildSmartDNSPerClientConfig(base[:1]); err == nil { t.Fatal("incomplete family pair accepted") }
}

func TestBuildSmartDNSPerClientConfigRejectsDuplicateCIDRsAndPorts(t *testing.T) {
	first := testSmartDNSFamilyPair("192.168.10.0/24", 16000, 26000, "a4", "a6")
	second := testSmartDNSFamilyPair("192.168.10.1/24", 16001, 26001, "b4", "b6")
	if _, err := buildSmartDNSPerClientConfig(append(first, second...)); err == nil { t.Fatal("canonical duplicate CIDR accepted") }
	second = testSmartDNSFamilyPair("192.168.20.0/24", 16000, 26002, "b4", "b6")
	if _, err := buildSmartDNSPerClientConfig(append(first, second...)); err == nil { t.Fatal("duplicate listener port accepted") }
}

func TestBuildSmartDNSPerClientConfigSupportsIPv6ClientCIDR(t *testing.T) {
	mappings := testSmartDNSFamilyPair("2001:db8:1234::/64", 16010, 26010, "node-v4", "node-v6")
	got, err := buildSmartDNSPerClientConfig(mappings)
	if err != nil { t.Fatalf("build IPv6 client config: %v", err) }
	for _, want := range []string{"bind [::1]:6053", "bind-tcp [::1]:6053", "dualstack-ip-allow-force-AAAA yes", "group-begin s5m-smartdns-group-16010-26010\ngroup-match -client-ip 2001:db8:1234::/64\ngroup-end"} {
		if !strings.Contains(got, want) { t.Errorf("generated IPv6 config missing %q:\n%s", want, got) }
	}
}

func TestBuildSmartDNSPerClientConfigRejectsAgentPayloadOverflow(t *testing.T) {
	mappings := make([]SmartDNSClientRuntimeMapping, 0, 128)
	for i := 0; i < 64; i++ {
		v4, v6 := 16000+i, 26000+i
		cidr := fmt.Sprintf("10.%d.%d.0/24", i/256, i%256)
		mappings = append(mappings, testSmartDNSFamilyPair(cidr, v4, v6, fmt.Sprintf("proxy-v4-%d", i), fmt.Sprintf("proxy-v6-%d", i))...)
	}
	if _, err := buildSmartDNSPerClientConfig(mappings); err == nil || !strings.Contains(err.Error(), "超过 Agent 允许的") { t.Fatalf("expected clear Agent payload size error, got %v", err) }
}

func TestBuildSmartDNSPerClientConfigWithIngressBindsAttestedFamilies(t *testing.T) {
	mappings := append(testSmartDNSFamilyPair("192.168.50.0/24", 16000, 26000, "node-v4", "node-v6"),
		testSmartDNSFamilyPair("2001:db8:50::/64", 16001, 26001, "node2-v4", "node2-v6")...)
	got, err := buildSmartDNSPerClientConfigWithIngress(mappings, "172.31.0.10", "2001:db8:31::10")
	if err != nil { t.Fatalf("build ingress config: %v", err) }
	for _, want := range []string{"bind 172.31.0.10:6055", "bind-tcp 172.31.0.10:6055", "bind [2001:db8:31::10]:6055", "bind-tcp [2001:db8:31::10]:6055", "bind 127.0.0.1:6053", "bind-tcp [::1]:6053"} {
		if !strings.Contains(got, want) { t.Errorf("ingress config missing %q:\n%s", want, got) }
	}
}

func TestBuildSmartDNSPerClientConfigWithIngressRejectsUnsafeOrMissingAddresses(t *testing.T) {
	v4 := testSmartDNSFamilyPair("192.168.50.0/24", 16000, 26000, "node-v4", "node-v6")
	v6 := testSmartDNSFamilyPair("2001:db8:50::/64", 16001, 26001, "node2-v4", "node2-v6")
	tests := []struct{name string; mappings []SmartDNSClientRuntimeMapping; v4, v6 string}{
		{"missing IPv4", v4, "", ""}, {"missing IPv6", v6, "", ""},
		{"wildcard IPv4", v4, "0.0.0.0", ""}, {"loopback IPv4", v4, "127.0.0.1", ""},
		{"wrong family", v4, "2001:db8::1", ""}, {"extra family", v4, "172.31.0.10", "2001:db8::10"},
	}
	for _, tc := range tests { t.Run(tc.name, func(t *testing.T) { if _, err := buildSmartDNSPerClientConfigWithIngress(tc.mappings, tc.v4, tc.v6); err == nil { t.Fatal("unsafe or incomplete ingress address set accepted") } }) }
}

func TestBuildSmartDNSPerClientConfigRejectsNonCanonicalAndMappedCIDRs(t *testing.T) {
	base := testSmartDNSFamilyPair("192.168.10.1/24", 16000, 26000, "node-v4", "node-v6")
	if _, err := buildSmartDNSPerClientConfig(base); err == nil { t.Fatal("non-canonical client CIDR accepted") }
	base = testSmartDNSFamilyPair("::ffff:192.0.2.0/120", 16000, 26000, "node-v4", "node-v6")
	if _, err := buildSmartDNSPerClientConfig(base); err == nil { t.Fatal("IPv4-mapped IPv6 client CIDR accepted") }
}

func TestBuildSmartDNSPerClientConfigWithIngressRejectsNonCanonicalAddress(t *testing.T) {
	mapping := testSmartDNSFamilyPair("192.168.50.0/24", 16000, 26000, "node-v4", "node-v6")
	if _, err := buildSmartDNSPerClientConfigWithIngress(mapping, " 172.31.0.10 ", ""); err == nil { t.Fatal("non-canonical ingress address accepted") }
}
