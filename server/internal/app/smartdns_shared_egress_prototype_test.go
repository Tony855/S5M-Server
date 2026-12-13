package app

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func sharedDNSPrototypePolicies() []DNSEgressPolicy {
	return []DNSEgressPolicy{
		{
			ID: "domestic-a", ResolverClass: DNSEgressClassDomestic,
			Endpoint: DNSEgressEndpoint{Address: "223.5.5.5", Port: 853, Transport: "dot", TLSServerName: "dns.alidns.com", CertIdentity: "cert.alidns.example"},
			EgressMode: DNSEgressModeProxy, ProxyGroup: "DOMESTIC-OUT", Owner: "shared",
			LifecycleState: DNSEgressStateDesired, ValidatorVersion: "v1",
		},
		{
			ID: "international-a", ResolverClass: DNSEgressClassInternational,
			Endpoint: DNSEgressEndpoint{Address: "1.1.1.1", Port: 853, Transport: "dot", TLSServerName: "cloudflare-dns.com", CertIdentity: "cloudflare-dns.com"},
			EgressMode: DNSEgressModeProxy, ProxyGroup: "INTERNATIONAL-OUT", Owner: "shared",
			LifecycleState: DNSEgressStateDesired, ValidatorVersion: "v1",
		},
	}
}

const sharedDNSPrototypeMihomo = `mode: rule
proxies:
  - name: domestic-node
    type: socks5
    server: 192.0.2.10
    port: 1080
    udp: true
  - name: international-node
    type: socks5
    server: 192.0.2.20
    port: 1080
    udp: true
proxy-groups:
  - name: DOMESTIC-OUT
    type: select
    proxies: [domestic-node]
  - name: INTERNATIONAL-OUT
    type: select
    proxies: [international-node]
listeners: []
rules:
  - MATCH,REJECT
`

func TestBuildSmartDNSSharedEgressPrototypeBindsDistinctResolverClasses(t *testing.T) {
	mihomo, smartDNS, err := buildSmartDNSSharedEgressPrototype(sharedDNSPrototypeMihomo, sharedDNSPrototypePolicies())
	if err != nil { t.Fatal(err) }

	var document struct {
		Listeners []struct {
			Name string `yaml:"name"`
			Listen string `yaml:"listen"`
			Port int `yaml:"port"`
			UDP bool `yaml:"udp"`
			Proxy string `yaml:"proxy"`
		} `yaml:"listeners"`
	}
	if err := yaml.Unmarshal([]byte(mihomo), &document); err != nil { t.Fatal(err) }
	if len(document.Listeners) != 2 { t.Fatalf("listener count=%d, want 2", len(document.Listeners)) }
	want := map[string]struct{ port int; group string }{
		smartDNSSharedDomesticListenerName: {smartDNSSharedDomesticListenerPort, "DOMESTIC-OUT"},
		smartDNSSharedInternationalListenerName: {smartDNSSharedInternationalListenerPort, "INTERNATIONAL-OUT"},
	}
	for _, listener := range document.Listeners {
		expected, ok := want[listener.Name]
		if !ok { t.Fatalf("unexpected listener %q", listener.Name) }
		if listener.Listen != "127.0.0.1" || listener.Port != expected.port || !listener.UDP || listener.Proxy != expected.group {
			t.Fatalf("listener %q is not exactly loopback-bound to its resolver class: %#v", listener.Name, listener)
		}
		delete(want, listener.Name)
	}
	if len(want) != 0 { t.Fatalf("missing listeners: %#v", want) }

	for _, expected := range []string{
		"bind 127.0.0.1:6053 -group s5m-dns-international",
		"bind-tcp 127.0.0.1:6053 -group s5m-dns-international",
		"bind 127.0.0.1:6054 -group s5m-dns-domestic",
		"bind-tcp 127.0.0.1:6054 -group s5m-dns-domestic",
		"proxy-server socks5://127.0.0.1:16010 -name s5m-smartdns-shared-domestic",
		"proxy-server socks5://127.0.0.1:16011 -name s5m-smartdns-shared-international",
		"server-tls 223.5.5.5:853 -host-name dns.alidns.com -tls-host-verify cert.alidns.example -group s5m-dns-domestic -proxy s5m-smartdns-shared-domestic -exclude-default-group",
		"server-tls 1.1.1.1:853 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group s5m-dns-international -proxy s5m-smartdns-shared-international -exclude-default-group",
	} {
		if !strings.Contains(smartDNS, expected) { t.Fatalf("SmartDNS fragment missing %q:\n%s", expected, smartDNS) }
	}
	if strings.Contains(smartDNS, " -proxy DOMESTIC-OUT") || strings.Contains(smartDNS, " -proxy INTERNATIONAL-OUT") {
		t.Fatalf("SmartDNS must connect only to the exact generated SOCKS listeners:\n%s", smartDNS)
	}
}

func TestBuildSmartDNSSharedEgressPrototypeRejectsUnsafeMappings(t *testing.T) {
	tests := []struct {
		name string
		document string
		policies []DNSEgressPolicy
	}{
		{"missing domestic class", sharedDNSPrototypeMihomo, sharedDNSPrototypePolicies()[1:]},
		{"missing proxy group", strings.Replace(sharedDNSPrototypeMihomo, "name: DOMESTIC-OUT", "name: OTHER-OUT", 1), sharedDNSPrototypePolicies()},
		{"direct member", strings.Replace(sharedDNSPrototypeMihomo, "proxies: [domestic-node]", "proxies: [domestic-node, DIRECT]", 1), sharedDNSPrototypePolicies()},
		{"unknown proxy member", strings.Replace(sharedDNSPrototypeMihomo, "proxies: [domestic-node]", "proxies: [missing-node]", 1), sharedDNSPrototypePolicies()},
		{"group cycle", strings.Replace(strings.Replace(sharedDNSPrototypeMihomo, "proxies: [domestic-node]", "proxies: [INTERNATIONAL-OUT]", 1), "proxies: [international-node]", "proxies: [DOMESTIC-OUT]", 1), sharedDNSPrototypePolicies()},
		{"occupied listener port", strings.Replace(sharedDNSPrototypeMihomo, "listeners: []", "listeners:\n  - name: occupied\n    port: 16010", 1), sharedDNSPrototypePolicies()},
		{"two groups for one class", sharedDNSPrototypeMihomo, append(sharedDNSPrototypePolicies(), DNSEgressPolicy{
			ID: "domestic-b", ResolverClass: DNSEgressClassDomestic,
			Endpoint: DNSEgressEndpoint{Address: "223.6.6.6", Port: 853, Transport: "dot", TLSServerName: "dns.alidns.com", CertIdentity: "dns.alidns.com"},
			EgressMode: DNSEgressModeProxy, ProxyGroup: "INTERNATIONAL-OUT", Owner: "shared",
			LifecycleState: DNSEgressStateDesired, ValidatorVersion: "v1",
		})},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := buildSmartDNSSharedEgressPrototype(tc.document, tc.policies); err == nil {
				t.Fatal("unsafe or incomplete shared DNS mapping was accepted")
			}
		})
	}
}
