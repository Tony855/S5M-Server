package app

import "testing"

func TestExtractMihomoDNSUpstreamsPreservesRoutingAndProtocols(t *testing.T) {
	config := `dns:
  enable: true
  respect-rules: true
  nameserver:
    - https://rules.example.net/dns-query#RULES
    - https://direct.example.net/dns-query#DIRECT
    - https://h3.example.net/dns-query#RULES&h3=true
    - quic://doq.example.net
    - tls://dot.example.net
    - udp://udp.example.net
  proxy-server-nameserver:
    - udp://223.5.5.5
proxies:
  - name: edge-node
    type: vless
    server: node.example.net
    port: 443
proxy-groups:
  - name: DNS-OUT
    type: select
    proxies: [edge-node]
`
	// A named proxy group is tested separately because this fixture keeps
	// the other endpoints explicit and independently attributable.
	got, err := ExtractMihomoDNSUpstreams(config)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 7 {
		t.Fatalf("expected seven DNS endpoints, got %d: %+v", len(got), got)
	}
	want := []struct{ protocol, intent, role string }{
		{"udp", "direct", "bootstrap"},
		{"doh", "rules", "routed-upstream"},
		{"doh", "direct", "direct-upstream"},
		{"doh3", "rules", "routed-upstream"},
		{"doq", "rules", "routed-upstream"},
		{"dot", "rules", "routed-upstream"},
		{"udp", "rules", "routed-upstream"},
	}
	for i, expected := range want {
		if got[i].Protocol != expected.protocol || got[i].RoutingIntent != expected.intent || got[i].EndpointRole != expected.role {
			t.Errorf("endpoint %d mismatch: got %+v, want %+v", i, got[i], expected)
		}
	}
	if got[3].Port != 443 {
		t.Errorf("DoH3 must retain HTTPS port 443: %+v", got[3])
	}
	if got[0].Host != "223.5.5.5" || got[0].SourcePath != "dns.proxy-server-nameserver[0]" {
		t.Errorf("bootstrap endpoint was not preserved: %+v", got[0])
	}
}

func TestExtractMihomoDNSUpstreamsResolvesNamedProxyTarget(t *testing.T) {
	config := `dns:
  nameserver:
    - https://dns.example.net/dns-query#DNS-OUT
proxy-groups:
  - name: DNS-OUT
    type: select
    proxies: [edge-node]
proxies:
  - name: edge-node
    type: vless
    server: node.example.net
    port: 443
`
	got, err := ExtractMihomoDNSUpstreams(config)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].RoutingIntent != "proxy" || got[0].ProxyGroup == nil || *got[0].ProxyGroup != "DNS-OUT" {
		t.Fatalf("named proxy group must be retained: %+v", got)
	}
}

func TestExtractMihomoDNSUpstreamsUsesStablePolicySourcePaths(t *testing.T) {
	config := `dns:
  respect-rules: true
  nameserver-policy:
    "z.example": [https://z.example/dns-query]
    "a.example": [https://a.example/dns-query]
`
	got, err := ExtractMihomoDNSUpstreams(config)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].SourcePath != "dns.nameserver-policy[0][0]" || got[1].SourcePath != "dns.nameserver-policy[1][0]" {
		t.Fatalf("policy source paths must be stable sorted map and endpoint indexes: %+v", got)
	}
}

func TestExtractMihomoDNSUpstreamsRequiresExplicitRouteWhenRulesDisabled(t *testing.T) {
	for _, config := range []string{
		"dns:\n  nameserver: [https://dns.example.net/dns-query]\n",
		"dns:\n  respect-rules: false\n  nameserver: [https://dns.example.net/dns-query]\n",
	} {
		if _, err := ExtractMihomoDNSUpstreams(config); err == nil {
			t.Errorf("ambiguous unmodified DNS endpoint must fail closed: %s", config)
		}
	}
}

func TestExtractMihomoDNSUpstreamsRejectsUnmodeledModifiers(t *testing.T) {
	for _, endpoint := range []string{
		"https://dns.example.net/dns-query#interface",
		"https://dns.example.net/dns-query#ecs=1.2.3.0/24",
		"https://dns.example.net/dns-query#RULES&DIRECT",
		"https://dns.example.net/dns-query#MISSING-GROUP",
		"https://dns.example.net/dns-query?h3=true",
		"https://dns.example.net/dns-query#h3=true&h3=true",
		"https://*.example.net/dns-query#RULES",
		"quic://dns.example.net#h3=true",
		"http://dns.example.net/dns-query",
	} {
		config := "dns:\n  respect-rules: true\n  nameserver: [\"" + endpoint + "\"]\n"
		if _, err := ExtractMihomoDNSUpstreams(config); err == nil {
			t.Errorf("expected fail-closed rejection for %q", endpoint)
		}
	}
}

func TestExtractMihomoDNSUpstreamsRejectsInvalidBootstrap(t *testing.T) {
	for _, endpoint := range []string{"tls://resolver.example.net", "https://223.5.5.5/dns-query", "tls://192.0.2.53", "udp://192.0.2.53", "udp://resolver.example.net"} {
		config := "dns:\n  default-nameserver: [\"" + endpoint + "\"]\n"
		if _, err := ExtractMihomoDNSUpstreams(config); err == nil {
			t.Errorf("invalid bootstrap endpoint must fail closed: %q", endpoint)
		}
	}
}

func TestExtractMihomoDNSUpstreamsAcceptsUDPAndTCPBootstrapResolvers(t *testing.T) {
	for _, endpoint := range []string{"223.5.5.5", "udp://223.5.5.5", "tcp://1.1.1.1:53"} {
		config := "dns:\\n  default-nameserver: [\\\"" + endpoint + "\\\"]\\n"
		got, err := ExtractMihomoDNSUpstreams(config)
		if err != nil {
			t.Errorf("public literal UDP/TCP bootstrap endpoint should be accepted %q: %v", endpoint, err)
			continue
		}
		if len(got) != 1 || got[0].EndpointRole != "bootstrap" {
			t.Errorf("bootstrap endpoint was not extracted: %q: %+v", endpoint, got)
		}
	}
}

func TestExtractMihomoDNSUpstreamsRejectsDanglingProxyAndDirectOverride(t *testing.T) {
	for _, config := range []string{
		"dns:\n  nameserver: [https://dns.example.net/dns-query#MISSING]\n",
		"dns:\n  direct-nameserver: [https://dns.example.net/dns-query#RULES]\n",
	} {
		if _, err := ExtractMihomoDNSUpstreams(config); err == nil {
			t.Errorf("expected rejection: %s", config)
		}
	}
}


func TestExtractMihomoDNSUpstreamsExcludesOnlyAgentLocalSmartDNSStubs(t *testing.T) {
	config := `dns:
  enable: true
  respect-rules: true
  nameserver:
    - 127.0.0.1:6053
    - https://dns.example.net/dns-query
  nameserver-policy:
    "geosite:cn": 127.0.0.1:6054
`
	got, err := ExtractMihomoDNSUpstreams(config)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Host != "dns.example.net" || got[0].SourcePath != "dns.nameserver[1]" {
		t.Fatalf("only the remote DNS endpoint should enter the egress plan: %+v", got)
	}
	for _, endpoint := range []string{"127.0.0.1:53", "192.168.1.1:6053", "127.0.0.1:6055"} {
		invalid := "dns:\n  respect-rules: true\n  nameserver: [" + endpoint + "]\n"
		if _, err := ExtractMihomoDNSUpstreams(invalid); err == nil {
			t.Errorf("non-Agent-local DNS endpoint must remain rejected: %s", endpoint)
		}
	}
}

func TestExtractMihomoDNSUpstreamsJSONMatchesPlanV2ManifestContract(t *testing.T) {
	endpoint := "https://dns.example.net/dns-query#RULES"
	config := "dns:\n  respect-rules: true\n  nameserver: [\"" + endpoint + "\"]\n"
	got, err := ExtractMihomoDNSUpstreams(config)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].EndpointRole != "routed-upstream" || got[0].Protocol != "doh" ||
		got[0].RoutingIntent != "rules" || got[0].ProxyGroup != nil ||
		got[0].SourcePath != "dns.nameserver[0]" || got[0].Evidence == nil || len(got[0].Evidence) != 0 {
		t.Fatalf("unexpected Plan v2 DNS manifest record: %+v", got)
	}
}


func TestExtractMihomoDNSUpstreamsUsesUniquePathsForPolicyEndpointLists(t *testing.T) {
	config := `dns:
  respect-rules: true
  nameserver-policy:
    "z.example": https://z.example/dns-query
    "a.example":
      - https://a1.example/dns-query
      - https://a2.example/dns-query
  proxy-server-nameserver-policy:
    "proxy.example":
      - https://p1.example/dns-query
      - https://p2.example/dns-query
`
	got, err := ExtractMihomoDNSUpstreams(config)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"dns.nameserver-policy[0][0]",
		"dns.nameserver-policy[0][1]",
		"dns.nameserver-policy[1]",
		"dns.proxy-server-nameserver-policy[0][0]",
		"dns.proxy-server-nameserver-policy[0][1]",
	}
	if len(got) != len(want) {
		t.Fatalf("expected %d DNS endpoints, got %d: %+v", len(want), len(got), got)
	}
	seen := make(map[string]bool, len(got))
	for i, endpoint := range got {
		if endpoint.SourcePath != want[i] {
			t.Errorf("endpoint %d source path = %q, want %q", i, endpoint.SourcePath, want[i])
		}
		if seen[endpoint.SourcePath] {
			t.Errorf("duplicate DNS evidence source path %q", endpoint.SourcePath)
		}
		seen[endpoint.SourcePath] = true
	}
}
