package app

import ("testing"; "strings")

func TestValidateMihomoProxyGraphAcceptsExplicitProxyDNSRoutingModifiers(t *testing.T) {
	input := `dns:
  respect-rules: false
  nameserver:
    - https://dns.example.net/dns-query#PROXY
    - https://h3.example.net/dns-query#PROXY&h3=true
proxies:
  - {name: edge-node, type: socks5, server: 192.0.2.10, port: 1080}
proxy-groups:
  - name: PROXY
    type: select
    proxies: [edge-node]
rules:
  - MATCH,REJECT
`
	if err := validateMihomoProxyGraph(input, false); err != nil {
		t.Fatalf("explicit proxy DNS routing modifiers should pass typed validation: %v", err)
	}
}

func TestValidateMihomoProxyGraphRejectsDirectDNSUpstream(t *testing.T) {
	input := `dns:
  respect-rules: true
  nameserver:
    - https://direct.example.net/dns-query#DIRECT
proxies: []
proxy-groups: []
rules:
  - MATCH,REJECT
`
	if err := validateMihomoProxyGraph(input, false); err == nil {
		t.Fatal("DNS direct-upstream must remain rejected until separately authorized")
	}
}

func TestValidateMihomoProxyGraphAcceptsDNSRejectWhenNoProxyExists(t *testing.T) {
	input := `dns:
  respect-rules: true
  nameserver:
    - https://resolver.example.net/dns-query#REJECT
proxies: []
proxy-groups: []
rules:
  - MATCH,DIRECT
`
	if err := validateMihomoProxyGraph(input, false); err != nil {
		t.Fatalf("DNS REJECT must remain a valid fail-closed route without a proxy: %v", err)
	}
}

func TestValidateMihomoProxyGraphRejectsDNSProxyGroupThatCanBypassProxy(t *testing.T) {
	for _, unsafe := range []string{"DIRECT","GLOBAL","PASS","COMPATIBLE"} {
		t.Run(unsafe,func(t *testing.T) {
			input := "dns:\n  respect-rules: true\n  nameserver: [https://resolver.example.net/dns-query#PROXY]\n" +
				"proxies:\n  - {name: edge-node, type: socks5, server: 192.0.2.10, port: 1080}\n" +
				"proxy-groups:\n  - name: PROXY\n    type: select\n    proxies: [edge-node, "+unsafe+"]\n" +
				"rules:\n  - MATCH,REJECT\n"
			if err := validateMihomoProxyGraph(input, false); err == nil {
				t.Fatalf("DNS proxy group must not reach unsafe policy %s",unsafe)
			}
		})
	}
}

func TestValidateMihomoProxyGraphRejectsDirectNameserver(t *testing.T) {
	input := `dns:
  direct-nameserver:
    - https://resolver.example.net/dns-query
proxies: []
proxy-groups: []
rules:
  - MATCH,REJECT
`
	if err := validateMihomoProxyGraph(input, false); err == nil {
		t.Fatal("direct-nameserver must remain unauthorized")
	}
}

func TestValidateMihomoProxyGraphAcceptsRuleBasedDNSForGenericFailClosedTemplate(t *testing.T) {
	input := `dns:
  respect-rules: true
  nameserver:
    - https://resolver.example.net/dns-query#RULES
proxies: []
proxy-groups: []
rules:
  - MATCH,REJECT
`
	if err := validateMihomoProxyGraph(input, false); err != nil {
		t.Fatalf("generic fail-closed template may keep #RULES: %v", err)
	}
}

func TestValidateMihomoProxyGraphRejectsAmbiguousDNSRouting(t *testing.T) {
	input := `dns:
  nameserver:
    - https://dns.example.net/dns-query
proxies: []
proxy-groups: []
rules:
  - MATCH,REJECT
`
	if err := validateMihomoProxyGraph(input, false); err == nil {
		t.Fatal("unmodified DNS upstream without respect-rules must fail closed")
	}
}

func TestValidateMihomoProxyGraphRejectsDanglingDNSProxyTarget(t *testing.T) {
	input := `dns:
  nameserver:
    - https://dns.example.net/dns-query#MISSING-GROUP
proxies: []
proxy-groups: []
rules:
  - MATCH,REJECT
`
	if err := validateMihomoProxyGraph(input, false); err == nil {
		t.Fatal("DNS upstream must not reference a missing proxy or proxy-group")
	}
}

func TestValidateMihomoProxyGraphRejectsDanglingGroupMember(t *testing.T) {
	input := `proxies: []
proxy-groups:
  - name: PROXY
    type: select
    proxies: [deleted-node]
rules:
  - MATCH,REJECT
`
	if err := validateMihomoProxyGraph(input, false); err == nil {
		t.Fatal("expected dangling group member to be rejected")
	}
}

func TestValidateMihomoProxyGraphRejectsDuplicateNames(t *testing.T) {
	input := `proxies:
  - {name: node-a, type: socks5, server: 192.0.2.10, port: 1080}
  - {name: node-a, type: socks5, server: 192.0.2.11, port: 1080}
proxy-groups: []
rules:
  - MATCH,REJECT
`
	if err := validateMihomoProxyGraph(input, false); err == nil {
		t.Fatal("expected duplicate proxy names to be rejected")
	}
}

func TestValidateMihomoProxyGraphRejectsGroupCycle(t *testing.T) {
	input := `proxies: []
proxy-groups:
  - name: group-a
    type: select
    proxies: [group-b]
  - name: group-b
    type: select
    proxies: [group-a]
rules:
  - MATCH,REJECT
`
	if err := validateMihomoProxyGraph(input, false); err == nil {
		t.Fatal("expected proxy-group cycle to be rejected")
	}
}

func TestValidateMihomoProxyGraphRejectsInsecureProviderEndpoint(t *testing.T) {
	input := `proxies: []
proxy-providers:
  nodes:
    type: http
    url: http://example.test/provider.yaml
proxy-groups:
  - name: provider-group
    type: select
    use: [nodes]
    proxies: [REJECT]
rules:
  - MATCH,provider-group
`
	if err := validateMihomoProxyGraph(input, false); err == nil {
		t.Fatal("insecure provider download endpoint must be rejected during graph validation")
	}
}

func TestValidateMihomoProxyGraphAllowsDeclaredProxyProvider(t *testing.T) {
	input := `proxies: []
proxy-providers:
  nodes:
    type: http
    url: https://example.test/provider.yaml
    path: ./provider.yaml
    interval: 3600
proxy-groups:
  - name: provider-group
    type: select
    use: [nodes]
    proxies: [REJECT]
rules:
  - MATCH,provider-group
`
	if err := validateMihomoProxyGraph(input, false); err != nil {
		t.Fatalf("declared provider should be accepted: %v", err)
	}
}

func TestValidateMihomoProxyGraphRejectsMalformedGroupCollection(t *testing.T) {
	input := `proxies: []
proxy-groups: not-a-list
rules:
  - MATCH,REJECT
`
	if err := validateMihomoProxyGraph(input, false); err == nil {
		t.Fatal("expected malformed proxy-groups collection to be rejected")
	}
}

func TestValidateMihomoProxyGraphRejectsDanglingMatchTarget(t *testing.T) {
	input := `proxies: []
proxy-groups: []
rules:
  - MATCH,deleted-policy
`
	if err := validateMihomoProxyGraph(input, false); err == nil {
		t.Fatal("expected dangling MATCH target to be rejected")
	}
}

func TestValidateMihomoProxyGraphValidatesSubRules(t *testing.T) {
	input := `proxies:
  - {name: node-a, type: socks5, server: 192.0.2.10, port: 1080}
proxy-groups: []
rules:
  - SUB-RULE,(NETWORK,tcp),tcp-rules
  - MATCH,REJECT
sub-rules:
  tcp-rules:
    - DOMAIN,example.com,node-a
    - MATCH,REJECT
`
	if err := validateMihomoProxyGraph(input, false); err != nil {
		t.Fatalf("valid sub-rule graph rejected: %v", err)
	}
}

func TestValidateMihomoProxyGraphRejectsMissingSubRule(t *testing.T) {
	input := `proxies: []
proxy-groups: []
rules:
  - SUB-RULE,(NETWORK,tcp),missing-rules
  - MATCH,REJECT
`
	if err := validateMihomoProxyGraph(input, false); err == nil {
		t.Fatal("missing sub-rule reference unexpectedly passed")
	}
}

func TestValidateMihomoProxyGraphRejectsDanglingSubRulePolicy(t *testing.T) {
	input := `proxies: []
proxy-groups: []
rules:
  - SUB-RULE,(NETWORK,tcp),tcp-rules
  - MATCH,REJECT
sub-rules:
  tcp-rules:
    - DOMAIN,example.com,missing-proxy
    - MATCH,REJECT
`
	if err := validateMihomoProxyGraph(input, false); err == nil {
		t.Fatal("dangling policy inside sub-rule unexpectedly passed")
	}
}

func TestValidateMihomoProxyGraphRejectsSubRuleCycle(t *testing.T) {
	input := `proxies: []
proxy-groups: []
rules:
  - SUB-RULE,(NETWORK,tcp),first
  - MATCH,REJECT
sub-rules:
  first:
    - SUB-RULE,(NETWORK,udp),second
  second:
    - SUB-RULE,(NETWORK,tcp),first
`
	if err := validateMihomoProxyGraph(input, false); err == nil {
		t.Fatal("cyclic sub-rule reference unexpectedly passed")
	}
}
