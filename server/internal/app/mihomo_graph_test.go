package app

import ("testing"; "strings")

func withSmartDNSBootstrapRules(input string) string {
	target := "REJECT"
	for _, line := range strings.Split(input, "\n") {
		parts := strings.Split(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "-")), ",")
		if len(parts) >= 3 && strings.EqualFold(strings.TrimSpace(parts[0]), "PROCESS-NAME") && strings.EqualFold(strings.TrimSpace(parts[1]), "smartdns") {
			target = strings.TrimSpace(parts[2])
			break
		}
	}
	bootstrap := "  - IN-PORT,7891," + target + "\n  - AND,((PROCESS-NAME,smartdns),(NETWORK,udp),(DST-PORT,53)),REJECT\n  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,53)),REJECT\n"
	// Bootstrap must precede every SmartDNS-specific route, including the
	// global DNS DIRECT exceptions. Otherwise first-match routing can bypass
	// the mandatory proxy/reject policy before the process fallback is reached.
	for _, marker := range []string{
		"  - IP-CIDR,223.5.5.5/32,DIRECT,no-resolve",
		"  - IP-CIDR,223.6.6.6/32,DIRECT,no-resolve",
		"  - IP-CIDR,1.12.12.12/32,DIRECT,no-resolve",
		"  - IP-CIDR,120.53.53.53/32,DIRECT,no-resolve",
		"  - IP-CIDR6,2400:3200::1/128,DIRECT,no-resolve",
		"  - IP-CIDR6,2400:3200:baba::1/128,DIRECT,no-resolve",
		"  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443)",
		"  - PROCESS-NAME,smartdns,",
		"  - MATCH,",
	} {
		if index := strings.Index(input, marker); index >= 0 {
			return input[:index] + bootstrap + input[index:]
		}
	}
	return input
}

func TestValidateMihomoProxyGraphAcceptsValidFailClosedSmartDNS(t *testing.T) {
	input := `proxies:
  - name: node-a
    type: socks5
    server: 192.0.2.10
    port: 1080
proxy-groups:
  - name: PROXY
    type: select
    proxies: [node-a]
  - name: SMARTDNS-PROXY
    type: fallback
    proxies: [node-a]
rules:
  - DOMAIN,bind.v2net.cc,DIRECT
  - PROCESS-NAME,smartdns,SMARTDNS-PROXY
  - MATCH,REJECT
`
	if err := validateMihomoProxyGraph(withSmartDNSBootstrapRules(input), true); err != nil {
		t.Fatalf("valid graph rejected: %v", err)
	}
}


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
			input := "dns:\\n  respect-rules: true\\n  nameserver: [https://resolver.example.net/dns-query#PROXY]\\n" +
				"proxies:\\n  - {name: edge-node, type: socks5, server: 192.0.2.10, port: 1080}\\n" +
				"proxy-groups:\\n  - name: PROXY\\n    type: select\\n    proxies: [edge-node, "+unsafe+"]\\n" +
				"rules:\\n  - MATCH,REJECT\\n"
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

func TestValidateMihomoProxyGraphRejectsDNSUpstreamInheritingBusinessRules(t *testing.T) {
	input := `dns:
  respect-rules: true
  nameserver:
    - https://resolver.example.net/dns-query#RULES
proxies: []
proxy-groups: []
rules:
  - MATCH,DIRECT
`
	if err := validateMihomoProxyGraph(input, false); err == nil {
		t.Fatal("DNS upstream must not inherit a business rule that can select DIRECT")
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

func TestValidateMihomoProxyGraphRejectsSmartDNSDirectTransitively(t *testing.T) {
	input := `proxies:
  - {name: node-a, type: socks5, server: 192.0.2.10, port: 1080}
proxy-groups:
  - name: nested-egress
    type: select
    proxies: [node-a, DIRECT]
  - name: SMARTDNS-PROXY
    type: fallback
    proxies: [nested-egress]
rules:
  - PROCESS-NAME,smartdns,SMARTDNS-PROXY
  - MATCH,REJECT
`
	if err := validateMihomoProxyGraph(withSmartDNSBootstrapRules(input), true); err == nil {
		t.Fatal("expected indirect DIRECT path in SmartDNS group to be rejected")
	}
}

func TestValidateMihomoProxyGraphRequiresSmartDNSRouteWhenEnabled(t *testing.T) {
	input := `proxies: []
proxy-groups: []
rules:
  - MATCH,REJECT
`
	if err := validateMihomoProxyGraph(withSmartDNSBootstrapRules(input), true); err == nil {
		t.Fatal("expected missing SmartDNS route to be rejected")
	}
}

func TestValidateMihomoProxyGraphRequiresSmartDNSRejectWithoutProxy(t *testing.T) {
	input := `proxies: []
proxy-groups: []
rules:
  - PROCESS-NAME,smartdns,REJECT
  - MATCH,REJECT
`
	if err := validateMihomoProxyGraph(withSmartDNSBootstrapRules(input), true); err != nil {
		t.Fatalf("explicit fail-closed SmartDNS route should pass: %v", err)
	}
}

func TestValidateMihomoProxyGraphRejectsSmartDNSDirectRoute(t *testing.T) {
	input := `proxies: []
proxy-groups: []
rules:
  - PROCESS-NAME,smartdns,DIRECT
  - MATCH,REJECT
`
	if err := validateMihomoProxyGraph(withSmartDNSBootstrapRules(input), true); err == nil {
		t.Fatal("expected SmartDNS DIRECT route to be rejected")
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

func TestValidateMihomoProxyGraphRejectsSmartDNSRouteToDirectReachableGroup(t *testing.T) {
	input := `proxies:
  - {name: node-a, type: socks5, server: 192.0.2.10, port: 1080}
proxy-groups:
  - name: dns-egress
    type: select
    proxies: [node-a, DIRECT]
rules:
  - PROCESS-NAME,smartdns,dns-egress
  - MATCH,REJECT
`
	if err := validateMihomoProxyGraph(withSmartDNSBootstrapRules(input), true); err == nil {
		t.Fatal("expected SmartDNS route to a DIRECT-reachable group to be rejected")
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

func TestValidateMihomoProxyGraphRejectsSmartDNSPassAndGlobalTargets(t *testing.T) {
	for _, target := range []string{"PASS", "GLOBAL", "COMPATIBLE"} {
		t.Run(target, func(t *testing.T) {
			input := "proxies: []\nproxy-groups: []\nrules:\n  - PROCESS-NAME,smartdns," + target + "\n  - MATCH,REJECT\n"
			if err := validateMihomoProxyGraph(withSmartDNSBootstrapRules(input), true); err == nil {
				t.Fatalf("expected unsafe SmartDNS built-in target %q to be rejected", target)
			}
		})
	}
}

func TestValidateMihomoProxyGraphRejectsBusinessDirectRuleBeforeSmartDNS(t *testing.T) {
	input := `proxies:
  - {name: node-a, type: socks5, server: 192.0.2.10, port: 1080}
proxy-groups: []
rules:
  - DOMAIN,bind.v2net.cc,DIRECT
  - GEOIP,CN,DIRECT
  - PROCESS-NAME,smartdns,node-a
  - MATCH,DIRECT
`
	if err := validateMihomoProxyGraph(withSmartDNSBootstrapRules(input), true); err == nil {
		t.Fatal("expected business DIRECT rule before SmartDNS route to be rejected")
	}
}

func TestValidateMihomoProxyGraphAllowsExactControllerIPBeforeSmartDNS(t *testing.T) {
	input := `proxies:
  - {name: node-a, type: socks5, server: 192.0.2.10, port: 1080}
proxy-groups: []
rules:
  - IP-CIDR,198.51.100.20/32,DIRECT,no-resolve
  - PROCESS-NAME,smartdns,node-a
  - MATCH,REJECT
`
	if err := validateMihomoProxyGraph(withSmartDNSBootstrapRules(input), true); err != nil {
		t.Fatalf("exact controller IP bypass should be accepted: %v", err)
	}
}

func TestValidateMihomoProxyGraphAllowsExactSmartDNSBootstrapDirectRulesBeforeProcess(t *testing.T) {
	input := `proxies:
  - {name: node-a, type: socks5, server: 192.0.2.10, port: 1080}
proxy-groups: []
rules:
  - DOMAIN,bind.v2net.cc,DIRECT
  - IP-CIDR,223.5.5.5/32,DIRECT,no-resolve
  - IP-CIDR,223.6.6.6/32,DIRECT,no-resolve
  - IP-CIDR,1.12.12.12/32,DIRECT,no-resolve
  - IP-CIDR,120.53.53.53/32,DIRECT,no-resolve
  - IP-CIDR6,2400:3200::1/128,DIRECT,no-resolve
  - IP-CIDR6,2400:3200:baba::1/128,DIRECT,no-resolve
  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/0)),node-a
  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0)),node-a
  - PROCESS-NAME,smartdns,node-a
  - MATCH,REJECT
`
	if err := validateMihomoProxyGraph(withSmartDNSBootstrapRules(input), true); err != nil {
		t.Fatalf("exact DNS DIRECT rules before family routes and SmartDNS should be accepted: %v", err)
	}
}

func TestValidateMihomoProxyGraphRejectsSmartDNSBootstrapDirectRulesAfterFamilyRoute(t *testing.T) {
	input := `proxies:
  - {name: node-a, type: socks5, server: 192.0.2.10, port: 1080}
proxy-groups: []
rules:
  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/0)),node-a
  - IP-CIDR,223.5.5.5/32,DIRECT,no-resolve
  - IP-CIDR,223.6.6.6/32,DIRECT,no-resolve
  - IP-CIDR,1.12.12.12/32,DIRECT,no-resolve
  - IP-CIDR,120.53.53.53/32,DIRECT,no-resolve
  - IP-CIDR6,2400:3200::1/128,DIRECT,no-resolve
  - IP-CIDR6,2400:3200:baba::1/128,DIRECT,no-resolve
  - PROCESS-NAME,smartdns,node-a
  - MATCH,REJECT
`
	if err := validateMihomoProxyGraph(withSmartDNSBootstrapRules(input), true); err == nil {
		t.Fatalf("DNS DIRECT exceptions must follow family-specific DoH routes: %v", err)
	}
}

func TestValidateMihomoProxyGraphRejectsSmartDNSBootstrapDirectRulesAfterProcess(t *testing.T) {
	input := `proxies:
  - {name: node-a, type: socks5, server: 192.0.2.10, port: 1080}
proxy-groups: []
rules:
  - PROCESS-NAME,smartdns,node-a
  - IP-CIDR,223.5.5.5/32,DIRECT,no-resolve
  - IP-CIDR,223.6.6.6/32,DIRECT,no-resolve
  - MATCH,REJECT
`
	if err := validateMihomoProxyGraph(withSmartDNSBootstrapRules(input), true); err == nil {
		t.Fatal("DNS bootstrap DIRECT rules after the process fallback must be rejected")
	}
}

func TestValidateMihomoProxyGraphRejectsDuplicateSmartDNSBootstrapDirectRule(t *testing.T) {
	input := `proxies:
  - {name: node-a, type: socks5, server: 192.0.2.10, port: 1080}
proxy-groups: []
rules:
  - IP-CIDR,223.5.5.5/32,DIRECT,no-resolve
  - IP-CIDR,223.5.5.5/32,DIRECT,no-resolve
  - PROCESS-NAME,smartdns,node-a
  - MATCH,REJECT
`
	if err := validateMihomoProxyGraph(withSmartDNSBootstrapRules(input), true); err == nil {
		t.Fatal("duplicate DNS bootstrap DIRECT rule must be rejected")
	}
}

func TestValidateMihomoProxyGraphRejectsBroadV2NetDirectSuffixBeforeSmartDNS(t *testing.T) {
	input := `proxies:
  - {name: node-a, type: socks5, server: 192.0.2.10, port: 1080}
proxy-groups: []
rules:
  - DOMAIN-SUFFIX,v2net.cc,DIRECT
  - PROCESS-NAME,smartdns,node-a
  - MATCH,REJECT
`
	if err := validateMihomoProxyGraph(withSmartDNSBootstrapRules(input), true); err == nil {
		t.Fatal("broad v2net.cc suffix DIRECT bypass must be rejected before SmartDNS egress")
	}
}

func TestValidateMihomoProxyGraphRejectsBroadIPBypassBeforeSmartDNS(t *testing.T) {
	input := `proxies:
  - {name: node-a, type: socks5, server: 192.0.2.10, port: 1080}
proxy-groups: []
rules:
  - IP-CIDR,198.51.100.0/24,DIRECT,no-resolve
  - PROCESS-NAME,smartdns,node-a
  - MATCH,REJECT
`
	if err := validateMihomoProxyGraph(withSmartDNSBootstrapRules(input), true); err == nil {
		t.Fatal("broad direct CIDR before SmartDNS route must be rejected")
	}
}


func TestValidateMihomoProxyGraphAcceptsFamilySpecificSmartDNSDoHRoutes(t *testing.T) {
	input := `proxies:
  - {name: node-v4, type: socks5, server: 192.0.2.10, port: 1080}
  - {name: node-v6, type: socks5, server: 192.0.2.11, port: 1080}
proxy-groups: []
rules:
  - DOMAIN,bind.v2net.cc,DIRECT
  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/0)),node-v4
  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0)),node-v6
  - PROCESS-NAME,smartdns,node-v4
  - MATCH,REJECT
`
	if err := validateMihomoProxyGraph(withSmartDNSBootstrapRules(input), true); err != nil {
		t.Fatalf("valid family-specific DoH policy rejected: %v", err)
	}
}

func TestValidateMihomoProxyGraphRejectsUnsafeFamilySpecificSmartDNSRoutes(t *testing.T) {
	ipv4 := "AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/0)),node-a"
	cases := []struct{name string; routes []string}{
		{"direct IPv4", []string{"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/0)),DIRECT"}},
		{"direct IPv6", []string{"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0)),DIRECT"}},
		{"duplicate IPv4", []string{ipv4, ipv4}},
		{"missing target", []string{"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/0)),missing-node"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := "proxies: [{name: node-a, type: socks5, server: 192.0.2.10, port: 1080}]\nproxy-groups: []\nrules:\n"
			for _, route := range tc.routes { input += "  - "+route+"\n" }
			input += "  - PROCESS-NAME,smartdns,node-a\n  - MATCH,REJECT\n"
			if err := validateMihomoProxyGraph(withSmartDNSBootstrapRules(input), true); err == nil {
				t.Fatal("unsafe or incomplete family-specific rule accepted")
			}
		})
	}
}


func TestValidateMihomoProxyGraphAllowsExplicitFamilyRejectRules(t *testing.T) {
	input := `proxies: []
proxy-groups: []
rules:
  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/0)),REJECT
  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0)),REJECT-DROP
  - PROCESS-NAME,smartdns,REJECT
  - MATCH,REJECT
`
	if err := validateMihomoProxyGraph(withSmartDNSBootstrapRules(input), true); err != nil {
		t.Fatalf("explicit family fail-closed rules should pass: %v", err)
	}
}

func TestValidateMihomoProxyGraphRejectsUnsafeFamilyBuiltinTargets(t *testing.T) {
	for _, target := range []string{"DIRECT", "PASS", "GLOBAL", "COMPATIBLE"} {
		t.Run(target, func(t *testing.T) {
			input := "proxies: []\\nproxy-groups: []\\nrules:\\n" +
				"  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/0))," + target + "\\n" +
				"  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0)),REJECT\\n" +
				"  - PROCESS-NAME,smartdns,REJECT\\n  - MATCH,REJECT\\n"
			if err := validateMihomoProxyGraph(withSmartDNSBootstrapRules(input), true); err == nil {
				t.Fatalf("unsafe family target %q must be rejected", target)
			}
		})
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
