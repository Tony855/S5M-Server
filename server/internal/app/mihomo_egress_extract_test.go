package app

import (
	"os"
	"strings"
	"testing"
)

func TestExtractMihomoEgressCandidates(t *testing.T) {
	config := `dns:
  default-nameserver:
    - tls://223.5.5.5
  proxy-server-nameserver:
    - tls://223.6.6.6
  nameserver:
    - https://dns.cloudflare.com/dns-query
    - 127.0.0.1:6053
proxies:
  - name: edge-vless
    type: vless
    server: edge.example.net
    port: 443
  - name: ipv6-node
    type: hysteria2
    server: "2001:4860:4860::8888"
    port: 8443
proxy-providers:
  remote:
    type: http
    url: https://provider.example.net/nodes.yaml
  local:
    type: file
    path: ./providers/local.yaml
`
	got, err := ExtractMihomoEgressCandidates(config)
	if err != nil {
		t.Fatal(err)
	}
	var nodes, providers, dns, bootstrap int
	for _, item := range got {
		switch item.Purpose {
		case "proxy-node":
			nodes++
			if !item.DirectAllowlist {
				t.Errorf("proxy node should be eligible for later explicit allowlisting: %+v", item)
			}
			if item.Host == "edge.example.net" && item.Transport != "tcp" {
				t.Errorf("VLESS endpoint must be classified as TCP: %+v", item)
			}
			if item.Host == "2001:4860:4860::8888" && item.Transport != "udp" {
				t.Errorf("Hysteria2 endpoint must be classified as UDP: %+v", item)
			}
		case "proxy-provider":
			providers++
			if item.DirectAllowlist {
				t.Errorf("provider download must not be a direct allowlist candidate: %+v", item)
			}
		case "dns-bootstrap-dot", "dns-bootstrap-udp", "dns-bootstrap-tcp":
			bootstrap++
			if !item.DirectAllowlist {
				t.Errorf("bootstrap endpoint should be explicit: %+v", item)
			}
			if item.Purpose == "dns-bootstrap-dot" && item.Transport != "tls" {
				t.Errorf("DoT bootstrap must use TLS transport: %+v", item)
			}
			if item.Purpose == "dns-bootstrap-udp" && item.Transport != "udp" {
				t.Errorf("UDP bootstrap must use UDP transport: %+v", item)
			}
			if item.Purpose == "dns-bootstrap-tcp" && item.Transport != "tcp" {
				t.Errorf("TCP bootstrap must use TCP transport: %+v", item)
			}
		case "dns-upstream-routed":
			dns++
			if item.DirectAllowlist {
				t.Errorf("normal DNS upstream must remain routed: %+v", item)
			}
		}
	}
	if nodes != 2 || providers != 1 || dns != 1 || bootstrap != 2 {
		t.Fatalf("unexpected inventory counts: nodes=%d providers=%d dns=%d bootstrap=%d; all=%+v", nodes, providers, dns, bootstrap, got)
	}
}

func TestExtractMihomoDoHHTTP3UsesQUICTransport(t *testing.T) {
	got, err := ExtractMihomoEgressCandidates("dns:\n  nameserver:\n    - https://dns.example.net/dns-query?h3=true\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Purpose != "dns-upstream-routed" ||
		got[0].Transport != "quic" || got[0].Port != 443 || got[0].DirectAllowlist {
		t.Fatalf("DoH HTTP/3 must be inventoried as routed QUIC/UDP 443: %+v", got)
	}
}

func TestExtractMihomoRoutedDNSRejectsSystemResolverAlias(t *testing.T) {
	for _, endpoint := range []string{"system", "SYSTEM"} {
		config := "dns:\n  nameserver:\n    - " + endpoint + "\n"
		if _, err := ExtractMihomoEgressCandidates(config); err == nil {
			t.Errorf("OS system resolver alias must not be represented as an exact routed endpoint: %q", endpoint)
		}
	}
}

func TestExtractMihomoDoHHTTP3FragmentUsesQUICTransport(t *testing.T) {
	got, err := ExtractMihomoEgressCandidates("dns:\n  nameserver:\n    - 'https://dns.example.net/dns-query#h3=true'\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Purpose != "dns-upstream-routed" ||
		got[0].Transport != "quic" || got[0].Port != 443 || got[0].DirectAllowlist {
		t.Fatalf("Mihomo #h3=true must be inventoried as routed QUIC/UDP 443: %+v", got)
	}
}

func TestExtractMihomoDNSRejectsUnmodeledURLParameters(t *testing.T) {
	for _, endpoint := range []string{
		"https://dns.example.net/dns-query?ecs=1.2.3.0/24",
		"https://dns.example.net/dns-query?h3=false",
		"http://dns.example.net/dns-query?h3=true",
		"https://dns.example.net/dns-query?h3=true&ecs=1.2.3.0/24",
		"https://dns.example.net/dns-query#h3=true&ecs=1.2.3.0/24",
		"https://dns.example.net/dns-query?h3=true#h3=true",
	} {
		config := "dns:\n  nameserver:\n    - " + endpoint + "\n"
		if _, err := ExtractMihomoEgressCandidates(config); err == nil {
			t.Errorf("expected unmodeled DNS URL option to fail closed: %s", endpoint)
		}
	}
}


func TestExtractMihomoEgressInventoryAcceptsExplicitDNSRouteModifiers(t *testing.T) {
	for _, endpoint := range []string{
		"https://dns.example.net/dns-query#RULES",
		"https://dns.example.net/dns-query#DIRECT",
		"https://dns.example.net/dns-query#DNS-OUT",
		"https://dns.example.net/dns-query#RULES&h3=true",
	} {
		config := "dns:\n  nameserver:\n    - '" + endpoint + "'\n"
		if _, err := ExtractMihomoEgressCandidates(config); err != nil {
			t.Errorf("known DNS routing modifier must remain inventoryable: %s: %v", endpoint, err)
		}
	}
}

func TestExtractMihomoEgressRejectsSpecialPurposeDoTBootstrapIPs(t *testing.T) {
	for _, endpoint := range []string{
		"tls://192.0.2.53",
		"tls://198.51.100.53",
		"tls://203.0.113.53",
		"tls://198.18.0.1",
		"tls://100.64.0.1",
		"tls://2001:db8::53",
		"tls://2001:20::1",
		"tls://240.0.0.1",
	} {
		config := "dns:\n  default-nameserver:\n    - " + endpoint + "\n"
		if _, err := ExtractMihomoEgressCandidates(config); err == nil {
			t.Errorf("expected special-purpose DoT address rejection: %s", endpoint)
		}
	}
}

func TestExtractMihomoEgressRejectsMalformedProxy(t *testing.T) {
	for _, config := range []string{
		"proxies: {}\n",
		"proxies:\n  - name: missing-port\n    server: edge.example.net\n",
		"proxies:\n  - name: bad-port\n    server: edge.example.net\n    port: 70000\n",
		"proxies:\n  - name: wildcard\n    server: '*.example.net'\n    port: 443\n",
	} {
		if _, err := ExtractMihomoEgressCandidates(config); err == nil {
			t.Errorf("expected malformed proxy rejection for %q", config)
		}
	}
}

func TestExtractMihomoProxyProtocolTransportMatrix(t *testing.T) {
	tests := []struct {
		name      string
		proxyType string
		transport string
	}{
		{name: "shadowsocks-short", proxyType: "ss", transport: "tcp"},
		{name: "shadowsocks", proxyType: "shadowsocks", transport: "tcp"},
		{name: "shadowsocksr", proxyType: "shadowsocksr", transport: "tcp"},
		{name: "vmess", proxyType: "vmess", transport: "tcp"},
		{name: "vless", proxyType: "vless", transport: "tcp"},
		{name: "trojan", proxyType: "trojan", transport: "tcp"},
		{name: "snell", proxyType: "snell", transport: "tcp"},
		{name: "http", proxyType: "http", transport: "tcp"},
		{name: "socks", proxyType: "socks", transport: "tcp"},
		{name: "socks5", proxyType: "socks5", transport: "tcp"},
		{name: "ssh", proxyType: "ssh", transport: "tcp"},
		{name: "anytls", proxyType: "anytls", transport: "tcp"},
		{name: "hysteria", proxyType: "hysteria", transport: "udp"},
		{name: "hysteria2", proxyType: "hysteria2", transport: "udp"},
		{name: "tuic", proxyType: "tuic", transport: "udp"},
		{name: "wireguard", proxyType: "wireguard", transport: "udp"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := "proxies:\n" +
				"  - name: protocol-test\n" +
				"    type: " + tt.proxyType + "\n" +
				"    server: edge.example.net\n" +
				"    port: 443\n"
			got, err := ExtractMihomoEgressCandidates(config)
			if err != nil {
				t.Fatalf("extract %s proxy endpoint: %v", tt.proxyType, err)
			}
			if len(got) != 1 {
				t.Fatalf("expected exactly one proxy candidate, got %+v", got)
			}
			candidate := got[0]
			if candidate.Host != "edge.example.net" || candidate.Port != 443 ||
				candidate.Transport != tt.transport || candidate.Purpose != "proxy-node" ||
				candidate.Source != "proxies[0].server" || !candidate.DirectAllowlist {
				t.Fatalf("unexpected %s egress candidate: %+v", tt.proxyType, candidate)
			}
		})
	}
}

func TestExtractMihomoEgressRejectsUnknownProxyTransport(t *testing.T) {
	for _, config := range []string{
		"proxies:\n  - name: missing-type\n    server: edge.example.net\n    port: 443\n",
		"proxies:\n  - name: unknown-type\n    type: future-protocol\n    server: edge.example.net\n    port: 443\n",
	} {
		if _, err := ExtractMihomoEgressCandidates(config); err == nil {
			t.Errorf("expected unsupported proxy transport rejection for %q", config)
		}
	}
}

func TestExtractMihomoEgressRejectsMalformedProviderAndDNS(t *testing.T) {
	for _, config := range []string{
		"proxy-providers:\n  bad:\n    type: http\n",
		"proxy-providers:\n  insecure:\n    type: http\n    url: http://provider.example.net/nodes.yaml\n",
		"proxy-providers:\n  unsupported-port:\n    type: http\n    url: https://provider.example.net:9443/nodes.yaml\n",
		"geox-url:\n  geoip: http://data.example.net/geoip.dat\n",
		"geox-url:\n  unknown: https://data.example.net/file.dat\n",
		"external-ui-url: http://ui.example.net/dashboard.zip\n",
		"rule-providers:\n  insecure:\n    type: http\n    behavior: domain\n    url: http://rules.example.net/list.yaml\n",
		"rule-providers:\n  missing-type:\n    url: https://rules.example.net/list.yaml\n",
		"dns:\n  nameserver: 42\n",
		"dns:\n  nameserver:\n    - https://*.example.net/dns-query\n",
		"dns:\n  default-nameserver:\n    - tls://resolver.example.net\n",
		"dns:\n  proxy-server-nameserver:\n    - https://223.5.5.5/dns-query\n",
	} {
		if _, err := ExtractMihomoEgressCandidates(config); err == nil {
			t.Errorf("expected malformed provider/DNS rejection for %q", config)
		}
	}
}

func TestExtractMihomoEgressAllowsHTTPSProxyProviderOnSupportedPort(t *testing.T) {
	config := "proxy-providers:\n  remote:\n    type: http\n    url: https://provider.example.net:8443/nodes.yaml\n"
	got, err := ExtractMihomoEgressCandidates(config)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Purpose != "proxy-provider" || got[0].Transport != "https" || got[0].Port != 8443 || got[0].DirectAllowlist {
		t.Fatalf("unexpected remote provider inventory: %+v", got)
	}
}



func TestExtractMihomoEgressSkipsLocalAndInlineProxyProviders(t *testing.T) {
	config := `proxy-providers:
  local:
    type: file
    path: ./providers/local.yaml
  embedded:
    type: inline
    payload:
      - name: node-a
        type: socks5
        server: 127.0.0.1
        port: 1080
`
	got, err := ExtractMihomoEgressCandidates(config)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("file and inline providers must not create remote egress candidates: %+v", got)
	}
}

func TestExtractMihomoEgressInventoriesGeodataAndRuleProviders(t *testing.T) {
	config := `geox-url:
  geoip: https://data.example.net/geoip.dat
  geosite: https://data.example.net/geosite.dat
  mmdb: https://data.example.net/country.mmdb
  asn: https://data.example.net/asn.mmdb
rule-providers:
  remote:
    type: http
    behavior: domain
    url: https://rules.example.net/domain.yaml
  local:
    type: file
    behavior: classical
    path: ./rules/local.yaml
  embedded:
    type: inline
    behavior: domain
    payload:
      - DOMAIN,example.com
`
	got, err := ExtractMihomoEgressCandidates(config)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, candidate := range got {
		counts[candidate.Purpose]++
		if candidate.DirectAllowlist {
			t.Errorf("runtime data download must not become a direct allowlist candidate: %+v", candidate)
		}
		if candidate.Transport != "https" || (candidate.Port != 443 && candidate.Port != 8443) {
			t.Errorf("runtime data source escaped HTTPS transport policy: %+v", candidate)
		}
	}
	if counts["geoip-mmdb"] != 2 || counts["geosite"] != 1 || counts["geoip-asn"] != 1 || counts["rule-provider"] != 1 {
		t.Fatalf("unexpected runtime data source inventory: %+v; all=%+v", counts, got)
	}
}

func TestExtractMihomoEgressInventoriesExternalUIAsRoutedOnly(t *testing.T) {
	got, err := ExtractMihomoEgressCandidates("external-ui-url: https://ui.example.net/dashboard.zip\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Purpose != "external-ui" || got[0].Transport != "https" || got[0].Port != 443 || got[0].DirectAllowlist {
		t.Fatalf("external UI must be inventoried as routed-only HTTPS: %+v", got)
	}
	got, err = ExtractMihomoEgressCandidates("external-ui-url: https://ui.example.net:8443/dashboard.zip\n")
	if err != nil || len(got) != 1 || got[0].Port != 8443 {
		t.Fatalf("external UI HTTPS/8443 should be accepted: candidates=%+v err=%v", got, err)
	}
}

func TestExtractMihomoEgressResolvesYAMLAliasAndMergeKeys(t *testing.T) {
	config := `proxy-defaults: &proxy-defaults
  type: socks5
  server: alias.example.net
  port: 1080
proxies:
  - <<: *proxy-defaults
    name: merged-node
`
	got, err := ExtractMihomoEgressCandidates(config)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Host != "alias.example.net" || got[0].Port != 1080 || got[0].Purpose != "proxy-node" {
		t.Fatalf("YAML alias/merge proxy endpoint was not inventoried: %+v", got)
	}
}

func TestExtractMihomoEgressRejectsDuplicateYAMLKeys(t *testing.T) {
	config := "proxies:\n  - name: one\n    name: two\n    server: edge.example.net\n    port: 443\n"
	if _, err := ExtractMihomoEgressCandidates(config); err == nil || !strings.Contains(strings.ToLower(err.Error()), "already defined") {
		t.Fatalf("expected duplicate YAML key rejection, got %v", err)
	}
}

func TestExtractControllerEgressCandidateAllowsOrdinaryHostCharacters(t *testing.T) {
	for _, host := range []string{"central.v2net.cc", "bind.v2net.cc", "node.example.net"} {
		if _, err := ExtractControllerEgressCandidate(host); err != nil {
			t.Errorf("valid hostname %q rejected: %v", host, err)
		}
	}
	for _, raw := range []string{
		"https://bind.v2net.cc\r", "https://bind.v2net.cc\n",
		"https://bind.v2net.cc\t", "https://bind.v2net.cc\x00",
	} {
		if _, err := ExtractControllerEgressCandidate(raw); err == nil {
			t.Errorf("expected control character rejection: %q", raw)
		}
	}
}

func TestExtractControllerEgressCandidate(t *testing.T) {
	got, err := ExtractControllerEgressCandidate("bind.v2net.cc")
	if err != nil {
		t.Fatal(err)
	}
	if got.Host != "bind.v2net.cc" || got.Port != 443 || got.Purpose != "control-plane" || !got.DirectAllowlist {
		t.Fatalf("unexpected controller candidate: %+v", got)
	}
	for _, raw := range []string{
		"http://bind.v2net.cc", "https://*.v2net.cc", "https://user:pass@bind.v2net.cc",
		"https://bind.v2net.cc:9443", "https://bind.v2net.cc?x=1", "https://bind.v2net.cc#fragment",
	} {
		if _, err := ExtractControllerEgressCandidate(raw); err == nil {
			t.Errorf("expected controller URL rejection: %q", raw)
		}
	}
}

func TestCollectBootstrapDNSEndpointsAcceptsUDPAndTCP(t *testing.T) {
	for _, endpoint := range []string{"223.5.5.5", "udp://223.5.5.5", "tcp://1.1.1.1:53", "tls://223.6.6.6"} {
		var got []MihomoEgressCandidate
		if err := collectBootstrapDNSEndpoints(&got, endpoint, "dns.default-nameserver"); err != nil {
			t.Errorf("expected public bootstrap endpoint %q to be accepted: %v", endpoint, err)
			continue
		}
		if len(got) != 1 || !got[0].DirectAllowlist {
			t.Errorf("unexpected bootstrap candidate for %q: %+v", endpoint, got)
		}
	}
	for _, endpoint := range []string{"udp://192.0.2.1", "udp://resolver.example.net", "https://223.5.5.5/dns-query"} {
		var got []MihomoEgressCandidate
		if err := collectBootstrapDNSEndpoints(&got, endpoint, "dns.default-nameserver"); err == nil {
			t.Errorf("expected invalid bootstrap endpoint %q to be rejected", endpoint)
		}
	}
}

func TestExtractMihomoEgressCandidatesFromRepositoryTemplates(t *testing.T) {
	templates := []string{
		"../../../s5m-agent/default-config.yaml",
		"../../../s5m-agent/default-config-routeros.yaml",
	}
	for _, path := range templates {
		t.Run(path, func(t *testing.T) {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			got, err := ExtractMihomoEgressCandidates(string(raw))
			if err != nil {
				t.Fatalf("repository Mihomo template rejected: %v", err)
			}
			var bootstrap, routedDNS int
			for _, candidate := range got {
				switch candidate.Purpose {
				case "dns-bootstrap-dot", "dns-bootstrap-udp", "dns-bootstrap-tcp":
					bootstrap++
					if !candidate.DirectAllowlist {
						t.Errorf("DoT bootstrap candidate lacks explicit allowlist eligibility: %+v", candidate)
					}
				case "dns-upstream-routed":
					routedDNS++
					if candidate.DirectAllowlist {
						t.Errorf("ordinary DNS candidate must remain routed: %+v", candidate)
					}
				}
			}
			if bootstrap < 2 || routedDNS == 0 {
				t.Fatalf("expected explicit DoT bootstrap and routed DNS inventory; bootstrap=%d routed=%d", bootstrap, routedDNS)
			}
		})
	}
}


func TestExtractMihomoEgressInventoriesDirectNameserverSeparately(t *testing.T) {
	config := "dns:\n  direct-nameserver:\n    - https://1.1.1.1/dns-query\n"
	got, err := ExtractMihomoEgressCandidates(config)
	if err != nil {
		t.Fatalf("extract direct-nameserver endpoint: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected one direct-nameserver endpoint, got %+v", got)
	}
	candidate := got[0]
	if candidate.Host != "1.1.1.1" || candidate.Port != 443 ||
		candidate.Transport != "https" || candidate.Purpose != "dns-direct-upstream" ||
		candidate.Source != "dns.direct-nameserver[0]" || candidate.DirectAllowlist {
		t.Fatalf("direct-nameserver must be inventoried as a separate direct-exit resolver without granting allowlist authorization: %+v", candidate)
	}
}

func TestExtractMihomoEgressAllowsHostnameDirectNameserverAsInventory(t *testing.T) {
	config := "dns:\n  direct-nameserver:\n    - https://resolver.example.net/dns-query\n"
	got, err := ExtractMihomoEgressCandidates(config)
	if err != nil {
		t.Fatalf("hostname direct-nameserver should remain inventory-only: %v", err)
	}
	if len(got) != 1 || got[0].Host != "resolver.example.net" ||
		got[0].Purpose != "dns-direct-upstream" || got[0].DirectAllowlist {
		t.Fatalf("unexpected direct-nameserver inventory: %+v", got)
	}
}

func TestExtractMihomoEgressRejectsSystemDirectNameserverAlias(t *testing.T) {
	config := "dns:\n  direct-nameserver:\n    - system\n"
	if _, err := ExtractMihomoEgressCandidates(config); err == nil {
		t.Fatal("expected OS resolver alias to be rejected because it cannot be pinned to an exact egress endpoint")
	}
}

func TestExtractMihomoEgressTreatsBareDNSAddressesAsUDP(t *testing.T) {
	for _, key := range []string{"nameserver", "direct-nameserver"} {
		config := "dns:\n  " + key + ":\n    - 1.1.1.1\n"
		got, err := ExtractMihomoEgressCandidates(config)
		if err != nil {
			t.Fatalf("extract bare DNS endpoint from %s: %v", key, err)
		}
		if len(got) != 1 || got[0].Transport != "udp" || got[0].Port != 53 {
			t.Errorf("bare DNS address in %s must be UDP/53, got %+v", key, got)
		}
	}
}


func TestExtractMihomoEgressRejectsUnmodeledDNSURLModifiersAndMalformedDNSMaps(t *testing.T) {
	for _, config := range []string{
		"dns:\n  nameserver:\n    - https://resolver.example.net/dns-query?interface=wan\n",
		"dns:\n  nameserver:\n    - https://resolver.example.net/dns-query#ecs=1.2.3.0/24\n",
		"dns: []\n",
		"dns:\n  nameserver-policy: []\n",
	} {
		if _, err := ExtractMihomoEgressCandidates(config); err == nil {
			t.Errorf("expected unmodeled DNS configuration to fail closed: %q", config)
		}
	}
}


func TestExtractMihomoEgressInventoriesProxyServerNameserverPolicy(t *testing.T) {
	config := "dns:\n  proxy-server-nameserver:\n    - tls://1.1.1.1\n  proxy-server-nameserver-policy:\n    '+.node.example':\n      - tls://9.9.9.9\n"
	got, err := ExtractMihomoEgressCandidates(config)
	if err != nil {
		t.Fatalf("extract proxy-server-nameserver-policy: %v", err)
	}
	found := false
	for _, candidate := range got {
		if candidate.Source == "dns.proxy-server-nameserver-policy.+.node.example[0]" {
			found = true
			if candidate.Host != "9.9.9.9" || candidate.Port != 853 ||
				candidate.Transport != "tls" || candidate.Purpose != "dns-upstream-routed" ||
				candidate.DirectAllowlist {
				t.Errorf("proxy node DNS policy must be inventoried as routed-only: %+v", candidate)
			}
		}
	}
	if !found {
		t.Fatalf("proxy-server-nameserver-policy endpoint missing from inventory: %+v", got)
	}
}

func TestExtractMihomoEgressRejectsMalformedProxyServerNameserverPolicy(t *testing.T) {
	config := "dns:\n  proxy-server-nameserver-policy: []\n"
	if _, err := ExtractMihomoEgressCandidates(config); err == nil {
		t.Fatal("expected malformed proxy-server-nameserver-policy to fail closed")
	}
}


func TestExtractMihomoEgressInventoriesSystemResolverFallbackWithoutAllowlisting(t *testing.T) {
	got, err := ExtractMihomoEgressCandidates("dns:\n  enable: false\n")
	if err != nil {
		t.Fatalf("valid disabled-DNS mode should remain representable: %v", err)
	}
	if len(got) != 1 || got[0].Purpose != "dns-system-resolver" ||
		got[0].Transport != "system" || got[0].Host != "" ||
		got[0].Port != 0 || got[0].DirectAllowlist {
		t.Fatalf("system resolver must be explicit inventory-only, never an allowlist endpoint: %+v", got)
	}
	if _, err := ExtractMihomoEgressCandidates("dns:\n  enable: \"false\"\n"); err == nil {
		t.Fatal("dns.enable with a non-boolean value must fail closed")
	}
	if _, err := ExtractMihomoEgressCandidates("dns:\n  enable: true\n  nameserver:\n    - https://1.1.1.1/dns-query\n"); err != nil {
		t.Fatalf("enabled DNS module with explicit upstream should be inventoried: %v", err)
	}
}

func TestExtractMihomoEgressInventoriesAllDNSResolverPolicyPaths(t *testing.T) {
	config := `dns:
  fallback:
    - https://fallback.example.net/dns-query
  nameserver-policy:
    "+.cn":
      - https://policy.example.net/dns-query
  proxy-server-nameserver-policy:
    "+.node.example":
      - tls://9.9.9.9
`
	got, err := ExtractMihomoEgressCandidates(config)
	if err != nil {
		t.Fatalf("extract DNS resolver policy paths: %v", err)
	}
	want := map[string]struct {
		host      string
		port      int
		transport string
		purpose   string
	}{
		"dns.fallback[0]": {
			host: "fallback.example.net", port: 443, transport: "https", purpose: "dns-upstream-routed",
		},
		"dns.nameserver-policy.+.cn[0]": {
			host: "policy.example.net", port: 443, transport: "https", purpose: "dns-upstream-routed",
		},
		"dns.proxy-server-nameserver-policy.+.node.example[0]": {
			host: "9.9.9.9", port: 853, transport: "tls", purpose: "dns-upstream-routed",
		},
	}
	for _, candidate := range got {
		expected, ok := want[candidate.Source]
		if !ok {
			continue
		}
		if candidate.Host != expected.host || candidate.Port != expected.port ||
			candidate.Transport != expected.transport || candidate.Purpose != expected.purpose ||
			candidate.DirectAllowlist {
			t.Errorf("unexpected DNS policy candidate for %s: %+v", candidate.Source, candidate)
		}
		delete(want, candidate.Source)
	}
	for source := range want {
		t.Errorf("DNS resolver path %s missing from egress inventory", source)
	}
}

func TestExtractMihomoEgressRejectsSystemResolverInEveryRoutedDNSPath(t *testing.T) {
	configs := map[string]string{
		"fallback": `dns:
  fallback:
    - system
`,
		"nameserver-policy": `dns:
  nameserver-policy:
    "+.example":
      - system
`,
		"proxy-server-nameserver-policy": `dns:
  proxy-server-nameserver-policy:
    "+.node.example":
      - SYSTEM
`,
	}
	for name, config := range configs {
		t.Run(name, func(t *testing.T) {
			if _, err := ExtractMihomoEgressCandidates(config); err == nil {
				t.Fatalf("%s must reject an OS resolver alias without an exact routed endpoint", name)
			}
		})
	}
}

