package main

import (
	"os"
	"strings"
	"testing"
)

func TestSmartDNSImageDefaultConfigFailsClosed(t *testing.T) {
	data, err := os.ReadFile("smartdns/default-config-smartdns.yaml")
	if err != nil {
		t.Fatalf("read SmartDNS image default config: %v", err)
	}
	config := string(data)
	if !strings.Contains(config, "allow-lan: false") { t.Fatal("default config must not expose unauthenticated proxy to LAN") }
	if !strings.Contains(config, "  - DOMAIN,bind.v2net.cc,DIRECT") {
		t.Fatal("controller domain direct rule is missing")
	}
	for _, required := range []string{
		"AND,((PROCESS-NAME,smartdns),(NETWORK,udp),(DST-PORT,53)),REJECT",
		"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,53)),REJECT",
	} {
		if !strings.Contains(config, required) { t.Errorf("SmartDNS bootstrap must fail closed before proxy binding: missing %q", required) }
	}
	for _, required := range []string{
		"IP-CIDR,223.5.5.5/32,DIRECT,no-resolve",
		"IP-CIDR,223.6.6.6/32,DIRECT,no-resolve",
		"IP-CIDR,1.12.12.12/32,DIRECT,no-resolve",
		"IP-CIDR,120.53.53.53/32,DIRECT,no-resolve",
		"IP-CIDR6,2400:3200::1/128,DIRECT,no-resolve",
		"IP-CIDR6,2400:3200:baba::1/128,DIRECT,no-resolve",
	} {
		if !strings.Contains(config, required) { t.Errorf("SmartDNS image default missing exact domestic DoT route %q", required) }
	}
	if strings.Contains(config, "DOMAIN-SUFFIX,v2net.cc,DIRECT") {
		t.Fatal("default config must not allow the whole controller parent domain to bypass the proxy")
	}
	if !strings.Contains(config, "  - MATCH,REJECT") {
		t.Fatal("unmatched traffic must be rejected by the default rule")
	}
	if strings.Contains(config, "MATCH,DIRECT") {
		t.Fatal("default config must not send unmatched traffic direct")
	}
}

func TestCombinedSmartDNSDefaultConfigEnablesAndValidatesIPv6(t *testing.T) {
	data, err := os.ReadFile("smartdns/smartdns.conf")
	if err != nil {
		t.Fatalf("read combined SmartDNS config: %v", err)
	}
	if err := validateSmartDNSConfig(data); err != nil {
		t.Fatalf("combined SmartDNS default config rejected: %v", err)
	}
	for _, directive := range []string{
		"dualstack-ip-selection no",
		"dualstack-ip-selection-threshold 10",
		"dualstack-ip-allow-force-AAAA yes",
	} {
		if !strings.Contains(string(data), directive) {
			t.Errorf("combined SmartDNS config missing %q", directive)
		}
	}
}


func TestDefaultConfigFlavorsHaveExplicitDNSContracts(t *testing.T) {
	standalone, err := os.ReadFile("default-config-no-smartdns.yaml")
	if err != nil { t.Fatalf("read no-SmartDNS default: %v", err) }
	legacyAlias, err := os.ReadFile("default-config.yaml")
	if err != nil { t.Fatalf("read default config alias: %v", err) }
	if string(standalone) != string(legacyAlias) {
		t.Fatal("default-config.yaml and default-config-no-smartdns.yaml drifted; maintain one canonical no-SmartDNS seed")
	}
	for _, required := range []string{
		"respect-rules: true",
		"https://dns.cloudflare.com/dns-query",
		"https://dns.google/dns-query",
		"tls://223.5.5.5",
		"tls://223.6.6.6",
		"MATCH,REJECT",
	} {
		if !strings.Contains(string(standalone), required) {
			t.Errorf("no-SmartDNS default missing required DNS contract %q", required)
		}
	}
	if strings.Contains(string(standalone), "127.0.0.1:6053") || strings.Contains(string(standalone), "MATCH,DIRECT") {
		t.Fatal("no-SmartDNS default must not reference SmartDNS listeners or use a DIRECT catch-all")
	}

	smartDNS, err := os.ReadFile("smartdns/default-config-smartdns.yaml")
	if err != nil { t.Fatalf("read SmartDNS default: %v", err) }
	for _, required := range []string{"respect-rules: true", "127.0.0.1:6053", "127.0.0.1:6054", "MATCH,REJECT"} {
		if !strings.Contains(string(smartDNS), required) {
			t.Errorf("SmartDNS default missing required contract %q", required)
		}
	}
}


func TestHostnameDoHWithPinnedHostIPsDoesNotRequireBootstrapDNS(t *testing.T) {
	data, err := os.ReadFile("smartdns/smartdns.conf")
	if err != nil {
		t.Fatalf("read combined SmartDNS config: %v", err)
	}
	config := string(data)
	for _, line := range []string{
		"proxy-server socks5://127.0.0.1:7890 -name mihomo-bootstrap\\n",
		"server 223.5.5.5 -group bootstrap-dns -exclude-default-group -proxy mihomo-bootstrap\\n",
		"nameserver /cloudflare-dns.com/bootstrap-dns\\n",
		"nameserver /dns.google/bootstrap-dns\\n",
	} {
		if !strings.Contains(config, line) {
			t.Fatalf("expected bootstrap line missing: %q", line)
		}
		config = strings.Replace(config, line, "", 1)
	}
	config = strings.Replace(config,
		"server-https https://cloudflare-dns.com/dns-query -group default",
		"server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -group default", 1)
	config = strings.Replace(config,
		"server-https https://dns.google/dns-query -group default",
		"server-https https://dns.google/dns-query -host-ip 8.8.8.8 -group default", 1)
	if err := validateSmartDNSConfig([]byte(config)); err != nil {
		t.Fatalf("pinned hostname DoH without a DNS bootstrap resolver rejected: %v", err)
	}
	if err := validateSmartDNSUpstreamEndpoint("server-https", "https://cloudflare-dns.com/dns-query", []string{
		"-host-ip", "not-an-ip", "-host-name", "cloudflare-dns.com", "-tls-host-verify", "cloudflare-dns.com",
	}); err == nil {
		t.Fatal("invalid DoH host-ip was accepted")
	}
}
