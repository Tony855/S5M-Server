package main

import (
	"fmt"
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func validPerClientIngressFixture() ([]byte, smartDNSPerClientIngressContract) {
	group := "s5m-smartdns-group-16000-26000"
	config := strings.Join([]string{
		"bind 127.0.0.1:6053",
		"bind-tcp 127.0.0.1:6053",
		"bind 127.0.0.1:6054 -group china-dot",
		"bind-tcp 127.0.0.1:6054 -group china-dot",
		"server-https https://dns.alidns.com/dns-query -host-ip 223.5.5.5 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot -exclude-default-group",
		"bind 172.31.0.10:6055",
		"bind-tcp 172.31.0.10:6055",
		"proxy-server socks5://127.0.0.1:16000 -name s5m-smartdns-ipv4-16000",
		"proxy-server socks5://127.0.0.1:26000 -name s5m-smartdns-ipv6-26000",
		"server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group "+group+" -proxy s5m-smartdns-ipv4-16000 -exclude-default-group",
		"server-https https://dns.google/dns-query -host-ip 8.8.8.8 -host-name dns.google -tls-host-verify dns.google -group "+group+" -proxy s5m-smartdns-ipv4-16000 -exclude-default-group",
		"server-https https://cloudflare-dns.com/dns-query -host-ip 2606:4700:4700::1111 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group "+group+" -proxy s5m-smartdns-ipv6-26000 -exclude-default-group",
		"server-https https://dns.google/dns-query -host-ip 2001:4860:4860::8888 -host-name dns.google -tls-host-verify dns.google -group "+group+" -proxy s5m-smartdns-ipv6-26000 -exclude-default-group",
		"group-begin "+group,
		"group-match -client-ip 192.168.50.10/32",
		"group-end",
		"cache-size 0",
		"",
	}, "\n")
	contract := smartDNSPerClientIngressContract{
		Version: smartDNSPerClientIngressContractVersion, MappingVersion: smartDNSPerClientMappingContractVersion,
		Ready: true, IPv4Address: "172.31.0.10", ClientCIDRs: []string{"192.168.50.10/32"},
		Mappings: []smartDNSPerClientIngressMapping{
			{ClientCIDR: "192.168.50.10/32", Family: "ipv4", GroupName: group, ProxyName: "node-v4-egress",
				ListenerName: "s5m-smartdns-ipv4-16000", ListenerAddress: "127.0.0.1", ListenerPort: 16000},
			{ClientCIDR: "192.168.50.10/32", Family: "ipv6", GroupName: group, ProxyName: "node-v6-egress",
				ListenerName: "s5m-smartdns-ipv6-26000", ListenerAddress: "127.0.0.1", ListenerPort: 26000},
		},
	}
	return []byte(config), contract
}

func TestValidateSmartDNSConfigWithIngressAcceptsExactAttestedPlan(t *testing.T) {
	config, contract := validPerClientIngressFixture()
	if err := validateSmartDNSConfigWithIngress(config, contract); err != nil {
		t.Fatalf("valid contract-bound config rejected: %v", err)
	}
}

func TestValidateSmartDNSConfigWithIngressRequiresReadyVersionedContract(t *testing.T) {
	config, contract := validPerClientIngressFixture()
	contract.Ready = false
	if err := validateSmartDNSConfigWithIngress(config, contract); err == nil {
		t.Fatal("unready ingress contract accepted")
	}
	contract.Ready = true
	contract.Version++
	if err := validateSmartDNSConfigWithIngress(config, contract); err == nil {
		t.Fatal("unsupported ingress contract version accepted")
	}
}

func TestValidateSmartDNSConfigWithIngressRejectsPublicOrUnattestedBinds(t *testing.T) {
	config, contract := validPerClientIngressFixture()
	for _, bind := range []string{"bind 0.0.0.0:6055", "bind [::]:6055", "bind 172.31.0.11:6055"} {
		t.Run(strings.ReplaceAll(bind, ":", "_"), func(t *testing.T) {
			changed := strings.Replace(string(config), "bind 172.31.0.10:6055", bind, 1)
			if err := validateSmartDNSConfigWithIngress([]byte(changed), contract); err == nil {
				t.Fatalf("unsafe bind accepted: %s", bind)
			}
		})
	}
}

func TestValidateSmartDNSConfigWithIngressRejectsCIDRAndProxyMismatches(t *testing.T) {
	config, contract := validPerClientIngressFixture()
	tests := []struct {
		name string
		config string
		contract smartDNSPerClientIngressContract
	}{
		{name: "unmapped CIDR", config: strings.Replace(string(config), "192.168.50.10/32", "192.168.50.11/32", 1), contract: contract},
		{name: "extra firewall CIDR", config: string(config), contract: smartDNSPerClientIngressContract{Version: 1, Ready: true, IPv4Address: "172.31.0.10", ClientCIDRs: []string{"192.168.50.10/32", "192.168.50.11/32"}}},
		{name: "wrong proxy endpoint", config: strings.Replace(string(config), "socks5://127.0.0.1:16000", "socks5://0.0.0.0:16000", 1), contract: contract},
		{name: "wrong proxy mapping", config: strings.Replace(string(config), "-proxy s5m-smartdns-ipv4-16000", "-proxy s5m-smartdns-ipv6-26000", 1), contract: contract},
		{name: "missing default-group exclusion", config: strings.Replace(string(config), " -exclude-default-group", "", 1), contract: contract},
		{name: "unmapped upstream", config: strings.Replace(string(config), "-group s5m-smartdns-group-16000-26000", "-group default", 1), contract: contract},
		{name: "missing TCP ingress", config: strings.Replace(string(config), "bind-tcp 172.31.0.10:6055\n", "", 1), contract: contract},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := validateSmartDNSConfigWithIngress([]byte(tt.config), tt.contract); err == nil {
				t.Fatal("invalid per-client configuration accepted")
			}
		})
	}
}

func TestValidateSmartDNSConfigWithIngressRequiresExactNonOverlappingCIDRs(t *testing.T) {
	config, contract := validPerClientIngressFixture()
	contract.ClientCIDRs = []string{"192.168.50.0/24"}
	if err := validateSmartDNSConfigWithIngress(config, contract); err == nil {
		t.Fatal("CIDR set that does not exactly match group mapping accepted")
	}
	contract.ClientCIDRs = []string{"192.168.50.10/32", "192.168.50.0/24"}
	if err := validateSmartDNSConfigWithIngress(config, contract); err == nil {
		t.Fatal("overlapping CIDRs in readiness contract accepted")
	}
}

func TestValidateSmartDNSConfigWithIngressRejectsDuplicateListenersAndReservedCIDRs(t *testing.T) {
	config, contract := validPerClientIngressFixture()
	duplicate := strings.Replace(string(config), "bind 172.31.0.10:6055\n", "bind 172.31.0.10:6055\nbind 172.31.0.10:6055\n", 1)
	if err := validateSmartDNSConfigWithIngress([]byte(duplicate), contract); err == nil {
		t.Fatal("duplicate UDP ingress listener accepted")
	}
	for _, cidr := range []string{"0.0.0.0/0", "::/0", "::ffff:192.0.2.0/120"} {
		contract.ClientCIDRs = []string{cidr}
		contract.IPv4Address = "172.31.0.10"
		contract.IPv6Address = ""
		if err := validateSmartDNSConfigWithIngress(config, contract); err == nil {
			t.Errorf("reserved/default/mapped CIDR accepted: %s", cidr)
		}
	}
}

func TestValidateSmartDNSConfigWithIngressRejectsNonCanonicalGroupMatchCIDR(t *testing.T) {
	config, contract := validPerClientIngressFixture()
	contract.ClientCIDRs = []string{"192.168.50.0/24"}
	contract.Mappings[0].ClientCIDR = "192.168.50.0/24"
	contract.Mappings[1].ClientCIDR = "192.168.50.0/24"
	canonical := bytes.Replace(config, []byte("192.168.50.10/32"), []byte("192.168.50.0/24"), 1)
	if err := validateSmartDNSConfigWithIngress(canonical, contract); err != nil {
		t.Fatalf("canonical group-match CIDR rejected: %v", err)
	}
	nonCanonical := bytes.Replace(canonical, []byte("group-match -client-ip 192.168.50.0/24"), []byte("group-match -client-ip 192.168.50.1/24"), 1)
	if err := validateSmartDNSConfigWithIngress(nonCanonical, contract); err == nil {
		t.Fatal("group-match CIDR with host bits was normalized and accepted")
	}
}

func TestValidateSmartDNSConfigWithIngressRejectsNonCanonicalAndOversizedContracts(t *testing.T) {
	config, contract := validPerClientIngressFixture()
	contract.ClientCIDRs = []string{"192.168.50.1/24"}
	if err := validateSmartDNSConfigWithIngress(config, contract); err == nil {
		t.Fatal("non-canonical client CIDR accepted")
	}
	contract.ClientCIDRs = make([]string, 129)
	for i := range contract.ClientCIDRs { contract.ClientCIDRs[i] = "192.168.50.10/32" }
	if err := validateSmartDNSConfigWithIngress(config, contract); err == nil {
		t.Fatal("oversized client CIDR contract accepted")
	}
	contract = smartDNSPerClientIngressContract{Version: 1, Ready: true, IPv4Address: " 172.31.0.10 ", ClientCIDRs: []string{"192.168.50.10/32"}}
	if err := validateSmartDNSConfigWithIngress(config, contract); err == nil {
		t.Fatal("non-canonical ingress address accepted")
	}
}

func TestValidateSmartDNSConfigWithIngressRejectsMappedAndNonRoutableAddresses(t *testing.T) {
	addresses := map[string]bool{}
	if err := addValidatedIngressAddress(addresses, "::ffff:172.31.0.10", false); err == nil {
		t.Fatal("IPv4-mapped IPv6 ingress address accepted")
	}
	config, _ := validPerClientIngressFixture()
	for _, cidr := range []string{"127.0.0.0/8", "169.254.0.0/16", "fe80::/64", "::1/128"} {
		_, invalid := validPerClientIngressFixture()
		invalid.ClientCIDRs = []string{cidr}
		if err := validateSmartDNSConfigWithIngress(config, invalid); err == nil {
			t.Errorf("non-routable client CIDR accepted: %s", cidr)
		}
	}
}


func TestHasPerClientSmartDNSDirectives(t *testing.T) {
	tests := []struct {
		name string
		config string
		want bool
	}{
		{name: "shared loopback", config: "bind 127.0.0.1:6053\nbind-tcp 127.0.0.1:6053\nserver-tls 1.1.1.1:853", want: false},
		{name: "shared bootstrap proxy", config: "proxy-server socks5://127.0.0.1:7890 -name mihomo-bootstrap\nserver 223.5.5.5 -group bootstrap-dns -exclude-default-group -proxy mihomo-bootstrap", want: false},
		{name: "dedicated ingress listener", config: "bind 172.31.0.10:6055", want: true},
		{name: "proxy declaration", config: "proxy-server socks5://127.0.0.1:16000 -name s5m-smartdns-ipv4-16000", want: true},
		{name: "client match group", config: "group-match -client-ip 192.168.50.0/24", want: true},
		{name: "managed per-client upstream without proxy declaration", config: "server-tls 1.1.1.1:853 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group s5m-smartdns-group-16000-26000 -proxy s5m-smartdns-ipv4-16000", want: true},
		{name: "comments ignored", config: "# proxy-server\n; group-match\nbind 127.0.0.1:6053", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := hasPerClientSmartDNSDirectives([]byte(tt.config)); got != tt.want {
				t.Fatalf("detector = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestApplyAgentConfigTransactionWithIngressRejectsUnreadyContractBeforeMutation(t *testing.T) {
	config, contract := validPerClientIngressFixture()
	contract.Ready = false
	if err := applyAgentConfigTransactionWithIngress(nil, config, true, "https://master.example", contract); err == nil {
		t.Fatal("transaction accepted an unready ingress contract")
	}
}


func validSmartDNSHostIngressAttestationFixture() smartDNSHostIngressAttestation {
	return smartDNSHostIngressAttestation{
		Version: 1, UpdatedAt: time.Now().Unix(), Interface: "eth1",
		IPv4Address: "172.31.0.10", ClientCIDRs: []string{"192.168.50.10/32"},
		SourceIPPreserved: true, FirewallReady: true, FirewallPersistent: true,
		UDPReady: true, TCPReady: true,
	}
}

func TestValidateSmartDNSHostIngressContractRequiresFreshLocalPhysicalProof(t *testing.T) {
	_, contract := validPerClientIngressFixture()
	attestation := validSmartDNSHostIngressAttestationFixture()
	if err := validateSmartDNSHostIngressContract(contract, attestation); err != nil {
		t.Fatalf("fresh matching host attestation rejected: %v", err)
	}

	tests := []struct {
		name string
		mutate func(*smartDNSHostIngressAttestation)
	}{
		{name: "source IP preservation missing", mutate: func(a *smartDNSHostIngressAttestation) { a.SourceIPPreserved = false }},
		{name: "firewall missing", mutate: func(a *smartDNSHostIngressAttestation) { a.FirewallReady = false }},
		{name: "firewall persistence missing", mutate: func(a *smartDNSHostIngressAttestation) { a.FirewallPersistent = false }},
		{name: "UDP ingress missing", mutate: func(a *smartDNSHostIngressAttestation) { a.UDPReady = false }},
		{name: "TCP ingress missing", mutate: func(a *smartDNSHostIngressAttestation) { a.TCPReady = false }},
		{name: "stale host proof", mutate: func(a *smartDNSHostIngressAttestation) { a.UpdatedAt = time.Now().Add(-2 * time.Minute).Unix() }},
		{name: "different ingress address", mutate: func(a *smartDNSHostIngressAttestation) { a.IPv4Address = "172.31.0.11" }},
		{name: "different source CIDR", mutate: func(a *smartDNSHostIngressAttestation) { a.ClientCIDRs = []string{"192.168.51.10/32"} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			changed := validSmartDNSHostIngressAttestationFixture()
			tt.mutate(&changed)
			if err := validateSmartDNSHostIngressContract(contract, changed); err == nil {
				t.Fatal("Master Ready contract bypassed missing, stale, or mismatched local host proof")
			}
		})
	}
}

func TestValidateSmartDNSHostIngressObservationRequiresActualIngressAddress(t *testing.T) {
	attestation := validSmartDNSHostIngressAttestationFixture()
	observation := smartDNSIngressObservation{
		AddressInterfaces: map[string]string{"172.31.0.10": "eth1"},
	}
	if err := validateSmartDNSHostIngressObservation(attestation, observation); err != nil {
		t.Fatalf("observed ingress address rejected: %v", err)
	}
	observation.AddressInterfaces = map[string]string{"172.31.0.11": "eth1"}
	if err := validateSmartDNSHostIngressObservation(attestation, observation); err == nil {
		t.Fatal("contract accepted an ingress IP absent from active Agent interfaces")
	}
}

func TestSmartDNSServiceStartupGuardRequiresFreshProofForPerClientConfig(t *testing.T) {
	config, _ := validPerClientIngressFixture()
	attestation := validSmartDNSHostIngressAttestationFixture()
	observation := smartDNSIngressObservation{
		AddressInterfaces: map[string]string{"172.31.0.10": "eth1"},
	}
	if err := validateSmartDNSIngressBeforeServiceStartWithState(config, attestation, observation); err != nil {
		t.Fatalf("fresh attested per-client config rejected before service start: %v", err)
	}

	stale := attestation
	stale.FirewallPersistent = false
	if err := validateSmartDNSIngressBeforeServiceStartWithState(config, stale, observation); err == nil {
		t.Fatal("per-client SmartDNS service start accepted without persistent host firewall proof")
	}

	missingAddress := smartDNSIngressObservation{AddressInterfaces: map[string]string{"172.31.0.11": "eth1"}}
	if err := validateSmartDNSIngressBeforeServiceStartWithState(config, attestation, missingAddress); err == nil {
		t.Fatal("per-client SmartDNS service start accepted without the attested ingress IP on an active interface")
	}

	sharedConfig := []byte("bind 127.0.0.1:6053\nbind-tcp 127.0.0.1:6053\n")
	if err := validateSmartDNSIngressBeforeServiceStartWithState(sharedConfig, smartDNSHostIngressAttestation{}, smartDNSIngressObservation{}); err != nil {
		t.Fatalf("shared-mode SmartDNS should not depend on per-client host ingress proof: %v", err)
	}
}

func TestSmartDNSIngressContractJSONSchema(t *testing.T) {
	want := smartDNSPerClientIngressContract{
		Version: 1, Ready: true, IPv4Address: "172.31.0.10",
		ClientCIDRs: []string{"192.168.50.0/24"},
	}
	data, err := json.Marshal(want)
	if err != nil { t.Fatal(err) }
	var got map[string]any
	if err := json.Unmarshal(data, &got); err != nil { t.Fatal(err) }
	for _, key := range []string{"version", "ready", "ipv4_address", "client_cidrs", "mappings"} {
		if _, ok := got[key]; !ok { t.Fatalf("contract JSON missing stable field %q: %s", key, data) }
	}
	var roundTrip smartDNSPerClientIngressContract
	if err := json.Unmarshal(data, &roundTrip); err != nil { t.Fatal(err) }
	if roundTrip.Version != want.Version || roundTrip.IPv4Address != want.IPv4Address || len(roundTrip.ClientCIDRs) != 1 || roundTrip.ClientCIDRs[0] != want.ClientCIDRs[0] {
		t.Fatalf("contract JSON round trip mismatch: %#v", roundTrip)
	}
}

func TestValidateSmartDNSConfigWithIngressRejectsUnscopedDoHAndLegacyPerClientDoT(t *testing.T) {
	config, contract := validPerClientIngressFixture()
	withUnscopedDoH := string(config) + "\nserver-https https://1.1.1.1/dns-query -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com\n"
	if err := validateSmartDNSConfigWithIngress([]byte(withUnscopedDoH), contract); err == nil {
		t.Fatal("ungrouped DoH upstream accepted in per-client mode")
	}
	legacyDoT := strings.Replace(string(config),
		"server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1",
		"server-tls 1.1.1.1:853", 1)
	if err := validateSmartDNSConfigWithIngress([]byte(legacyDoT), contract); err == nil {
		t.Fatal("legacy per-client DoT upstream must be rejected")
	}
	withUnknownOption := strings.Replace(string(config),
		"-proxy s5m-smartdns-ipv4-16000 -exclude-default-group",
		"-proxy s5m-smartdns-ipv4-16000 -exclude-default-group -bootstrap-dns 1.1.1.1", 1)
	if err := validateSmartDNSConfigWithIngress([]byte(withUnknownOption), contract); err == nil {
		t.Fatal("unknown per-client DoH option accepted")
	}
}

func TestValidateSmartDNSConfigWithIngressRejectsCIDRContainingIngressAddress(t *testing.T) {
	config, contract := validPerClientIngressFixture()
	configText := strings.Replace(string(config), "192.168.50.10/32", "172.31.0.0/24", 1)
	contract.ClientCIDRs = []string{"172.31.0.0/24"}
	if err := validateSmartDNSConfigWithIngress([]byte(configText), contract); err == nil {
		t.Fatal("client source CIDR containing the ingress address was accepted")
	}
}

func TestValidateSmartDNSConfigWithIngressRequiresExactContractListenerMapping(t *testing.T) {
	config, contract := validPerClientIngressFixture()
	tests := []struct {
		name string
		mutate func(*smartDNSPerClientIngressContract)
	}{
		{name: "missing mapping", mutate: func(c *smartDNSPerClientIngressContract) { c.Mappings = nil }},
		{name: "wrong CIDR", mutate: func(c *smartDNSPerClientIngressContract) { c.Mappings[0].ClientCIDR = "192.168.50.11/32" }},
		{name: "wrong port", mutate: func(c *smartDNSPerClientIngressContract) { c.Mappings[0].ListenerPort = 16001 }},
		{name: "SmartDNS service port 6053", mutate: func(c *smartDNSPerClientIngressContract) { c.Mappings[0].ListenerPort = 6053; c.Mappings[0].ListenerName = "s5m-smartdns-6053" }},
		{name: "SmartDNS service port 6054", mutate: func(c *smartDNSPerClientIngressContract) { c.Mappings[0].ListenerPort = 6054; c.Mappings[0].ListenerName = "s5m-smartdns-6054" }},
		{name: "non-loopback listener", mutate: func(c *smartDNSPerClientIngressContract) { c.Mappings[0].ListenerAddress = "0.0.0.0" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			changed := contract
			changed.Mappings = append([]smartDNSPerClientIngressMapping(nil), contract.Mappings...)
			tt.mutate(&changed)
			if err := validateSmartDNSConfigWithContractBoundIngress(config, changed); err == nil {
				t.Fatal("configuration accepted without an exact contract-bound listener mapping")
			}
		})
	}
}

func TestValidateSmartDNSPerClientMihomoBindings(t *testing.T) {
	_, contract := validPerClientIngressFixture()
	valid := []byte("proxies:\n  - name: node-v4-egress\n    type: socks5\n    server: 192.0.2.10\n    port: 1080\n  - name: node-v6-egress\n    type: socks5\n    server: 2001:db8::10\n    port: 1080\nlisteners:\n  - name: s5m-smartdns-ipv4-16000\n    type: socks\n    listen: 127.0.0.1\n    port: 16000\n    udp: true\n    proxy: node-v4-egress\n  - name: s5m-smartdns-ipv6-26000\n    type: socks\n    listen: 127.0.0.1\n    port: 26000\n    udp: true\n    proxy: node-v6-egress\n")
	if err := validateSmartDNSPerClientMihomoBindings(valid, contract); err != nil {
		t.Fatalf("valid contract-bound Mihomo listener rejected: %v", err)
	}
	tests := []struct {
		name string
		yaml string
	}{
		{name: "missing listener", yaml: "proxies:\n  - name: node-a-egress\n"},
		{name: "wildcard listener", yaml: strings.ReplaceAll(string(valid), "listen: 127.0.0.1", "listen: 0.0.0.0")},
		{name: "wrong port", yaml: strings.ReplaceAll(string(valid), "port: 16000", "port: 16001")},
		{name: "wrong outbound", yaml: strings.ReplaceAll(string(valid), "proxy: node-v4-egress", "proxy: other-egress")},
		{name: "UDP disabled", yaml: strings.ReplaceAll(string(valid), "udp: true", "udp: false")},
		{name: "unexpected reserved listener", yaml: string(valid) + "  - name: s5m-smartdns-16001\n    type: socks\n    listen: 127.0.0.1\n    port: 16001\n    udp: true\n    proxy: node-a-egress\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := validateSmartDNSPerClientMihomoBindings([]byte(tt.yaml), contract); err == nil {
				t.Fatal("Mihomo listener mismatch accepted")
			}
		})
	}
}

func TestValidateSmartDNSPerClientMihomoBindingsRejectsSmartDNSServicePorts(t *testing.T) {
	_, contract := validPerClientIngressFixture()
	valid := "proxies:\n  - name: node-v4-egress\n    type: socks5\n    server: 192.0.2.10\n    port: 1080\n  - name: node-v6-egress\n    type: socks5\n    server: 2001:db8::10\n    port: 1080\nlisteners:\n  - name: s5m-smartdns-ipv4-16000\n    type: socks\n    listen: 127.0.0.1\n    port: 16000\n    udp: true\n    proxy: node-v4-egress\n  - name: s5m-smartdns-ipv6-26000\n    type: socks\n    listen: 127.0.0.1\n    port: 26000\n    udp: true\n    proxy: node-v6-egress\n"
	for _, tc := range []struct {
		port int
		name string
	}{{6053, "s5m-smartdns-ipv4-6053"}, {6054, "s5m-smartdns-ipv4-6054"}} {
		t.Run(tc.name, func(t *testing.T) {
			changed := contract
			changed.Mappings = append([]smartDNSPerClientIngressMapping(nil), contract.Mappings...)
			changed.Mappings[0].ListenerPort = tc.port
			changed.Mappings[0].ListenerName = tc.name
			yaml := strings.ReplaceAll(valid, "s5m-smartdns-ipv4-16000", tc.name)
			yaml = strings.ReplaceAll(yaml, "port: 16000", fmt.Sprintf("port: %d", tc.port))
			if err := validateSmartDNSPerClientMihomoBindings([]byte(yaml), changed); err == nil {
				t.Fatalf("SmartDNS-owned service port %d accepted for Mihomo SOCKS listener", tc.port)
			}
		})
	}
}
