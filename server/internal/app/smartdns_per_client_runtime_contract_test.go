package app

import (
	"fmt"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestPerClientRuntimeBindsEachCIDRToItsExactIPv4AndIPv6DNSOutbounds(t *testing.T) {
	input := `proxies:
  - {name: node-a-v4, type: socks5, server: 192.0.2.10, port: 1080}
  - {name: node-a-v6, type: socks5, server: 2001:db8::10, port: 1080}
  - {name: node-b-v4, type: socks5, server: 192.0.2.11, port: 1080}
  - {name: node-b-v6, type: socks5, server: 2001:db8::11, port: 1080}
rules: [MATCH, REJECT]
`
	cfg := SmartDNSRoutingConfig{
		Mode: SmartDNSProxyModePerClient,
		Clients: []SmartDNSClientRoute{
			{ClientCIDR: "192.168.10.0/24", IPv4ProxyName: "node-a-v4", IPv6ProxyName: "node-a-v6"},
			{ClientCIDR: "192.168.20.0/24", IPv4ProxyName: "node-b-v4", IPv6ProxyName: "node-b-v6"},
		},
	}
	refs := []SmartDNSProxyRef{
		{Name: "node-a-v4", Enabled: true}, {Name: "node-a-v6", Enabled: true},
		{Name: "node-b-v4", Enabled: true}, {Name: "node-b-v6", Enabled: true},
	}
	mihomo, smartdns, mappings, err := buildSmartDNSPerClientRuntimeConfigs(input, cfg, refs)
	if err != nil {
		t.Fatalf("build per-client runtime: %v", err)
	}
	if len(mappings) != 4 {
		t.Fatalf("got %d family mappings, want four", len(mappings))
	}

	var doc struct {
		Listeners []struct {
			Name  string `yaml:"name"`
			Proxy string `yaml:"proxy"`
			Port  int    `yaml:"port"`
		} `yaml:"listeners"`
	}
	if err := yaml.Unmarshal([]byte(mihomo), &doc); err != nil {
		t.Fatalf("decode generated Mihomo listeners: %v", err)
	}

	type expectedClient struct {
		cidr, v4Proxy, v6Proxy string
	}
	clients := []expectedClient{
		{"192.168.10.0/24", "node-a-v4", "node-a-v6"},
		{"192.168.20.0/24", "node-b-v4", "node-b-v6"},
	}
	for _, client := range clients {
		var v4, v6 *SmartDNSClientRuntimeMapping
		for i := range mappings {
			m := &mappings[i]
			if m.ClientCIDR != client.cidr {
				continue
			}
			switch m.Family {
			case "ipv4":
				v4 = m
			case "ipv6":
				v6 = m
			}
		}
		if v4 == nil || v6 == nil {
			t.Fatalf("CIDR %s missing IPv4/IPv6 mapping pair: %#v", client.cidr, mappings)
		}
		if v4.GroupName != v6.GroupName || v4.ProxyName != client.v4Proxy || v6.ProxyName != client.v6Proxy {
			t.Fatalf("CIDR %s family mapping mismatch: v4=%#v v6=%#v", client.cidr, v4, v6)
		}
		for _, mapping := range []*SmartDNSClientRuntimeMapping{v4, v6} {
			found := false
			for _, listener := range doc.Listeners {
				if listener.Name == mapping.ListenerName && listener.Port == mapping.ListenerPort && listener.Proxy == mapping.ProxyName {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("Mihomo listener does not match exact mapping: %#v", mapping)
			}
		}

		groupBlock := fmt.Sprintf("group-begin %s\ngroup-match -client-ip %s\ngroup-end", v4.GroupName, client.cidr)
		if !strings.Contains(smartdns, groupBlock) {
			t.Fatalf("SmartDNS group does not bind exact client CIDR %s:\n%s", client.cidr, smartdns)
		}
		for _, upstream := range []string{
			fmt.Sprintf("server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group %s -proxy %s -exclude-default-group", v4.GroupName, v4.ListenerName),
			fmt.Sprintf("server-https https://dns.google/dns-query -host-ip 8.8.8.8 -host-name dns.google -tls-host-verify dns.google -group %s -proxy %s -exclude-default-group", v4.GroupName, v4.ListenerName),
			fmt.Sprintf("server-https https://cloudflare-dns.com/dns-query -host-ip 2606:4700:4700::1111 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group %s -proxy %s -exclude-default-group", v6.GroupName, v6.ListenerName),
			fmt.Sprintf("server-https https://dns.google/dns-query -host-ip 2001:4860:4860::8888 -host-name dns.google -tls-host-verify dns.google -group %s -proxy %s -exclude-default-group", v6.GroupName, v6.ListenerName),
		} {
			if !strings.Contains(smartdns, upstream) {
				t.Fatalf("SmartDNS upstream is not bound to the matching family listener %q for %s:\n%s", upstream, client.cidr, smartdns)
			}
		}
	}
	if strings.Contains(smartdns, "server 8.8.8.8") || !strings.Contains(smartdns, "No default upstream") {
		t.Fatalf("per-client runtime must not introduce an unscoped default upstream:\n%s", smartdns)
	}
}
