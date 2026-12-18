package main

import (
	"strings"
	"testing"
)

func TestParseSmartDNSPerClientDoTUpstreamsKeepsClientAndFamilyBindings(t *testing.T) {
	config := []byte(`proxy-server socks5://127.0.0.1:19081 -name s5m-smartdns-ipv4-19081
proxy-server socks5://127.0.0.1:26000 -name s5m-smartdns-ipv6-26000
server-tls 1.1.1.1:853 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group s5m-smartdns-group-19081-26000 -proxy s5m-smartdns-ipv4-19081 -exclude-default-group
server-tls [2606:4700:4700::1111]:853 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group s5m-smartdns-group-19081-26000 -proxy s5m-smartdns-ipv6-26000 -exclude-default-group
`)
	got, err := parseSmartDNSPerClientDoTUpstreams(config)
	if err != nil { t.Fatal(err) }
	if len(got) != 2 { t.Fatalf("upstream count = %d, want 2", len(got)) }
	if got[0].Family != "ipv4" || got[0].Listener != "s5m-smartdns-ipv4-19081" || got[0].Endpoint != "1.1.1.1:853" { t.Fatalf("unexpected IPv4 binding: %#v", got[0]) }
	if got[1].Family != "ipv6" || got[1].Listener != "s5m-smartdns-ipv6-26000" || got[1].Endpoint != "[2606:4700:4700::1111]:853" { t.Fatalf("unexpected IPv6 binding: %#v", got[1]) }
}

func TestParseSmartDNSPerClientDoTUpstreamsRejectsCrossFamilyAndUnknownListener(t *testing.T) {
	base := `proxy-server socks5://127.0.0.1:19081 -name s5m-smartdns-ipv4-19081
proxy-server socks5://127.0.0.1:26000 -name s5m-smartdns-ipv6-26000
server-tls 1.1.1.1:853 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group group-a -proxy %s -exclude-default-group
`
	for _, proxy := range []string{"s5m-smartdns-ipv6-26000", "unknown-listener"} {
		_, err := parseSmartDNSPerClientDoTUpstreams([]byte(strings.ReplaceAll(base, "%s", proxy)))
		if err == nil { t.Fatalf("expected %s to be rejected", proxy) }
	}
}

func TestParseSmartDNSPerClientDoTUpstreamsIgnoresSharedModeUpstreams(t *testing.T) {
	config := []byte("server-tls 1.1.1.1:853 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group china-dot -exclude-default-group\n")
	if _, err := parseSmartDNSPerClientDoTUpstreams(config); err == nil { t.Fatal("shared-only config must not be interpreted as per-client") }
}

func TestPerClientDoTHealthRequiresBothFamiliesPerClientGroup(t *testing.T) {
	config := []byte(`proxy-server socks5://127.0.0.1:19081 -name s5m-smartdns-ipv4-19081
proxy-server socks5://127.0.0.1:26000 -name s5m-smartdns-ipv6-26000
server-tls 1.1.1.1:853 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group group-a -proxy s5m-smartdns-ipv4-19081 -exclude-default-group
server-tls [2606:4700:4700::1111]:853 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group group-a -proxy s5m-smartdns-ipv6-26000 -exclude-default-group
`)
	v4 := smartDNSPerClientDoTHealth{ClientGroup:"group-a",Family:"ipv4",Listener:"s5m-smartdns-ipv4-19081",Endpoint:"1.1.1.1:853",Healthy:true}
	v6 := smartDNSPerClientDoTHealth{ClientGroup:"group-a",Family:"ipv6",Listener:"s5m-smartdns-ipv6-26000",Endpoint:"[2606:4700:4700::1111]:853",Healthy:true}
	if !smartDNSPerClientDoTHealthReady(config, []smartDNSPerClientDoTHealth{v4,v6}) { t.Fatal("both healthy families should pass") }
	if smartDNSPerClientDoTHealthReady(config, []smartDNSPerClientDoTHealth{v4}) { t.Fatal("IPv6 failure must not be hidden by healthy IPv4") }
	if smartDNSPerClientDoTHealthReady(config, []smartDNSPerClientDoTHealth{v6}) { t.Fatal("IPv4 failure must not be hidden by healthy IPv6") }
}

func TestPerClientDoTHealthDoesNotLetAnotherClientMaskFailure(t *testing.T) {
	config := []byte(`proxy-server socks5://127.0.0.1:19081 -name s5m-smartdns-ipv4-19081
proxy-server socks5://127.0.0.1:26000 -name s5m-smartdns-ipv6-26000
proxy-server socks5://127.0.0.1:19082 -name s5m-smartdns-ipv4-19082
proxy-server socks5://127.0.0.1:26001 -name s5m-smartdns-ipv6-26001
server-tls 1.1.1.1:853 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group group-a -proxy s5m-smartdns-ipv4-19081 -exclude-default-group
server-tls [2606:4700:4700::1111]:853 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group group-a -proxy s5m-smartdns-ipv6-26000 -exclude-default-group
server-tls 8.8.8.8:853 -host-name dns.google -tls-host-verify dns.google -group group-b -proxy s5m-smartdns-ipv4-19082 -exclude-default-group
server-tls [2001:4860:4860::8888]:853 -host-name dns.google -tls-host-verify dns.google -group group-b -proxy s5m-smartdns-ipv6-26001 -exclude-default-group
`)
	health := []smartDNSPerClientDoTHealth{
		{ClientGroup:"group-a",Family:"ipv4",Healthy:true},
		{ClientGroup:"group-a",Family:"ipv6",Healthy:true},
		{ClientGroup:"group-b",Family:"ipv4",Healthy:false},
		{ClientGroup:"group-b",Family:"ipv6",Healthy:true},
	}
	if smartDNSPerClientDoTHealthReady(config, health) { t.Fatal("healthy client A must not mask client B IPv4 failure") }
	health[2].Healthy = true
	if !smartDNSPerClientDoTHealthReady(config, health) { t.Fatal("all client/family tuples should pass when each family has a healthy endpoint") }
}
