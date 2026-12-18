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
