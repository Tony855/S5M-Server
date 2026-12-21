package main

import (
	"strings"
	"testing"
	"context"
	"bufio"
	"net/http"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"time"
)

func TestParseSmartDNSPerClientDoHUpstreamsKeepsClientAndFamilyBindings(t *testing.T) {
	config := []byte(`proxy-server socks5://127.0.0.1:19081 -name s5m-smartdns-ipv4-19081
proxy-server socks5://127.0.0.1:26000 -name s5m-smartdns-ipv6-26000
server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group s5m-smartdns-group-19081-26000 -proxy s5m-smartdns-ipv4-19081 -exclude-default-group
server-https https://cloudflare-dns.com/dns-query -host-ip 2606:4700:4700::1111 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group s5m-smartdns-group-19081-26000 -proxy s5m-smartdns-ipv6-26000 -exclude-default-group
`)
	got, err := parseSmartDNSPerClientDoHUpstreams(config)
	if err != nil { t.Fatal(err) }
	if len(got) != 2 { t.Fatalf("upstream count = %d, want 2", len(got)) }
	if got[0].Family != "ipv4" || got[0].Listener != "s5m-smartdns-ipv4-19081" || got[0].Endpoint != "1.1.1.1:443" { t.Fatalf("unexpected IPv4 binding: %#v", got[0]) }
	if got[1].Family != "ipv6" || got[1].Listener != "s5m-smartdns-ipv6-26000" || got[1].Endpoint != "[2606:4700:4700::1111]:443" { t.Fatalf("unexpected IPv6 binding: %#v", got[1]) }
}

func TestParseSmartDNSPerClientDoHUpstreamsRejectsCrossFamilyAndUnknownListener(t *testing.T) {
	base := `proxy-server socks5://127.0.0.1:19081 -name s5m-smartdns-ipv4-19081
proxy-server socks5://127.0.0.1:26000 -name s5m-smartdns-ipv6-26000
server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group group-a -proxy %s -exclude-default-group
`
	for _, proxy := range []string{"s5m-smartdns-ipv6-26000", "unknown-listener"} {
		_, err := parseSmartDNSPerClientDoHUpstreams([]byte(strings.ReplaceAll(base, "%s", proxy)))
		if err == nil { t.Fatalf("expected %s to be rejected", proxy) }
	}
}

func TestParseSmartDNSPerClientDoHUpstreamsIgnoresSharedModeUpstreams(t *testing.T) {
	config := []byte("server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group china-dot -exclude-default-group\n")
	if _, err := parseSmartDNSPerClientDoHUpstreams(config); err == nil { t.Fatal("shared-only config must not be interpreted as per-client") }
}

func TestPerClientDoHHealthKeepsHealthyFamilyAvailableDuringSiblingFailure(t *testing.T) {
	config := []byte(`proxy-server socks5://127.0.0.1:19081 -name s5m-smartdns-ipv4-19081
proxy-server socks5://127.0.0.1:26000 -name s5m-smartdns-ipv6-26000
server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group group-a -proxy s5m-smartdns-ipv4-19081 -exclude-default-group
server-https https://cloudflare-dns.com/dns-query -host-ip 2606:4700:4700::1111 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group group-a -proxy s5m-smartdns-ipv6-26000 -exclude-default-group
`)
	v4 := smartDNSPerClientDoHHealth{ClientGroup:"group-a",Family:"ipv4",Listener:"s5m-smartdns-ipv4-19081",Endpoint:"1.1.1.1:443",Healthy:true}
	v6 := smartDNSPerClientDoHHealth{ClientGroup:"group-a",Family:"ipv6",Listener:"s5m-smartdns-ipv6-26000",Endpoint:"[2606:4700:4700::1111]:443",Healthy:false}
	if !smartDNSPerClientDoHHealthReady(config, []smartDNSPerClientDoHHealth{v4,v6}) { t.Fatal("IPv6 outage must not globally disable the healthy IPv4 path") }
	if !smartDNSPerClientDoHFamilyHealthy([]smartDNSPerClientDoHHealth{v4,v6},"group-a","ipv4") { t.Fatal("IPv4 family should remain healthy") }
	if smartDNSPerClientDoHFamilyHealthy([]smartDNSPerClientDoHHealth{v4,v6},"group-a","ipv6") { t.Fatal("IPv6 failure must remain visible") }
	v4.Healthy=false
	if smartDNSPerClientDoHHealthReady(config, []smartDNSPerClientDoHHealth{v4,v6}) { t.Fatal("all failed upstream tuples must fail the resolver health gate") }
}

func TestPerClientDoHHealthIsReportedPerClientWithoutGlobalRestart(t *testing.T) {
	config := []byte(`proxy-server socks5://127.0.0.1:19081 -name s5m-smartdns-ipv4-19081
proxy-server socks5://127.0.0.1:26000 -name s5m-smartdns-ipv6-26000
proxy-server socks5://127.0.0.1:19082 -name s5m-smartdns-ipv4-19082
proxy-server socks5://127.0.0.1:26001 -name s5m-smartdns-ipv6-26001
server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group group-a -proxy s5m-smartdns-ipv4-19081 -exclude-default-group
server-https https://cloudflare-dns.com/dns-query -host-ip 2606:4700:4700::1111 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group group-a -proxy s5m-smartdns-ipv6-26000 -exclude-default-group
server-https https://dns.google/dns-query -host-ip 8.8.8.8 -host-name dns.google -tls-host-verify dns.google -group group-b -proxy s5m-smartdns-ipv4-19082 -exclude-default-group
server-https https://dns.google/dns-query -host-ip 2001:4860:4860::8888 -host-name dns.google -tls-host-verify dns.google -group group-b -proxy s5m-smartdns-ipv6-26001 -exclude-default-group
`)
	health := []smartDNSPerClientDoHHealth{
		{ClientGroup:"group-a",Family:"ipv4",Healthy:true},
		{ClientGroup:"group-a",Family:"ipv6",Healthy:true},
		{ClientGroup:"group-b",Family:"ipv4",Healthy:false},
		{ClientGroup:"group-b",Family:"ipv6",Healthy:false},
	}
	if !smartDNSPerClientDoHHealthReady(config, health) { t.Fatal("one client's outage must not restart the shared SmartDNS daemon for all clients") }
	if !smartDNSPerClientDoHGroupHealthy(health,"group-a") { t.Fatal("client A should remain healthy") }
	if smartDNSPerClientDoHGroupHealthy(health,"group-b") { t.Fatal("client B outage must remain visible and isolated") }
}


func TestProbeSmartDNSPerClientDoHUpstreamThroughSOCKS5TLSAndDNS(t *testing.T) {
	runSmartDNSPerClientDoHProbeFixture(t, true)
}

func TestProbeSmartDNSPerClientDoHUpstreamRejectsUntrustedTLSCertificate(t *testing.T) {
	runSmartDNSPerClientDoHProbeFixture(t, false)
}

func runSmartDNSPerClientDoHProbeFixture(t *testing.T, trustCertificate bool) {
	t.Helper()
	cert := makeSmartDNSProbeCertificate(t)
	tlsListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	defer tlsListener.Close()
	tlsConfig := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	serverErr := make(chan error, 1)
	go func() {
		raw, err := tlsListener.Accept()
		if err != nil { serverErr <- err; return }
		defer raw.Close()
		conn := tls.Server(raw, tlsConfig)
		if err := conn.Handshake(); err != nil { serverErr <- err; return }
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil { serverErr <- err; return }
		if req.Method != http.MethodPost || req.URL.Path != "/dns-query" || req.Header.Get("Content-Type") != "application/dns-message" || req.Header.Get("Accept") != "application/dns-message" {
			serverErr <- fmt.Errorf("unexpected DoH request: %s %s headers=%v", req.Method, req.URL.Path, req.Header); return
		}
		query, err := io.ReadAll(req.Body)
		if err != nil { serverErr <- err; return }
		response := makeSmartDNSProbeAResponse(query)
		_, err = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(response))
		if err == nil { _, err = conn.Write(response) }
		serverErr <- err
	}()

	socksListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	defer socksListener.Close()
	socksErr := make(chan error, 1)
	go func() {
		client, err := socksListener.Accept()
		if err != nil { socksErr <- err; return }
		defer client.Close()
		var greeting [3]byte
		if _, err := io.ReadFull(client, greeting[:]); err != nil { socksErr <- err; return }
		if _, err := client.Write([]byte{5, 0}); err != nil { socksErr <- err; return }
		var header [4]byte
		if _, err := io.ReadFull(client, header[:]); err != nil { socksErr <- err; return }
		var host string
		switch header[3] {
		case 1:
			var addr [4]byte
			if _, err := io.ReadFull(client, addr[:]); err != nil { socksErr <- err; return }
			host = net.IP(addr[:]).String()
		case 4:
			var addr [16]byte
			if _, err := io.ReadFull(client, addr[:]); err != nil { socksErr <- err; return }
			host = net.IP(addr[:]).String()
		default:
			socksErr <- fmt.Errorf("unexpected SOCKS address type %d", header[3]); return
		}
		var portBytes [2]byte
		if _, err := io.ReadFull(client, portBytes[:]); err != nil { socksErr <- err; return }
		target, err := net.Dial("tcp", net.JoinHostPort(host, strings.Split(tlsListener.Addr().String(), ":")[1]))
		if err != nil { _, _ = client.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0}); socksErr <- err; return }
		defer target.Close()
		if _, err := client.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil { socksErr <- err; return }
		done := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(target, client); done <- struct{}{} }()
		go func() { _, _ = io.Copy(client, target); done <- struct{}{} }()
		<-done
		socksErr <- nil
	}()

	_, _, err = net.SplitHostPort(tlsListener.Addr().String())
	if err != nil { t.Fatal(err) }
	upstream := smartDNSPerClientDoHUpstream{
		Group: "client-a", Family: "ipv4", Listener: "client-a-ipv4",
		Endpoint: net.JoinHostPort("127.0.0.1", "443"), ServerName: "doh.test", URLHost: "doh.test", Path: "/dns-query",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil { t.Fatal(err) }
	roots := x509.NewCertPool()
	if trustCertificate {
		roots.AddCert(leaf)
	}
	probeErr := probeSmartDNSPerClientDoHUpstreamWithRootCAs(ctx, socksListener.Addr().String(), upstream, roots)
	if trustCertificate && probeErr != nil {
		t.Fatalf("expected SOCKS5 + verified TLS + HTTP DoH DNS A response to pass: %v", probeErr)
	}
	if !trustCertificate {
		if probeErr == nil {
			t.Fatal("untrusted DoH certificate must be rejected")
		}
		return
	}
	if err := <-serverErr; err != nil { t.Fatalf("fake DoH server: %v", err) }
	if err := <-socksErr; err != nil { t.Fatalf("fake SOCKS5 server: %v", err) }
}

func TestProbeSmartDNSPerClientDoHUpstreamRejectsUnavailableSOCKSListener(t *testing.T) {
	cert := makeSmartDNSProbeCertificate(t)
	cert.Leaf = nil
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	defer listener.Close()
	go func() {
		raw, acceptErr := listener.Accept()
		if acceptErr != nil { return }
		defer raw.Close()
		conn := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		_ = conn.Handshake()
	}()
	upstream := smartDNSPerClientDoHUpstream{
		Family: "ipv4", Endpoint: net.JoinHostPort("127.0.0.1", strings.Split(listener.Addr().String(), ":")[1]),
		ServerName: "wrong.test",
	}
	// The SOCKS endpoint below is deliberately absent: connection failure must
	// be fail-closed and must never fall back to a direct DoH connection.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := probeSmartDNSPerClientDoHUpstream(ctx, "127.0.0.1:1", upstream); err == nil {
		t.Fatal("unavailable SOCKS listener must fail closed")
	}
}

func makeSmartDNSProbeCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil { t.Fatal(err) }
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "doh.test"},
		DNSNames: []string{"doh.test"}, NotBefore: time.Now().Add(-time.Minute),
		NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil { t.Fatal(err) }
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil { t.Fatal(err) }
	cert, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE", Bytes:der}), pem.EncodeToMemory(&pem.Block{Type:"PRIVATE KEY", Bytes:keyDER}))
	if err != nil { t.Fatal(err) }
	return cert
}

func makeSmartDNSProbeAResponse(query []byte) []byte {
	if len(query) < 12 { return nil }
	response := append([]byte(nil), query...)
	binary.BigEndian.PutUint16(response[2:4], 0x8180)
	binary.BigEndian.PutUint16(response[6:8], 1)
	binary.BigEndian.PutUint16(response[8:10], 0)
	binary.BigEndian.PutUint16(response[10:12], 0)
	response = append(response, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 1, 1, 1, 1)
	return response
}


func TestPerClientDoHHealthSnapshotIsolatesClientAndFamilyFailures(t *testing.T) {
	config := []byte(`proxy-server socks5://127.0.0.1:19081 -name s5m-smartdns-ipv4-19081
proxy-server socks5://127.0.0.1:26000 -name s5m-smartdns-ipv6-26000
proxy-server socks5://127.0.0.1:19082 -name s5m-smartdns-ipv4-19082
proxy-server socks5://127.0.0.1:26001 -name s5m-smartdns-ipv6-26001
server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group group-a -proxy s5m-smartdns-ipv4-19081 -exclude-default-group
server-https https://cloudflare-dns.com/dns-query -host-ip 2606:4700:4700::1111 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group group-a -proxy s5m-smartdns-ipv6-26000 -exclude-default-group
server-https https://dns.google/dns-query -host-ip 8.8.8.8 -host-name dns.google -tls-host-verify dns.google -group group-b -proxy s5m-smartdns-ipv4-19082 -exclude-default-group
server-https https://dns.google/dns-query -host-ip 2001:4860:4860::8888 -host-name dns.google -tls-host-verify dns.google -group group-b -proxy s5m-smartdns-ipv6-26001 -exclude-default-group
`)
	probe := func(_ context.Context, _ string, upstream smartDNSPerClientDoHUpstream) error {
		if upstream.Group == "group-a" && upstream.Family == "ipv6" {
			return fmt.Errorf("simulated IPv6 tuple failure")
		}
		if upstream.Group == "group-b" && upstream.Family == "ipv4" {
			return fmt.Errorf("simulated client B IPv4 failure")
		}
		return nil
	}
	health := smartDNSPerClientDoHHealthSnapshotWithProbe(config, probe)
	if len(health) != 4 {
		t.Fatalf("snapshot tuple count = %d, want 4", len(health))
	}
	if !smartDNSPerClientDoHFamilyHealthy(health, "group-a", "ipv4") {
		t.Fatal("client A IPv4 should remain healthy")
	}
	if smartDNSPerClientDoHFamilyHealthy(health, "group-a", "ipv6") {
		t.Fatal("client A IPv6 failure should remain isolated")
	}
	if smartDNSPerClientDoHFamilyHealthy(health, "group-b", "ipv4") {
		t.Fatal("client B IPv4 failure should remain isolated")
	}
	if !smartDNSPerClientDoHFamilyHealthy(health, "group-b", "ipv6") {
		t.Fatal("client B IPv6 should remain healthy")
	}
	if !smartDNSPerClientDoHHealthReady(config, health) {
		t.Fatal("isolated tuple failures must not mark the whole resolver unavailable")
	}
	for _, index := range []int{1, 2} {
		item := health[index]
		if item.Protocol != "SOCKS5+TLS/HTTPS" || item.RecordType != "A" {
			t.Fatalf("tuple diagnostic metadata missing: %#v", item)
		}
		for _, expected := range []string{"target=", "listener=", "protocol=SOCKS5+TLS/HTTPS", "record_type=A", "simulated"} {
			if !strings.Contains(item.Error, expected) {
				t.Errorf("tuple diagnostic %q missing %q", item.Error, expected)
			}
		}
	}
}

func TestPerClientDoHHealthSnapshotAutomaticallyRecoversOnNextProbe(t *testing.T) {
	config := []byte(`proxy-server socks5://127.0.0.1:19081 -name s5m-smartdns-ipv4-19081
server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group group-a -proxy s5m-smartdns-ipv4-19081 -exclude-default-group
`)
	probeCalls := 0
	probe := func(_ context.Context, _ string, _ smartDNSPerClientDoHUpstream) error {
		probeCalls++
		if probeCalls == 1 {
			return fmt.Errorf("simulated transient upstream outage")
		}
		return nil
	}
	first := smartDNSPerClientDoHHealthSnapshotWithProbe(config, probe)
	if smartDNSPerClientDoHHealthReady(config, first) {
		t.Fatal("first failed probe must report the tuple unhealthy")
	}
	second := smartDNSPerClientDoHHealthSnapshotWithProbe(config, probe)
	if !smartDNSPerClientDoHHealthReady(config, second) {
		t.Fatal("a successful subsequent probe must restore readiness")
	}
	if probeCalls != 2 {
		t.Fatalf("probe calls = %d, want 2 fresh probes", probeCalls)
	}
	if !second[0].Healthy || second[0].Error != "" {
		t.Fatalf("recovered tuple retained stale failure: %#v", second[0])
	}
}
