package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// startBootstrapTestDNS emulates an independent platform bootstrap resolver.
// It returns 127.0.0.1 for A queries and valid NODATA for AAAA queries.
func startBootstrapTestDNS(t *testing.T) (string, <-chan string) {
	t.Helper()
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	queries := make(chan string, 8)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buffer := make([]byte, 2048)
		for {
			n, peer, readErr := listener.ReadFrom(buffer)
			if readErr != nil {
				return
			}
			query := append([]byte(nil), buffer[:n]...)
			name, questionEnd, qtype, ok := parseBootstrapTestDNSQuestion(query)
			if !ok {
				continue
			}
			select {
			case queries <- name:
			default:
			}
			response := make([]byte, questionEnd)
			copy(response, query[:questionEnd])
			binary.BigEndian.PutUint16(response[2:4], 0x8180)
			binary.BigEndian.PutUint16(response[6:8], 0)
			binary.BigEndian.PutUint16(response[8:10], 0)
			binary.BigEndian.PutUint16(response[10:12], 0)
			if qtype == 1 {
				binary.BigEndian.PutUint16(response[6:8], 1)
				response = append(response, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1)
			}
			_, _ = listener.WriteTo(response, peer)
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-done
	})
	return listener.LocalAddr().String(), queries
}

func parseBootstrapTestDNSQuestion(message []byte) (string, int, uint16, bool) {
	if len(message) < 17 || binary.BigEndian.Uint16(message[4:6]) != 1 {
		return "", 0, 0, false
	}
	offset := 12
	labels := make([]string, 0, 4)
	for {
		if offset >= len(message) {
			return "", 0, 0, false
		}
		length := int(message[offset])
		offset++
		if length == 0 {
			break
		}
		if length&0xc0 != 0 || offset+length > len(message) {
			return "", 0, 0, false
		}
		labels = append(labels, string(message[offset:offset+length]))
		offset += length
	}
	if offset+4 > len(message) {
		return "", 0, 0, false
	}
	qtype := binary.BigEndian.Uint16(message[offset : offset+2])
	return strings.ToLower(strings.Join(labels, ".")), offset + 4, qtype, true
}

func TestAgentHTTPControlPlaneUsesIndependentBootstrapDNSWhenSmartDNSIsUnavailable(t *testing.T) {
	dnsAddress, queries := startBootstrapTestDNS(t)
	t.Setenv("S5M_CONTROL_DNS", dnsAddress)
	t.Setenv("S5M_ROUTEROS_CONTROL_DNS", "")
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("http_proxy", "")
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("https_proxy", "")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, splitErr := net.SplitHostPort(r.Host)
		if splitErr != nil || host != "control-plane.test" {
			t.Errorf("Host header = %q, want control-plane.test with port", r.Host)
		}
		fmt.Fprint(w, "control-plane-ok")
	}))
	defer server.Close()

	serverURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	target := "http://control-plane.test:" + serverURL.Port() + "/health"
	client := newAgentRegistrationHTTPClient()
	client.Timeout = 3 * time.Second
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("HTTP transport type = %T", client.Transport)
	}
	// Keep the test local and deterministic; production uses the platform
	// resolver by default or the explicitly configured independent DNS server.
	transport.Proxy = nil

	response, err := client.Get(target)
	if err != nil {
		t.Fatalf("control-plane HTTP request failed through bootstrap DNS: %v", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || string(body) != "control-plane-ok" {
		t.Fatalf("response = %d %q, want 200 control-plane-ok", response.StatusCode, body)
	}

	deadline := time.After(time.Second)
	seenA := false
	for !seenA {
		select {
		case name := <-queries:
			if name != "control-plane.test" {
				t.Errorf("bootstrap DNS queried %q, want control-plane.test", name)
			} else {
				seenA = true
			}
		case <-deadline:
			t.Fatal("HTTP request did not query the independent bootstrap DNS listener")
		}
	}
}
