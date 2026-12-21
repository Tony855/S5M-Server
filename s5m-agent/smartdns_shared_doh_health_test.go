package main

import (
	"context"
	"errors"
	"testing"
	"strings"
)

func TestParseSmartDNSSharedDoHDiagnosticOutputSeparatesFamiliesAndGroups(t *testing.T) {
	output := []byte(`IPv4 OK https://cloudflare-dns.com/dns-query (group=default, SNI=cloudflare-dns.com, verify=cloudflare-dns.com)
IPv6 FAIL https://cloudflare-dns.com/dns-query (group=default, SNI=cloudflare-dns.com, verify=cloudflare-dns.com, reason=TLS_HANDSHAKE)
DoH/443 detail https://cloudflare-dns.com/dns-query: TLS handshake failed: unexpected EOF
IPv4 OK https://dns.alidns.com/dns-query (group=china-dot, SNI=dns.alidns.com, verify=dns.alidns.com)
DoH/443 summary: IPv4 2/2 healthy; IPv6 0/1 healthy
DoH/443 group summary: default 1/2 healthy
DoH/443 group summary: china-dot 1/1 healthy
`)
	snapshot := parseSmartDNSSharedDoHDiagnosticOutput(output)
	if len(snapshot.Upstreams) != 3 {
		t.Fatalf("upstreams = %d, want 3: %#v", len(snapshot.Upstreams), snapshot.Upstreams)
	}
	if snapshot.Upstreams[1].Family != "ipv6" || snapshot.Upstreams[1].Healthy || !strings.Contains(snapshot.Upstreams[1].Error, "TLS_HANDSHAKE") || !strings.Contains(snapshot.Upstreams[1].Error, "unexpected EOF") || snapshot.Upstreams[1].Protocol != "DoH/HTTPS" || snapshot.Upstreams[1].RecordType != "A" {
		t.Fatalf("IPv6 failure was not preserved: %#v", snapshot.Upstreams[1])
	}
	if len(snapshot.Families) != 2 || snapshot.Families[0].Family != "ipv4" || snapshot.Families[0].Healthy != 2 || snapshot.Families[1].Family != "ipv6" || snapshot.Families[1].Healthy != 0 {
		t.Fatalf("family summaries = %#v", snapshot.Families)
	}
	if len(snapshot.Groups) != 2 || snapshot.Groups[0].Group != "default" || snapshot.Groups[0].Healthy != 1 || snapshot.Groups[1].Group != "china-dot" || snapshot.Groups[1].Healthy != 1 {
		t.Fatalf("group summaries = %#v", snapshot.Groups)
	}
	snapshot.Available = true
	if !snapshot.ready() {
		t.Fatal("a healthy endpoint in each listener group must keep the resolver ready")
	}
	if !snapshot.degraded() {
		t.Fatal("an isolated IPv6 endpoint failure must remain visible as degraded")
	}
}

func TestSmartDNSSharedDoHSnapshotRequiresEveryListenerGroupToHaveHealthyEndpoint(t *testing.T) {
	snapshot := parseSmartDNSSharedDoHDiagnosticOutput([]byte(`IPv4 FAIL https://cloudflare-dns.com/dns-query (group=default, reason=TIMEOUT)
IPv6 FAIL https://cloudflare-dns.com/dns-query (group=default, reason=TLS_HANDSHAKE)
IPv4 OK https://dns.alidns.com/dns-query (group=china-dot, SNI=dns.alidns.com, verify=dns.alidns.com)
DoH/443 group summary: default 0/2 healthy
DoH/443 group summary: china-dot 1/1 healthy
`))
	snapshot.Available = true
	if snapshot.ready() {
		t.Fatal("an entirely failed default listener group must not be reported ready")
	}
	if !snapshot.degraded() {
		t.Fatal("an unavailable listener group must be reported degraded")
	}
}

func TestSmartDNSSharedDoHSnapshotRetainsPartialResultsOnExpectedDiagnosticFailure(t *testing.T) {
	commandErr := errors.New("diagnostic exits non-zero when a group is down")
	snapshot := smartDNSSharedDoHHealthSnapshotWithRunner("/tmp/smartdns.conf", func(context.Context, string) ([]byte, error) {
		return []byte(`IPv4 FAIL https://cloudflare-dns.com/dns-query (group=default, reason=TIMEOUT)
DoH/443 group summary: default 0/1 healthy
`), commandErr
	})
	if !snapshot.Available || snapshot.ready() || len(snapshot.Upstreams) != 1 {
		t.Fatalf("partial diagnostic output was discarded: %#v", snapshot)
	}
	if snapshot.Error == "" {
		t.Fatal("non-zero diagnostic result should retain its command error")
	}
}

func TestSmartDNSSharedDoHSnapshotReportsUnavailableWhenNoEndpointResults(t *testing.T) {
	snapshot := smartDNSSharedDoHHealthSnapshotWithRunner("/tmp/smartdns.conf", func(context.Context, string) ([]byte, error) {
		return []byte("DoH/443 diagnostic: SmartDNS binary is unavailable\n"), errors.New("exit status 1")
	})
	if snapshot.Available || snapshot.Error == "" {
		t.Fatalf("missing diagnostic must be explicit: %#v", snapshot)
	}
}

func TestSmartDNSSharedDoHSnapshotRecoveryUsesFreshDiagnosticOutput(t *testing.T) {
	healthy := false
	run := func(context.Context, string) ([]byte, error) {
		if healthy {
			return []byte(`IPv4 OK https://cloudflare-dns.com/dns-query (group=default, SNI=cloudflare-dns.com, verify=cloudflare-dns.com)
DoH/443 group summary: default 1/1 healthy
`), nil
		}
		return []byte(`IPv4 FAIL https://cloudflare-dns.com/dns-query (group=default, reason=TIMEOUT)
DoH/443 group summary: default 0/1 healthy
`), errors.New("upstream unavailable")
	}
	first := smartDNSSharedDoHHealthSnapshotWithRunner("/tmp/smartdns.conf", run)
	if first.ready() {
		t.Fatal("first failed probe must remain unhealthy")
	}
	healthy = true
	second := smartDNSSharedDoHHealthSnapshotWithRunner("/tmp/smartdns.conf", run)
	if !second.ready() || second.degraded() || !second.Upstreams[0].Healthy {
		t.Fatalf("fresh successful probe did not clear stale failure: %#v", second)
	}
}
