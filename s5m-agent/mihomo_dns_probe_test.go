package main

import (
	"errors"
	"strings"
	"testing"
)

func TestProbeMihomoDNSFallbackRequiresIPv6AddressWhenEnabled(t *testing.T) {
	config := []byte("dns:\n  listen: 127.0.0.1:5353\n  ipv6: true\n")
	calls := 0
	runDig := func(args ...string) ([]byte, error) {
		calls++
		if len(args) == 0 {
			t.Fatal("dig arguments are empty")
		}
		qtype := args[len(args)-1]
		if qtype == "AAAA" {
			return []byte("2606:4700:4700::1111\n"), nil
		}
		return []byte("93.184.216.34\n"), nil
	}
	if !probeMihomoDNSFallbackWithDig(config, runDig) {
		t.Fatal("A and AAAA answers over UDP and TCP should pass")
	}
	if calls != 6 {
		t.Fatalf("expected two A queries and one AAAA query over UDP/TCP, got %d dig calls", calls)
	}
}

func TestProbeMihomoDNSFallbackRejectsAAAA NODATA(t *testing.T) {
	config := []byte("dns:\n  listen: 127.0.0.1:5353\n  ipv6: true\n")
	runDig := func(args ...string) ([]byte, error) {
		if len(args) > 0 && args[len(args)-1] == "AAAA" {
			// dig +short returns no address for NOERROR/NODATA.
			return []byte(""), nil
		}
		return []byte("93.184.216.34\n"), nil
	}
	if probeMihomoDNSFallbackWithDig(config, runDig) {
		t.Fatal("AAAA NODATA must not be reported as IPv6 DNS health")
	}
}

func TestProbeMihomoDNSFallbackDoesNotRequireIPv6WhenDisabled(t *testing.T) {
	config := []byte("dns:\n  listen: 127.0.0.1:5353\n  ipv6: false\n")
	calls := 0
	runDig := func(args ...string) ([]byte, error) {
		calls++
		return []byte("93.184.216.34\n"), nil
	}
	if !probeMihomoDNSFallbackWithDig(config, runDig) {
		t.Fatal("IPv4-only configuration should pass with A answers")
	}
	if calls != 4 {
		t.Fatalf("IPv4-only probe should run two A queries over UDP/TCP, got %d calls", calls)
	}
}

func TestProbeMihomoDNSFallbackRejectsDigFailure(t *testing.T) {
	config := []byte("dns:\n  listen: 127.0.0.1:5353\n  ipv6: false\n")
	if probeMihomoDNSFallbackWithDig(config, func(...string) ([]byte, error) {
		return []byte(""), errors.New("timeout")
	}) {
		t.Fatal("DNS timeout must fail the probe")
	}
}

func TestProbeMihomoDNSFallbackRequiresAddressFamilyMatch(t *testing.T) {
	config := []byte("dns:\n  listen: 127.0.0.1:5353\n  ipv6: true\n")
	runDig := func(args ...string) ([]byte, error) {
		if strings.HasSuffix(args[len(args)-1], "A") {
			return []byte("2606:4700:4700::1111\n"), nil
		}
		return []byte("2606:4700:4700::1111\n"), nil
	}
	if probeMihomoDNSFallbackWithDig(config, runDig) {
		t.Fatal("AAAA answers must not satisfy A queries")
	}
}
