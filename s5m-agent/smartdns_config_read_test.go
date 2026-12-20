package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReadSmartDNSConfigForRuntimeAtAcceptsPerClientWithCompleteHostProof(t *testing.T) {
	config, _ := validPerClientIngressFixture()
	path := filepath.Join(t.TempDir(), "smartdns.conf")
	if err := os.WriteFile(path, config, 0600); err != nil {
		t.Fatal(err)
	}
	attestation := validSmartDNSHostIngressAttestationFixture()
	readAttestation := func() (smartDNSHostIngressAttestation, error) { return attestation, nil }
	observe := func() (smartDNSIngressObservation, error) {
		return smartDNSIngressObservation{
			Interfaces: []string{"eth1"},
			IPv4: []string{attestation.IPv4Address},
			AddressInterfaces: map[string]string{attestation.IPv4Address: "eth1"},
		}, nil
	}
	got, err := readSmartDNSConfigForRuntimeAtWithObservation(path, readAttestation, observe)
	if err != nil {
		t.Fatalf("valid attested per-client config rejected: %v", err)
	}
	if string(got) != string(config) {
		t.Fatal("read-back changed the exact SmartDNS config bytes")
	}
}

func TestReadSmartDNSConfigForRuntimeAtRejectsIncompleteHostProof(t *testing.T) {
	config, _ := validPerClientIngressFixture()
	path := filepath.Join(t.TempDir(), "smartdns.conf")
	if err := os.WriteFile(path, config, 0600); err != nil {
		t.Fatal(err)
	}
	valid := validSmartDNSHostIngressAttestationFixture()
	validObservation := func() (smartDNSIngressObservation, error) {
		return smartDNSIngressObservation{
			Interfaces: []string{"eth1"},
			IPv4: []string{valid.IPv4Address},
			AddressInterfaces: map[string]string{valid.IPv4Address: "eth1"},
		}, nil
	}
	tests := []struct {
		name string
		read func() (smartDNSHostIngressAttestation, error)
		observe func() (smartDNSIngressObservation, error)
	}{
		{
			name: "missing reader",
			read: nil,
			observe: validObservation,
		},
		{
			name: "unavailable host proof",
			read: func() (smartDNSHostIngressAttestation, error) { return smartDNSHostIngressAttestation{}, os.ErrNotExist },
			observe: validObservation,
		},
		{
			name: "source IP preservation false",
			read: func() (smartDNSHostIngressAttestation, error) {
				changed := valid
				changed.SourceIPPreserved = false
				return changed, nil
			},
			observe: validObservation,
		},
		{
			name: "firewall readiness false",
			read: func() (smartDNSHostIngressAttestation, error) {
				changed := valid
				changed.FirewallReady = false
				return changed, nil
			},
			observe: validObservation,
		},
		{
			name: "firewall persistence false",
			read: func() (smartDNSHostIngressAttestation, error) {
				changed := valid
				changed.FirewallPersistent = false
				return changed, nil
			},
			observe: validObservation,
		},
		{
			name: "UDP proof false",
			read: func() (smartDNSHostIngressAttestation, error) {
				changed := valid
				changed.UDPReady = false
				return changed, nil
			},
			observe: validObservation,
		},
		{
			name: "TCP proof false",
			read: func() (smartDNSHostIngressAttestation, error) {
				changed := valid
				changed.TCPReady = false
				return changed, nil
			},
			observe: validObservation,
		},
		{
			name: "stale host proof",
			read: func() (smartDNSHostIngressAttestation, error) {
				changed := valid
				changed.UpdatedAt = time.Now().Add(-2 * time.Minute).Unix()
				return changed, nil
			},
			observe: validObservation,
		},
		{
			name: "attested ingress absent from active interface",
			read: func() (smartDNSHostIngressAttestation, error) { return valid, nil },
			observe: func() (smartDNSIngressObservation, error) {
				return smartDNSIngressObservation{Interfaces: []string{"eth1"}, AddressInterfaces: map[string]string{}}, nil
			},
		},
		{
			name: "interface observation unavailable",
			read: func() (smartDNSHostIngressAttestation, error) { return valid, nil },
			observe: func() (smartDNSIngressObservation, error) { return smartDNSIngressObservation{}, os.ErrPermission },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := readSmartDNSConfigForRuntimeAtWithObservation(path, tt.read, tt.observe); err == nil {
				t.Fatal("per-client config was read without complete host and Agent ingress proof")
			}
		})
	}
}

func TestReadSmartDNSConfigForRuntimeAtKeepsSharedModeIndependentOfIngress(t *testing.T) {
	config := []byte(strings.Join([]string{
		"bind 127.0.0.1:6053",
		"bind-tcp 127.0.0.1:6053",
		"bind 127.0.0.1:6054 -group china-dot",
		"bind-tcp 127.0.0.1:6054 -group china-dot",
		"server-https https://dns.alidns.com/dns-query -host-ip 223.5.5.5 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot -exclude-default-group",
		"cache-size 0",
		"",
	}, "\n"))
	path := filepath.Join(t.TempDir(), "smartdns.conf")
	if err := os.WriteFile(path, config, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := readSmartDNSConfigForRuntimeAt(path, nil)
	if err != nil {
		t.Fatalf("shared config should not require host ingress proof: %v", err)
	}
	if string(got) != string(config) {
		t.Fatal("shared config read-back changed exact bytes")
	}
}
