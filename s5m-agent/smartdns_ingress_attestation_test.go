package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func validHostIngressAttestationFixture() smartDNSHostIngressAttestation {
	return smartDNSHostIngressAttestation{
		Version: 1, UpdatedAt: time.Now().Unix(), Interface: "eth1",
		IPv4Address: "172.31.0.10", ClientCIDRs: []string{"192.168.50.0/24"},
		SourceIPPreserved: true, FirewallReady: true, FirewallPersistent: true,
		UDPReady: true, TCPReady: true,
	}
}

func writeHostIngressAttestationFixture(t *testing.T, path string, attestation smartDNSHostIngressAttestation, mode os.FileMode) {
	t.Helper()
	data, err := json.Marshal(attestation)
	if err != nil { t.Fatal(err) }
	if err := os.WriteFile(path, data, mode); err != nil { t.Fatal(err) }
	if err := os.Chmod(path, mode); err != nil { t.Fatal(err) }
}

func allowReadOnlyAttestationMountForTest(t *testing.T) {
	t.Helper()
	previous := smartDNSAttestationMountReadOnly
	smartDNSAttestationMountReadOnly = func(int) (bool, error) { return true, nil }
	t.Cleanup(func() { smartDNSAttestationMountReadOnly = previous })
}

func TestParseSmartDNSContainerInitStartTime(t *testing.T) {
	fields := make([]string, 20)
	for i := range fields {
		fields[i] = "0"
	}
	fields[19] = "12345"
	fields[0] = "S"
	processStat := []byte("1 (s6 scan with spaces) " + strings.Join(fields, " "))
	systemStat := []byte("cpu 1 2 3 4\nbtime 1700000000\n")
	got, err := parseSmartDNSContainerInitStartTime(processStat, systemStat)
	if err != nil {
		t.Fatalf("parse PID 1 start time: %v", err)
	}
	want := time.Unix(1700000123, 450000000)
	if !got.Equal(want) {
		t.Fatalf("container start time = %s, want %s", got, want)
	}
	if _, err := parseSmartDNSContainerInitStartTime([]byte("malformed"), systemStat); err == nil {
		t.Fatal("malformed PID 1 stat accepted")
	}
	if _, err := parseSmartDNSContainerInitStartTime(processStat, []byte("cpu 1 2 3 4\n")); err == nil {
		t.Fatal("missing system boot time accepted")
	}
}

func TestValidateSmartDNSHostIngressFileFreshForContainer(t *testing.T) {
	started := time.Unix(1700000000, 500000000)
	if err := validateSmartDNSHostIngressFileFreshForContainer(started.Add(-time.Nanosecond), started); err == nil {
		t.Fatal("attestation from before the current container start was accepted")
	}
	if err := validateSmartDNSHostIngressFileFreshForContainer(started, started); err != nil {
		t.Fatalf("attestation at container start should be accepted: %v", err)
	}
	if err := validateSmartDNSHostIngressFileFreshForContainer(started.Add(time.Nanosecond), started); err != nil {
		t.Fatalf("attestation after container start should be accepted: %v", err)
	}
}

func TestReadSmartDNSHostIngressAttestationAcceptsFreshRootOwnedFile(t *testing.T) {
	allowReadOnlyAttestationMountForTest(t)
	path := filepath.Join(t.TempDir(), "ingress.json")
	want := validHostIngressAttestationFixture()
	writeHostIngressAttestationFixture(t, path, want, 0600)
	got, err := readSmartDNSHostIngressAttestationFromPathWithOwner(path, false)
	if err != nil { t.Fatalf("read valid attestation: %v", err) }
	if got.Version != want.Version || got.Interface != want.Interface || got.IPv4Address != want.IPv4Address || len(got.ClientCIDRs) != 1 {
		t.Fatalf("attestation mismatch: %#v", got)
	}
}

func TestReadSmartDNSHostIngressAttestationRejectsSymlinkAndWritableFile(t *testing.T) {
	allowReadOnlyAttestationMountForTest(t)
	dir := t.TempDir()
	target := filepath.Join(dir, "target.json")
	writeHostIngressAttestationFixture(t, target, validHostIngressAttestationFixture(), 0600)
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err != nil { t.Fatal(err) }
	if _, err := readSmartDNSHostIngressAttestationFromPathWithOwner(link, false); err == nil {
		t.Fatal("symlinked host attestation accepted")
	}
	writable := filepath.Join(dir, "writable.json")
	writeHostIngressAttestationFixture(t, writable, validHostIngressAttestationFixture(), 0666)
	if _, err := readSmartDNSHostIngressAttestationFromPathWithOwner(writable, false); err == nil {
		t.Fatal("group/world writable host attestation accepted")
	}
}

func TestReadSmartDNSHostIngressAttestationRejectsWritableMount(t *testing.T) {
	previous := smartDNSAttestationMountReadOnly
	smartDNSAttestationMountReadOnly = func(int) (bool, error) { return false, nil }
	t.Cleanup(func() { smartDNSAttestationMountReadOnly = previous })

	path := filepath.Join(t.TempDir(), "ingress.json")
	writeHostIngressAttestationFixture(t, path, validHostIngressAttestationFixture(), 0600)
	if _, err := readSmartDNSHostIngressAttestationFromPathWithOwner(path, false); err == nil || !strings.Contains(err.Error(), "mounted read-only") {
		t.Fatalf("writable host attestation mount was accepted: %v", err)
	}
}

func TestValidateSmartDNSHostIngressAttestationRejectsStaleAndOverlappingCIDRs(t *testing.T) {
	stale := validHostIngressAttestationFixture()
	stale.UpdatedAt = time.Now().Add(-2 * time.Minute).Unix()
	if err := validateSmartDNSHostIngressAttestation(stale); err == nil {
		t.Fatal("stale host attestation accepted")
	}
	overlap := validHostIngressAttestationFixture()
	overlap.ClientCIDRs = []string{"192.168.50.0/24", "192.168.50.10/32"}
	if err := validateSmartDNSHostIngressAttestation(overlap); err == nil {
		t.Fatal("overlapping client CIDRs accepted")
	}
}


func TestReadSmartDNSHostIngressAttestationEnforcesRootOwnership(t *testing.T) {
	allowReadOnlyAttestationMountForTest(t)
	path := filepath.Join(t.TempDir(), "ingress.json")
	writeHostIngressAttestationFixture(t, path, validHostIngressAttestationFixture(), 0600)
	_, err := readSmartDNSHostIngressAttestationFromPath(path)
	if os.Geteuid() == 0 && err != nil { t.Fatalf("root-owned test file should be accepted: %v", err) }
	if os.Geteuid() != 0 && err == nil { t.Fatal("non-root-owned host attestation accepted") }
}

func TestValidateSmartDNSHostIngressAttestationRejectsNonCanonicalCIDR(t *testing.T) {
	att := validHostIngressAttestationFixture()
	att.ClientCIDRs = []string{"192.168.50.1/24"}
	if err := validateSmartDNSHostIngressAttestation(att); err == nil {
		t.Fatal("non-canonical client CIDR accepted")
	}
}

func TestValidateSmartDNSHostIngressAttestationRequiresMatchingAddressFamily(t *testing.T) {
	att := validHostIngressAttestationFixture()
	att.IPv4Address = ""
	att.IPv6Address = "2001:db8:31::10"
	if err := validateSmartDNSHostIngressAttestation(att); err == nil {
		t.Fatal("IPv4 client CIDR accepted without an IPv4 ingress address")
	}
}
func TestReadSmartDNSHostIngressAttestationRejectsDuplicateJSONMembers(t *testing.T) {
	allowReadOnlyAttestationMountForTest(t)
	path := filepath.Join(t.TempDir(), "ingress.json")
	data, err := json.Marshal(validHostIngressAttestationFixture())
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		json string
	}{
		{
			name: "duplicate readiness boolean",
			json: strings.Replace(string(data), `"source_ip_preserved":true`, `"source_ip_preserved":true,"source_ip_preserved":false`, 1),
		},
		{
			name: "escaped duplicate version alias",
			json: strings.Replace(string(data), `"version":1`, `"version":1,"vers\u0069on":1`, 1),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.json == string(data) {
				t.Fatal("test fixture did not insert a duplicate JSON member")
			}
			if err := os.WriteFile(path, []byte(tc.json), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := readSmartDNSHostIngressAttestationFromPathWithOwner(path, false); err == nil {
				t.Fatal("ambiguous host ingress attestation JSON was accepted")
			}
		})
	}
}


func TestValidateSmartDNSHostIngressAttestationEnforcesFreshnessWindowBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name string
		age time.Duration
		wantErr bool
	}{
		{name: "within stale window", age: 80 * time.Second},
		{name: "at accepted future skew", age: -20 * time.Second},
		{name: "older than stale window", age: 100 * time.Second, wantErr: true},
		{name: "beyond future clock skew", age: -40 * time.Second, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attestation := validHostIngressAttestationFixture()
			attestation.UpdatedAt = time.Now().Add(-tc.age).Unix()
			err := validateSmartDNSHostIngressAttestation(attestation)
			if tc.wantErr && err == nil {
				t.Fatal("out-of-window host attestation accepted")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("in-window host attestation rejected: %v", err)
			}
		})
	}
}
