package main

import (
	"os"
	"testing"
	"time"
)

func TestCollectSmartDNSStatusUsesFreshPerClientDoTSnapshotForRestartGate(t *testing.T) {
	config, _ := validPerClientIngressFixture()
	info, err := os.Stat(os.Args[0])
	if err != nil { t.Fatal(err) }
	attestation := validSmartDNSHostIngressAttestationFixture()
	var snapshots [][]smartDNSPerClientDoTHealth
	var restartCalls, waitCalls int

	collect := func(health []smartDNSPerClientDoTHealth) map[string]any {
		t.Helper()
		status := map[string]any{}
		snapshots = append(snapshots, health)
		collectSmartDNSStatusWithDependencies(status, smartDNSStatusDependencies{
			enabled: func() bool { return true },
			binaryInfo: func() (os.FileInfo, error) { return info, nil },
			readConfig: func(string) ([]byte, error) { return config, nil },
			version: func() ([]byte, error) { return []byte("SmartDNS test"), nil },
			process: func() ([]byte, error) { return []byte("1234"), nil },
			restart: func() error { restartCalls++; return nil },
			waitHealthy: func(time.Duration) bool { return false },
			ingressAttestation: func() (smartDNSHostIngressAttestation, error) { return attestation, nil },
			ingressObservation: func() (smartDNSIngressObservation, error) {
				return smartDNSIngressObservation{
					Interfaces: []string{"eth1"}, IPv4: []string{attestation.IPv4Address},
					AddressInterfaces: map[string]string{attestation.IPv4Address: "eth1"},
				}, nil
			},
			ingressSocketBound: func(string) (bool, error) { return true, nil },
			perClientDoTHealthSnapshot: func([]byte) []smartDNSPerClientDoTHealth { return health },
			perClientProbe: func(data []byte, _ smartDNSHostIngressAttestation) bool {
				return smartDNSPerClientDoTHealthReady(data, health)
			},
			waitPerClientHealthy: func([]byte, smartDNSHostIngressAttestation, time.Duration) bool {
				waitCalls++
				return false
			},
		})
		return status
	}

	partial := []smartDNSPerClientDoTHealth{
		{ClientGroup: "group-a", Family: "ipv4", Healthy: true},
		{ClientGroup: "group-a", Family: "ipv6", Healthy: false, Error: "IPv6 route unavailable"},
	}
	status := collect(partial)
	if status["smartdns_dns_healthy"] != true {
		t.Fatalf("partial tuple failure should preserve resolver readiness: %#v", status)
	}
	if restartCalls != 0 {
		t.Fatalf("partial tuple failure triggered %d global restarts, want 0", restartCalls)
	}
	if status["smartdns_per_client_dot_degraded"] != true {
		t.Fatalf("partial tuple failure must be visible as degraded: %#v", status)
	}
	reported, ok := status["smartdns_per_client_dot_health"].([]smartDNSPerClientDoTHealth)
	if !ok || len(reported) != 2 || !reported[0].Healthy || reported[1].Healthy {
		t.Fatalf("status did not expose the fresh per-tuple snapshot: %#v", status["smartdns_per_client_dot_health"])
	}

	allFailed := []smartDNSPerClientDoTHealth{
		{ClientGroup: "group-a", Family: "ipv4", Healthy: false, Error: "IPv4 route unavailable"},
		{ClientGroup: "group-a", Family: "ipv6", Healthy: false, Error: "IPv6 route unavailable"},
	}
	status = collect(allFailed)
	if status["smartdns_dns_healthy"] != false {
		t.Fatalf("all failed tuples must fail the global readiness gate: %#v", status)
	}
	if restartCalls != 0 || waitCalls != 0 {
		t.Fatalf("upstream failures must not restart the shared daemon: restart=%d wait=%d", restartCalls, waitCalls)
	}
	if status["smartdns_dns_degraded"] != true {
		t.Fatalf("all failed upstream tuples must be reported degraded: %#v", status)
	}

	// A new collection obtains a fresh healthy snapshot. It must clear the
	// prior tuple errors and avoid another daemon restart.
	recovered := []smartDNSPerClientDoTHealth{
		{ClientGroup: "group-a", Family: "ipv4", Healthy: true},
		{ClientGroup: "group-a", Family: "ipv6", Healthy: true},
	}
	status = collect(recovered)
	if status["smartdns_dns_healthy"] != true {
		t.Fatalf("fresh healthy snapshot did not restore readiness: %#v", status)
	}
	if restartCalls != 0 {
		t.Fatalf("recovery caused an unnecessary global restart: %d", restartCalls)
	}
	if len(snapshots) != 3 {
		t.Fatalf("snapshot calls = %d, want one fresh snapshot per collection", len(snapshots))
	}
	got, ok := status["smartdns_per_client_dot_health"].([]smartDNSPerClientDoTHealth)
	if !ok || len(got) != 2 || !got[0].Healthy || !got[1].Healthy || got[0].Error != "" || got[1].Error != "" {
		t.Fatalf("recovered status retained stale tuple errors: %#v", status["smartdns_per_client_dot_health"])
	}
}

