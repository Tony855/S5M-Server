package main

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"testing"
)

func TestBootstrapDNSConfigDigestAndValidation(t *testing.T) {
	config := agentBootstrapDNSConfig{
		SchemaVersion: 1, Generation: 1, EndpointIP: "1.1.1.1",
		TLSServerName: "cloudflare-dns.com", Port: 443, Path: "/dns-query",
	}
	config.SHA256 = bootstrapDNSConfigDigest(config)
	if err := validateAgentBootstrapDNSConfig(config); err != nil {
		t.Fatalf("valid Bootstrap DNS config rejected: %v", err)
	}
	config.EndpointIP = "cloudflare-dns.com"
	if err := validateAgentBootstrapDNSConfig(config); err == nil {
		t.Fatal("hostname endpoint must be rejected; Bootstrap endpoint must be a literal IP")
	}
}

func TestBootstrapDNSQueryAndAnswerParser(t *testing.T) {
	query, err := encodeBootstrapDNSQuery(0x1234, "controller.example", 1)
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint16(query[:2]) != 0x1234 || binary.BigEndian.Uint16(query[4:6]) != 1 {
		t.Fatalf("unexpected DNS query header: %x", query[:12])
	}
	questionEnd := len(query)
	response := append([]byte(nil), query...)
	binary.BigEndian.PutUint16(response[2:4], 0x8180)
	binary.BigEndian.PutUint16(response[6:8], 1)
	response = append(response, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 9)
	ips, err := parseBootstrapDNSAnswers(response, 0x1234, 1, "controller.example")
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 1 || ips[0].String() != "203.0.113.9" {
		t.Fatalf("parsed addresses = %v, want 203.0.113.9 (question bytes %d)", ips, questionEnd)
	}
}

func TestBootstrapDNSAnswerParserRejectsMismatchedQuestion(t *testing.T) {
	query, err := encodeBootstrapDNSQuery(0x2345, "controller.example", 1)
	if err != nil {
		t.Fatal(err)
	}
	response := append([]byte(nil), query...)
	binary.BigEndian.PutUint16(response[2:4], 0x8180)
	if _, err := parseBootstrapDNSAnswers(response, 0x2345, 1, "attacker.example"); err == nil {
		t.Fatal("response for a different DNS name must be rejected")
	}
	if _, err := parseBootstrapDNSAnswers(response, 0x2345, 28, "controller.example"); err == nil {
		t.Fatal("response with a different question type must be rejected")
	}
}

func TestBootstrapDNSAnswerParserRejectsInvalidCompressionPointer(t *testing.T) {
	packet := make([]byte, 14)
	packet[12], packet[13] = 0xc0, 0x0c
	if _, _, err := decodeBootstrapDNSName(packet, 12); err == nil {
		t.Fatal("self-referential DNS compression pointer must be rejected")
	}
}


func validBootstrapDNSFixture(generation uint64, ip, name string) agentBootstrapDNSConfig {
	config := agentBootstrapDNSConfig{SchemaVersion: 1, Generation: generation, EndpointIP: ip, TLSServerName: name, Port: 443, Path: "/dns-query"}
	config.SHA256 = bootstrapDNSConfigDigest(config)
	return config
}

func marshalBootstrapDNSFixture(t *testing.T, config agentBootstrapDNSConfig) []byte {
	t.Helper()
	data, err := json.Marshal(config)
	if err != nil { t.Fatal(err) }
	return data
}

func TestBootstrapDNSCandidateStaysPendingUntilExactActivation(t *testing.T) {
	t.Setenv("MIHOMO_HOME", t.TempDir())
	active := validBootstrapDNSFixture(7, "1.1.1.1", "cloudflare-dns.com")
	if err := atomicWriteFile(bootstrapDNSConfigPath(), marshalBootstrapDNSFixture(t, active), 0600); err != nil { t.Fatal(err) }
	candidate := validBootstrapDNSFixture(8, "8.8.8.8", "dns.google")
	if err := stageAgentBootstrapDNSConfig(candidate); err != nil { t.Fatalf("stage candidate: %v", err) }
	got, err := readAgentBootstrapDNSConfig()
	if err != nil || got.Generation != 7 || got.SHA256 != active.SHA256 { t.Fatalf("staging changed active LKG: %#v err=%v", got, err) }
	if err := promoteAgentBootstrapDNSPending(8, "wrong-digest"); err == nil { t.Fatal("mismatched activation digest must be rejected") }
	if err := promoteAgentBootstrapDNSPending(8, candidate.SHA256); err != nil { t.Fatalf("promote exact activation: %v", err) }
	got, err = readAgentBootstrapDNSConfig()
	if err != nil || got.Generation != 8 || got.SHA256 != candidate.SHA256 { t.Fatalf("active LKG = %#v err=%v", got, err) }
	if _, err := os.Lstat(bootstrapDNSPendingConfigPath()); !os.IsNotExist(err) { t.Fatalf("pending file should be removed: %v", err) }
}

func TestBootstrapDNSPendingRejectsRollbackAndConflictingGeneration(t *testing.T) {
	t.Setenv("MIHOMO_HOME", t.TempDir())
	active := validBootstrapDNSFixture(9, "1.1.1.1", "cloudflare-dns.com")
	if err := atomicWriteFile(bootstrapDNSConfigPath(), marshalBootstrapDNSFixture(t, active), 0600); err != nil { t.Fatal(err) }
	if err := stageAgentBootstrapDNSConfig(validBootstrapDNSFixture(8, "8.8.8.8", "dns.google")); err == nil { t.Fatal("older generation must be rejected") }
	first := validBootstrapDNSFixture(10, "8.8.8.8", "dns.google")
	if err := stageAgentBootstrapDNSConfig(first); err != nil { t.Fatal(err) }
	conflict := validBootstrapDNSFixture(10, "9.9.9.9", "dns.quad9.net")
	if err := stageAgentBootstrapDNSConfig(conflict); err == nil { t.Fatal("same generation with a different digest must be rejected") }
}


func TestBootstrapDNSPromotionIsIdempotentAfterCrash(t *testing.T) {
	t.Setenv("MIHOMO_HOME", t.TempDir())
	candidate := validBootstrapDNSFixture(12, "1.1.1.1", "cloudflare-dns.com")
	if err := stageAgentBootstrapDNSConfig(candidate); err != nil {
		t.Fatalf("stage candidate: %v", err)
	}
	if err := promoteAgentBootstrapDNSPending(candidate.Generation, candidate.SHA256); err != nil {
		t.Fatalf("first promotion: %v", err)
	}
	if err := promoteAgentBootstrapDNSPending(candidate.Generation, candidate.SHA256); err != nil {
		t.Fatalf("replayed promotion after pending cleanup must be idempotent: %v", err)
	}
}

func TestBootstrapDNSFailedTransactionDiscardsOnlyPendingCandidate(t *testing.T) {
	t.Setenv("MIHOMO_HOME", t.TempDir())
	active := validBootstrapDNSFixture(20, "1.1.1.1", "cloudflare-dns.com")
	if err := atomicWriteFile(bootstrapDNSConfigPath(), marshalBootstrapDNSFixture(t, active), 0600); err != nil {
		t.Fatal(err)
	}
	candidate := validBootstrapDNSFixture(21, "8.8.8.8", "dns.google")
	if err := stageAgentBootstrapDNSConfig(candidate); err != nil {
		t.Fatal(err)
	}
	if err := discardPendingAgentBootstrapDNSConfig(candidate.Generation, candidate.SHA256); err != nil {
		t.Fatalf("discard failed candidate: %v", err)
	}
	got, err := readAgentBootstrapDNSConfig()
	if err != nil || got.Generation != active.Generation || got.SHA256 != active.SHA256 {
		t.Fatalf("failed transaction changed active LKG: %#v err=%v", got, err)
	}
	if _, err := os.Lstat(bootstrapDNSPendingConfigPath()); !os.IsNotExist(err) {
		t.Fatalf("pending candidate remains after rollback: %v", err)
	}
}

func TestBootstrapDNSDiscardRejectsDifferentGeneration(t *testing.T) {
	t.Setenv("MIHOMO_HOME", t.TempDir())
	candidate := validBootstrapDNSFixture(31, "8.8.8.8", "dns.google")
	if err := stageAgentBootstrapDNSConfig(candidate); err != nil {
		t.Fatal(err)
	}
	if err := discardPendingAgentBootstrapDNSConfig(30, candidate.SHA256); err == nil {
		t.Fatal("rollback for a different generation must be rejected")
	}
	if _, err := readPendingAgentBootstrapDNSConfig(); err != nil {
		t.Fatalf("mismatched rollback must preserve pending candidate: %v", err)
	}
}
