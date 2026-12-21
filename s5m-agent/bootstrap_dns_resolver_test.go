package main

import (
	"encoding/binary"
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
