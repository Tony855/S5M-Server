package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
)

func TestValidateSmartDNSPerClientGenerationArtifact(t *testing.T) {
	mapping := smartDNSPerClientIngressMapping{
		ClientCIDR: "192.168.50.0/24", ProxyName: "proxy-a",
		ListenerName: "s5m-smartdns-16000", ListenerAddress: "127.0.0.1", ListenerPort: 16000,
	}
	encoded, err := json.Marshal([]smartDNSPerClientIngressMapping{mapping})
	if err != nil { t.Fatal(err) }
	digest := func(value string) string { sum := sha256.Sum256([]byte(value)); return hex.EncodeToString(sum[:]) }
	mihomoHash, smartDNSHash := digest("mihomo"), digest("smartdns")
	contract := smartDNSPerClientIngressContract{
		Generation: 42, MihomoSHA256: mihomoHash, SmartDNSSHA256: smartDNSHash,
		MappingSHA256: digest(string(encoded)), Mappings: []smartDNSPerClientIngressMapping{mapping},
	}
	if err := validateSmartDNSPerClientGenerationArtifact(contract, 42, mihomoHash, smartDNSHash); err != nil {
		t.Fatalf("valid generation artifact rejected: %v", err)
	}
	if err := validateSmartDNSPerClientGenerationArtifact(contract, 43, mihomoHash, smartDNSHash); err == nil {
		t.Fatal("wrong generation accepted")
	}
	if err := validateSmartDNSPerClientGenerationArtifact(contract, 42, digest("other"), smartDNSHash); err == nil {
		t.Fatal("wrong Mihomo digest accepted")
	}
	contract.Mappings[0].ProxyName = "proxy-b"
	if err := validateSmartDNSPerClientGenerationArtifact(contract, 42, mihomoHash, smartDNSHash); err == nil {
		t.Fatal("mapping mutation accepted with stale artifact digest")
	}
}
