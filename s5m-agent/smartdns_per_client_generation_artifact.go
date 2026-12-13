package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// validateSmartDNSPerClientGenerationArtifact binds the exact ingress mapping
// to the same immutable Mihomo/SmartDNS generation delivered in config.sync.
func validateSmartDNSPerClientGenerationArtifact(contract smartDNSPerClientIngressContract, generation uint64, mihomoSHA256, smartDNSSHA256 string) error {
	if generation == 0 || contract.Generation != generation {
		return fmt.Errorf("per-client mapping artifact generation does not match config.sync")
	}
	if !isLowerHexSHA256(contract.MihomoSHA256) || !isLowerHexSHA256(contract.SmartDNSSHA256) ||
		contract.MihomoSHA256 != strings.TrimSpace(mihomoSHA256) ||
		contract.SmartDNSSHA256 != strings.TrimSpace(smartDNSSHA256) {
		return fmt.Errorf("per-client mapping artifact config digests do not match config.sync")
	}
	if !isLowerHexSHA256(contract.MappingSHA256) || len(contract.Mappings) == 0 {
		return fmt.Errorf("per-client mapping artifact digest or mapping set is missing")
	}
	data, err := json.Marshal(contract.Mappings)
	if err != nil { return fmt.Errorf("marshal per-client mapping artifact: %w", err) }
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != contract.MappingSHA256 {
		return fmt.Errorf("per-client mapping artifact digest mismatch")
	}
	return nil
}

func isLowerHexSHA256(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) { return false }
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size
}
