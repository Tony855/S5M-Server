package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// smartDNSIngressMappingDigest hashes the ordered, canonical JSON mapping
// artifact shared by the Mihomo listener and SmartDNS upstream generators.
func smartDNSIngressMappingDigest(mappings []SmartDNSAgentIngressMapping) (string, error) {
	if len(mappings) == 0 { return "", fmt.Errorf("per-client 映射 artifact 不能为空") }
	data, err := json.Marshal(mappings)
	if err != nil { return "", err }
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}
