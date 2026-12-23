package app

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestValidAgentWSConfigSnapshotRejectsRetiredResolverPayload(t *testing.T) {
	base := map[string]any{
		"id": "cfg-1", "config_generation": uint64(7),
		"sha256": strings.Repeat("a", 64),
	}
	encode := func(value map[string]any) json.RawMessage {
		data, err := json.Marshal(value)
		if err != nil { t.Fatal(err) }
		return data
	}
	transaction := agentWSConfigTransaction{
		ID: "cfg-1", Generation: 7, DesiredSHA256: strings.Repeat("a", 64),
		Payload: encode(base),
	}
	if !validAgentWSConfigSnapshot(transaction) {
		t.Fatal("Mihomo-only immutable snapshot must be accepted")
	}
	for _, key := range []string{"smartdns_sha256", "smartdns_yaml", "ingress_contract"} {
		t.Run(key, func(t *testing.T) {
			payload := map[string]any{}
			for k, v := range base { payload[k] = v }
			payload[key] = map[string]any{"legacy": true}
			transaction.Payload = encode(payload)
			if validAgentWSConfigSnapshot(transaction) {
				t.Fatalf("snapshot unexpectedly accepted retired field %q", key)
			}
		})
	}
}
