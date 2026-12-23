package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func TestValidAgentWSConfigSnapshotVerifiesYAMLDigest(t *testing.T) {
	yaml := "dns:\n  enable: true\n  listen: 127.0.0.1:5353\n"
	sum := sha256.Sum256([]byte(yaml))
	digest := hex.EncodeToString(sum[:])
	base := map[string]any{
		"id": "cfg-1", "config_generation": uint64(7),
		"sha256": digest, "yaml": yaml,
	}
	encode := func(value map[string]any) json.RawMessage {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	transaction := agentWSConfigTransaction{
		ID: "cfg-1", Generation: 7, DesiredSHA256: digest,
		Payload: encode(base),
	}
	if !validAgentWSConfigSnapshot(transaction) {
		t.Fatal("valid Mihomo-only immutable snapshot must be accepted")
	}

	t.Run("yaml modified but declared digest unchanged", func(t *testing.T) {
		payload := map[string]any{}
		for k, v := range base {
			payload[k] = v
		}
		payload["yaml"] = yaml + "# tampered\n"
		transaction.Payload = encode(payload)
		if validAgentWSConfigSnapshot(transaction) {
			t.Fatal("snapshot with modified YAML and stale digest must be rejected")
		}
	})

	t.Run("yaml missing", func(t *testing.T) {
		payload := map[string]any{"id": "cfg-1", "config_generation": uint64(7), "sha256": digest}
		transaction.Payload = encode(payload)
		if validAgentWSConfigSnapshot(transaction) {
			t.Fatal("snapshot without immutable YAML must be rejected")
		}
	})

	t.Run("retired fields", func(t *testing.T) {
		for _, key := range []string{"smartdns_sha256", "smartdns_yaml", "ingress_contract"} {
			t.Run(key, func(t *testing.T) {
				payload := map[string]any{}
				for k, v := range base {
					payload[k] = v
				}
				payload[key] = map[string]any{"legacy": true}
				transaction.Payload = encode(payload)
				if validAgentWSConfigSnapshot(transaction) {
					t.Fatalf("snapshot unexpectedly accepted retired field %q", key)
				}
			})
		}
	})

	t.Run("declared digest mismatch", func(t *testing.T) {
		payload := map[string]any{}
		for k, v := range base {
			payload[k] = v
		}
		payload["sha256"] = strings.Repeat("a", 64)
		transaction.Payload = encode(payload)
		if validAgentWSConfigSnapshot(transaction) {
			t.Fatal("snapshot with mismatched declared digest must be rejected")
		}
	})
}

func TestLegacyAgentDNSCleanupMatchesTransportSchemesAcrossResolverFields(t *testing.T) {
	input := `dns:
  nameserver: ["udp://127.0.0.1:6053", "9.9.9.9"]
  fallback: ["https://[::1]:6054/dns-query"]
  default-nameserver: ["tcp://localhost:6053"]
  proxy-server-nameserver: ["tls://127.0.0.1:6054"]
  nameserver-policy:
    "geosite:cn": ["udp://localhost:6054"]
`
	got, err := removeLegacyAgentDNSResolverReferences(input)
	if err != nil {
		t.Fatal(err)
	}
	for _, stale := range []string{"6053", "6054", "localhost", "[::1]"} {
		if strings.Contains(got, stale) {
			t.Fatalf("legacy resolver %q survived cleanup: %s", stale, got)
		}
	}
	for _, want := range []string{
		"9.9.9.9",
		"https://dns.cloudflare.com/dns-query",
		"tls://223.5.5.5",
		"tls://223.6.6.6",
		"https://dns.alidns.com/dns-query",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("cleanup lost expected replacement or valid resolver %q: %s", want, got)
		}
	}
}
