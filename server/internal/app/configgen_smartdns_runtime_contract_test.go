package app

import (
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func decodeAgentDNSContract(t *testing.T, input string) map[string]any {
	t.Helper()
	var document map[string]any
	if err := yaml.Unmarshal([]byte(input), &document); err != nil {
		t.Fatalf("decode Agent config: %v\n%s", err, input)
	}
	dns, ok := document["dns"].(map[string]any)
	if !ok {
		t.Fatalf("dns section missing or invalid: %#v", document["dns"])
	}
	return dns
}

func TestApplyAgentRuntimeDNSSharedSmartDNSListenerContract(t *testing.T) {
	input := `dns:
  enable: true
  nameserver:
    - 127.0.0.1:6053
  nameserver-policy:
    geosite:cn: 127.0.0.1:6054
    +.internal:
      - https://internal-resolver.example.net/dns-query
  default-nameserver:
    - tls://223.5.5.5
    - tls://223.6.6.6
  proxy-server-nameserver:
    - tls://223.5.5.5
  fallback:
    - https://dns.google/dns-query
  fallback-filter:
    geoip: true
    geoip-code: CN
`

	t.Run("both listeners healthy", func(t *testing.T) {
		got, err := applyAgentRuntimeDNS(input, true, true)
		if err != nil {
			t.Fatalf("apply shared SmartDNS runtime: %v", err)
		}
		dns := decodeAgentDNSContract(t, got)
		nameservers, ok := dns["nameserver"].([]any)
		if !ok || len(nameservers) != 1 || nameservers[0] != "127.0.0.1:6053" {
			t.Fatalf("ordinary DNS must use shared listener 6053: %#v", dns["nameserver"])
		}
		policy, ok := dns["nameserver-policy"].(map[string]any)
		if !ok {
			t.Fatalf("nameserver-policy missing: %#v", dns["nameserver-policy"])
		}
		if got := policy["geosite:cn"]; got != "127.0.0.1:6054" {
			t.Fatalf("geosite:cn must use domestic listener 6054, got %#v", got)
		}
		if got := policy["+.internal"]; !reflect.DeepEqual(got, []any{"https://internal-resolver.example.net/dns-query#REJECT"}) {
			t.Fatalf("custom nameserver policy changed: %#v", got)
		}
		for _, key := range []string{"fallback", "fallback-filter"} {
			if _, exists := dns[key]; exists {
				t.Fatalf("healthy SmartDNS must not retain parallel %s: %#v", key, dns[key])
			}
		}
		for _, key := range []string{"default-nameserver", "proxy-server-nameserver"} {
			if _, exists := dns[key]; !exists {
				t.Fatalf("%s bootstrap resolver was removed", key)
			}
		}
	})

	t.Run("primary listener only", func(t *testing.T) {
		got, err := applyAgentRuntimeDNS(input, true, false)
		if err != nil {
			t.Fatalf("apply primary-only SmartDNS runtime: %v", err)
		}
		dns := decodeAgentDNSContract(t, got)
		nameservers := dns["nameserver"].([]any)
		if len(nameservers) != 1 || nameservers[0] != "127.0.0.1:6053" {
			t.Fatalf("ordinary DNS must retain primary listener 6053: %#v", nameservers)
		}
		policy := dns["nameserver-policy"].(map[string]any)
		domestic, ok := policy["geosite:cn"].([]any)
		if !ok || len(domestic) != 2 || domestic[0] != "https://dns.alidns.com/dns-query#REJECT" || domestic[1] != "https://doh.pub/dns-query#REJECT" {
			t.Fatalf("missing domestic encrypted fallback when 6054 is unavailable: %#v", policy["geosite:cn"])
		}
		if strings.Contains(got, "127.0.0.1:6054") {
			t.Fatalf("unavailable domestic listener 6054 remained in config:\n%s", got)
		}
	})

	t.Run("SmartDNS unhealthy", func(t *testing.T) {
		got, err := applyAgentRuntimeDNS(input, false, true)
		if err != nil {
			t.Fatalf("apply unhealthy SmartDNS fallback: %v", err)
		}
		dns := decodeAgentDNSContract(t, got)
		nameservers, ok := dns["nameserver"].([]any)
		if !ok || len(nameservers) != 2 || nameservers[0] != "https://dns.cloudflare.com/dns-query#REJECT" || nameservers[1] != "https://dns.google/dns-query#REJECT" {
			t.Fatalf("unhealthy SmartDNS must restore encrypted ordinary resolvers: %#v", dns["nameserver"])
		}
		policy := dns["nameserver-policy"].(map[string]any)
		domestic, ok := policy["geosite:cn"].([]any)
		if !ok || len(domestic) != 2 || domestic[0] != "https://dns.alidns.com/dns-query#REJECT" || domestic[1] != "https://doh.pub/dns-query#REJECT" {
			t.Fatalf("unhealthy SmartDNS must restore encrypted domestic resolvers: %#v", policy["geosite:cn"])
		}
		if strings.Contains(got, "127.0.0.1:6053") || strings.Contains(got, "127.0.0.1:6054") {
			t.Fatalf("unhealthy SmartDNS left a dead local listener reference:\n%s", got)
		}
		if _, exists := dns["fallback"]; !exists {
			t.Fatal("unhealthy SmartDNS must preserve configured fallback")
		}
		if _, exists := dns["fallback-filter"]; !exists {
			t.Fatal("unhealthy SmartDNS must preserve fallback-filter")
		}
	})
}
