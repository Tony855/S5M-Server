package main

import (
	"net"
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func readDefaultDNSConfig(t *testing.T, path string) (map[string]any, map[string]any, string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	dns, ok := root["dns"].(map[string]any)
	if !ok {
		t.Fatalf("%s: dns must be a mapping", path)
	}
	return root, dns, string(data)
}

func dnsConfigStrings(t *testing.T, value any, path string) []string {
	t.Helper()
	switch typed := value.(type) {
	case string:
		return []string{typed}
	case []any:
		values := make([]string, 0, len(typed))
		for index, item := range typed {
			text, ok := item.(string)
			if !ok || strings.TrimSpace(text) == "" {
				t.Fatalf("%s[%d] must be a non-empty string", path, index)
			}
			values = append(values, text)
		}
		return values
	default:
		t.Fatalf("%s must be a string or string sequence, got %T", path, value)
		return nil
	}
}

func assertDoTBootstrap(t *testing.T, dns map[string]any, key string) map[string]bool {
	t.Helper()
	values := dnsConfigStrings(t, dns[key], "dns."+key)
	if len(values) == 0 {
		t.Fatalf("dns.%s must not be empty", key)
	}
	addresses := make(map[string]bool, len(values))
	for _, value := range values {
		if !strings.HasPrefix(value, "tls://") || strings.ContainsAny(strings.TrimPrefix(value, "tls://"), "#/?") {
			t.Fatalf("dns.%s must contain only direct literal-IP DoT bootstrap endpoints, got %q", key, value)
		}
		address := strings.TrimPrefix(value, "tls://")
		if net.ParseIP(address) == nil {
			t.Fatalf("dns.%s endpoint must use a literal IP, got %q", key, value)
		}
		addresses[address] = true
	}
	return addresses
}

func assertFailClosedEncryptedQueryEndpoints(t *testing.T, value any, path string, allowedProtocols ...string) {
	t.Helper()
	values := dnsConfigStrings(t, value, path)
	if len(values) == 0 {
		t.Fatalf("%s must not be empty", path)
	}
	for _, endpoint := range values {
		if !strings.HasSuffix(endpoint, "#REJECT") {
			t.Fatalf("%s endpoint must explicitly fail closed before Master Apply, got %q", path, endpoint)
		}
		base := strings.TrimSuffix(endpoint, "#REJECT")
		allowed := false
		for _, protocol := range allowedProtocols {
			if strings.HasPrefix(base, protocol) {
				allowed = true
				break
			}
		}
		if !allowed {
			t.Fatalf("%s endpoint must use encrypted DoH/DoT, got %q", path, endpoint)
		}
	}
}

func TestDefaultMihomoDNSConfigsSeparateEncryptedBootstrapFromClientUpstreams(t *testing.T) {
	for _, tc := range []struct {
		name       string
		path       string
		wantTUN    bool
	}{
		{name: "linux", path: "default-config.yaml", wantTUN: true},
		{name: "routeros", path: "default-config-routeros.yaml", wantTUN: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, dns, raw := readDefaultDNSConfig(t, tc.path)
			if dns["enable"] != true || dns["respect-rules"] != true {
				t.Fatalf("DNS must be enabled and respect Mihomo routing rules: %#v", dns)
			}

			defaultBootstrap := assertDoTBootstrap(t, dns, "default-nameserver")
			proxyBootstrap := assertDoTBootstrap(t, dns, "proxy-server-nameserver")
			if len(defaultBootstrap) == 0 || len(proxyBootstrap) == 0 {
				t.Fatal("both bootstrap roles must have explicit literal-IP DoT endpoints")
			}

			assertFailClosedEncryptedQueryEndpoints(t, dns["nameserver"], "dns.nameserver", "https://", "tls://")
			assertFailClosedEncryptedQueryEndpoints(t, dns["fallback"], "dns.fallback", "https://", "tls://")

			if policies, ok := dns["nameserver-policy"].(map[string]any); ok {
				for domain, endpoints := range policies {
					assertFailClosedEncryptedQueryEndpoints(t, endpoints, "dns.nameserver-policy."+domain, "https://", "tls://")
				}
			}

			rules := dnsConfigStrings(t, root["rules"], "rules")
			if len(rules) == 0 || rules[len(rules)-1] != "MATCH,REJECT" {
				t.Fatalf("default config must end with MATCH,REJECT: %#v", rules)
			}
			for _, rule := range rules {
				if strings.Contains(rule, "6053") || strings.Contains(rule, "6054") {
					t.Fatalf("retired SmartDNS listener leaked into default config: %q", rule)
				}
			}
			if strings.Contains(raw, "127.0.0.1:6053") || strings.Contains(raw, "127.0.0.1:6054") {
				t.Fatal("retired SmartDNS resolver must not appear in default config")
			}

			tun, ok := root["tun"].(map[string]any)
			if !ok || tun["enable"] != tc.wantTUN {
				t.Fatalf("unexpected TUN mode for %s: %#v", tc.name, root["tun"])
			}
		})
	}
}
