package main

import (
	"fmt"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestNormalizeRouterOSRuntimeYAMLDisablesTUNAndHostRouting(t *testing.T) {
	input := []byte(`mode: rule
tun:
  enable: true
  stack: system
  auto-route: true
  auto-redirect: true
  auto-detect-interface: true
  dns-hijack:
    - any:53
  route-exclude-address:
    - 192.168.0.0/16
  route-exclude-address6:
    - fc00::/7
  inet6-address:
    - fd42:6b7c:8d9e:1::1/126
  strict-route: true
rules:
  - MATCH,DIRECT
`)
	got, err := normalizeRouterOSRuntimeYAML(input)
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	var config map[string]any
	if err := yaml.Unmarshal(got, &config); err != nil {
		t.Fatalf("decode: %v", err)
	}
	tun, ok := config["tun"].(map[string]any)
	if !ok {
		t.Fatalf("tun is not a mapping: %#v", config["tun"])
	}
	if tun["enable"] != false {
		t.Fatalf("tun.enable = %#v, want false; YAML: %s", tun["enable"], got)
	}
	for _, key := range []string{"auto-route", "auto-redirect", "auto-detect-interface", "dns-hijack", "route-exclude-address", "route-exclude-address6", "inet4-address", "inet6-address", "strict-route"} {
		if _, exists := tun[key]; exists {
			t.Errorf("unsafe RouterOS TUN option %q remains: %s", key, got)
		}
	}
	if tun["stack"] != "system" {
		t.Errorf("unrelated TUN field should be preserved, got %#v", tun["stack"])
	}
	if !strings.Contains(string(got), "MATCH,DIRECT") {
		t.Fatalf("unrelated rules were not preserved: %s", got)
	}
}

func TestNormalizeRouterOSRuntimeYAMLAddsDisabledTUNWhenMissing(t *testing.T) {
	got, err := normalizeRouterOSRuntimeYAML([]byte("mode: rule\nrules:\n  - MATCH,DIRECT\n"))
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	var config map[string]any
	if err := yaml.Unmarshal(got, &config); err != nil {
		t.Fatalf("decode: %v", err)
	}
	tun, ok := config["tun"].(map[string]any)
	if !ok || tun["enable"] != false {
		t.Fatalf("missing tun must become disabled mapping, got %#v", config["tun"])
	}
}

func TestNormalizeRouterOSRuntimeYAMLForcesAgentControlPlaneDNS(t *testing.T) {
	input := []byte(`ipv6: false
dns:
  enable: false
  ipv6: true
  listen: 0.0.0.0:53
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-range6: fd42:6b7c:8d9e::1/64
  nameserver-policy:
    bind.v2net.cc:
      - tls://223.5.5.5
      - tls://223.6.6.6
  fake-ip-filter-mode: whitelist
  fake-ip-filter: []
rules:
  - MATCH,PROXY
tun:
  enable: true
`)
	got, err := normalizeRouterOSRuntimeYAML(input)
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	var config map[string]any
	if err := yaml.Unmarshal(got, &config); err != nil {
		t.Fatalf("decode: %v", err)
	}

	dns, ok := config["dns"].(map[string]any)
	if !ok {
		t.Fatalf("dns is not a mapping: %#v", config["dns"])
	}
	if dns["enable"] != true {
		t.Fatalf("dns.enable = %#v, want true", dns["enable"])
	}
	if dns["listen"] != "127.0.0.1:5353" {
		t.Fatalf("dns.listen = %#v, want 127.0.0.1:5353", dns["listen"])
	}
	if dns["enhanced-mode"] != "redir-host" || dns["ipv6"] != true || config["ipv6"] != true {
		t.Fatalf("RouterOS DNS must preserve real IPv6 answers in redir-host mode: %#v", dns)
	}
	for _, key := range []string{"fake-ip-range", "fake-ip-range6"} {
		if _, exists := dns[key]; exists { t.Errorf("RouterOS DNS must not advertise an unroutable Fake-IP pool: %s", key) }
	}
	if dns["fake-ip-filter-mode"] != "blacklist" {
		t.Fatalf("dns.fake-ip-filter-mode = %#v, want blacklist", dns["fake-ip-filter-mode"])
	}
	policy, ok := dns["nameserver-policy"].(map[string]any)
	if !ok {
		t.Fatalf("dns.nameserver-policy is not a mapping: %#v", dns["nameserver-policy"])
	}
	if got := fmt.Sprint(policy["bind.v2net.cc"]); got != "[tls://223.5.5.5 tls://223.6.6.6]" {
		t.Fatalf("v2net.cc DNS policy = %s", got)
	}

	rules, ok := config["rules"].([]any)
	if !ok {
		t.Fatalf("rules is not an array: %#v", config["rules"])
	}
	rulePositions := map[string]int{}
	for i, raw := range rules {
		if rule, ok := raw.(string); ok {
			rulePositions[rule] = i
		}
	}
	for _, rule := range []string{
		"DOMAIN,bind.v2net.cc,DIRECT",
		"IP-CIDR,223.5.5.5/32,DIRECT,no-resolve",
		"IP-CIDR,223.6.6.6/32,DIRECT,no-resolve",
		"IP-CIDR,1.12.12.12/32,DIRECT,no-resolve",
		"IP-CIDR,120.53.53.53/32,DIRECT,no-resolve",
		"IP-CIDR6,2400:3200::1/128,DIRECT,no-resolve",
		"IP-CIDR6,2400:3200:baba::1/128,DIRECT,no-resolve",
	} {
		if _, exists := rulePositions[rule]; !exists {
			t.Errorf("required bootstrap rule %q missing: %s", rule, got)
		}
	}
	if rulePositions["DOMAIN-SUFFIX,v2net.cc,DIRECT"] >= rulePositions["MATCH,PROXY"] {
		t.Fatalf("controller direct rule must precede MATCH: %s", got)
	}
}

func TestNormalizeRouterOSRuntimeYAMLRejectsMalformedDNS(t *testing.T) {
	if _, err := normalizeRouterOSRuntimeYAML([]byte("dns: true\ntun:\n  enable: false\n")); err == nil {
		t.Fatal("expected non-mapping DNS config to be rejected")
	}
}

func TestNormalizeRouterOSRuntimeYAMLRejectsAmbiguousAndMalformedTUN(t *testing.T) {
	cases := []string{
		"tun:\n  enable: false\ntun:\n  enable: true\n",
		"tun:\n  enable: false\n  enable: true\n",
		"defaults: &defaults\n  enable: true\ntun:\n  <<: *defaults\n",
		"tun: true\n",
		"- not-a-root-mapping\n",
	}
	for _, input := range cases {
		if _, err := normalizeRouterOSRuntimeYAML([]byte(input)); err == nil {
			t.Errorf("expected unsafe YAML to be rejected: %q", input)
		}
	}
}

func TestIsRouterOSRuntimeUsesExplicitImageMarker(t *testing.T) {
	t.Setenv("S5M_ROUTEROS", "1")
	if !isRouterOSRuntime() {
		t.Fatal("RouterOS marker should enable capability guard")
	}
	t.Setenv("S5M_ROUTEROS", "0")
	if isRouterOSRuntime() {
		t.Fatal("non-RouterOS image must not enable RouterOS guard")
	}
}


func TestAgentRuntimeCapabilities(t *testing.T) {
	t.Setenv("S5M_ROUTEROS", "1")
	platform, tun := agentRuntimeCapabilities()
	if platform != "routeros_container" || tun {
		t.Fatalf("RouterOS capabilities = (%q, %v), want (routeros_container, false)", platform, tun)
	}
	t.Setenv("S5M_ROUTEROS", "0")
	platform, tun = agentRuntimeCapabilities()
	if platform != "linux_container" || !tun {
		t.Fatalf("Linux capabilities = (%q, %v), want (linux_container, true)", platform, tun)
	}
}
