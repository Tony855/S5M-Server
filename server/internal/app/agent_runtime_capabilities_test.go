package app

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestApplyAgentRuntimeCapabilitiesDisablesTUNOnlyForRouterOS(t *testing.T) {
	input := `mode: rule
ipv6: false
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
  inet6-address:
    - fd42:6b7c:8d9e:1::1/126
  strict-route: true
dns:
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-range6: fd42:6b7c:8d9e::1/64
rules:
  - MATCH,DIRECT
`
	got, err := applyAgentRuntimeCapabilities(input, map[string]any{
		"runtime_platform": "routeros_container",
		"tun_supported": false,
	})
	if err != nil {
		t.Fatalf("apply capability policy: %v", err)
	}
	var cfg map[string]any
	if err := yaml.Unmarshal([]byte(got), &cfg); err != nil {
		t.Fatalf("decode output: %v", err)
	}
	tun, ok := cfg["tun"].(map[string]any)
	if !ok || tun["enable"] != false {
		t.Fatalf("RouterOS TUN must be disabled: %#v", cfg["tun"])
	}
	for _, key := range []string{"auto-route", "auto-redirect", "auto-detect-interface", "dns-hijack", "route-exclude-address", "route-exclude-address6", "inet4-address", "inet6-address", "strict-route"} {
		if _, exists := tun[key]; exists {
			t.Errorf("unsafe RouterOS TUN option %q remains", key)
		}
	}
	if !strings.Contains(got, "MATCH,DIRECT") {
		t.Fatalf("unrelated routing rules were lost: %s", got)
	}
	var projected map[string]any
	if err := yaml.Unmarshal([]byte(got), &projected); err != nil { t.Fatalf("decode projected YAML: %v", err) }
	dns, ok := projected["dns"].(map[string]any)
	if !ok || dns["enhanced-mode"] != "redir-host" || dns["ipv6"] != true || dns["enable"] != true || dns["listen"] != "127.0.0.1:5353" || projected["ipv6"] != true {
		t.Fatalf("RouterOS DNS must use real-IP redir-host mode: %#v", projected["dns"])
	}
	for _, key := range []string{"fake-ip-range", "fake-ip-range6"} {
		if _, exists := dns[key]; exists { t.Errorf("RouterOS projection retained unsupported Fake-IP pool %q", key) }
	}
	if !strings.Contains(input, "enable: true") {
		t.Fatal("test input unexpectedly mutated")
	}
}

func TestApplyAgentRuntimeCapabilitiesLeavesLinuxYAMLUntouched(t *testing.T) {
	input := "tun:\n  enable: true\n  auto-route: true\n"
	got, err := applyAgentRuntimeCapabilities(input, map[string]any{
		"runtime_platform": "linux_container",
		"tun_supported": true,
	})
	if err != nil {
		t.Fatalf("apply Linux capability policy: %v", err)
	}
	if got != input {
		t.Fatalf("Linux YAML changed: got %q want %q", got, input)
	}
}

func TestApplyAgentRuntimeCapabilitiesFailsClosedOnInconsistentRouterOSReport(t *testing.T) {
	input := "tun:\n  enable: true\n"
	cases := []map[string]any{
		{"runtime_platform": "routeros_container"},
		{"runtime_platform": "routeros_container", "tun_supported": true},
	}
	for _, status := range cases {
		if _, err := applyAgentRuntimeCapabilities(input, status); err == nil {
			t.Errorf("expected inconsistent RouterOS capability report to fail: %#v", status)
		}
	}
}

func TestApplyAgentRuntimeCapabilitiesRejectsMalformedTUN(t *testing.T) {
	for _, input := range []string{"tun: true\n",
		"defaults: &defaults\n  enable: true\ntun:\n  <<: *defaults\n", "tun:\n  enable: false\n  enable: true\n"} {
		_, err := applyAgentRuntimeCapabilities(input, map[string]any{
			"runtime_platform": "routeros_container",
			"tun_supported": false,
		})
		if err == nil {
			t.Errorf("expected malformed/ambiguous TUN YAML to fail: %q", input)
		}
	}
}

func TestDecodeAgentRuntimeCapabilitySnapshotPreservesLegacyLinuxStatus(t *testing.T) {
	if status, err := decodeAgentRuntimeCapabilitySnapshot(""); err != nil || status != nil {
		t.Fatalf("empty legacy status should remain compatible: status=%#v err=%v", status, err)
	}
	raw := fmt.Sprintf(`{"received_at":%d,"mihomo_healthy":true}`, time.Now().Unix())
	status, err := decodeAgentRuntimeCapabilitySnapshot(raw)
	if err != nil {
		t.Fatalf("legacy Linux status without capability fields was rejected: %v", err)
	}
	if status["mihomo_healthy"] != true {
		t.Fatalf("legacy status was not preserved: %#v", status)
	}
}
func TestDecodeAgentRuntimeCapabilitySnapshotRejectsAmbiguousAndStaleJSON(t *testing.T) {
	now := time.Now().Unix()
	valid := fmt.Sprintf(`{"runtime_platform":"routeros_container","tun_supported":false,"received_at":%d}`, now)
	if _, err := decodeAgentRuntimeCapabilitySnapshot(valid); err != nil {
		t.Fatalf("valid fresh RouterOS capability snapshot rejected: %v", err)
	}
	invalid := []string{
		fmt.Sprintf(`{"runtime_platform":"routeros_container","runtime_platform":"linux_container","tun_supported":false,"received_at":%d}`, now),
		fmt.Sprintf(`{"runtime_platform":"routeros_container","Runtime_Platform":"linux_container","tun_supported":false,"received_at":%d}`, now),
		fmt.Sprintf(`{"runtime_platform":"routeros_container","tun_supported":false,"received_at":%d} {}`, now),
		fmt.Sprintf(`{"runtime_platform":"routeros_container","tun_supported":false,"received_at":%d}`, now-120),
		fmt.Sprintf(`{"runtime_platform":"routeros_container","tun_supported":false,"received_at":%d}`, now+60),
		fmt.Sprintf(`{"runtime_platform":"routeros_container","tun_supported":true,"received_at":%d}`, now),
		fmt.Sprintf(`{"runtime_platform":"routeros_container","received_at":%d}`, now),
		fmt.Sprintf(`{"runtime_platform":"unknown","tun_supported":false,"received_at":%d}`, now),
	}
	for _, raw := range invalid {
		if _, err := decodeAgentRuntimeCapabilitySnapshot(raw); err == nil {
			t.Errorf("unsafe capability snapshot unexpectedly accepted: %s", raw)
		}
	}
}
