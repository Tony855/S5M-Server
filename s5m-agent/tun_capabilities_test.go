package main

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestHasEffectiveLinuxCapability(t *testing.T) {
	status := []byte("Name:\ttest\nCapEff:\t0000000000001000\n")
	if !hasEffectiveLinuxCapability(status, linuxCAPNETADMIN) {
		t.Fatal("CAP_NET_ADMIN bit should be detected")
	}
	if hasEffectiveLinuxCapability(status, 13) {
		t.Fatal("unavailable capability must not be detected")
	}
	if hasEffectiveLinuxCapability([]byte("Name:\ttest\n"), linuxCAPNETADMIN) {
		t.Fatal("missing CapEff must fail closed")
	}
	if hasEffectiveLinuxCapability([]byte("CapEff:\tinvalid\n"), linuxCAPNETADMIN) {
		t.Fatal("malformed CapEff must fail closed")
	}
	if hasEffectiveLinuxCapability(status, 64) {
		t.Fatal("out-of-range capability must fail closed")
	}
}

func TestNormalizeMihomoTUNForRuntimePreservesMasterDisabledSwitch(t *testing.T) {
	input := []byte("mode: rule\ntun:\n  enable: false\n  auto-route: false\n")
	got, err := normalizeMihomoTUNForRuntime(input, false)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(input) {
		t.Fatalf("Master-disabled TUN config must remain byte-identical: %q", got)
	}
}

func TestNormalizeMihomoTUNForRuntimeDisablesOnlyRuntimeCopy(t *testing.T) {
	input := []byte("mode: rule\ntun:\n  enable: true\n  stack: system\n  auto-route: true\n  auto-redirect: true\n  dns-hijack:\n    - any:53\nrules:\n  - MATCH,PROXY\n")
	got, err := normalizeMihomoTUNForRuntime(input, false)
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]interface{}
	if err := yaml.Unmarshal(got, &config); err != nil {
		t.Fatal(err)
	}
	tun, ok := config["tun"].(map[string]interface{})
	if !ok || tun["enable"] != false {
		t.Fatalf("runtime TUN should be disabled: %#v", config["tun"])
	}
	for _, key := range []string{"auto-route", "auto-redirect", "dns-hijack"} {
		if _, exists := tun[key]; exists {
			t.Errorf("unsupported TUN option %q was retained", key)
		}
	}
	if tun["stack"] != "system" || !strings.Contains(string(got), "MATCH,PROXY") {
		t.Fatalf("unrelated Mihomo settings were not preserved: %s", got)
	}
	if !strings.Contains(string(input), "enable: true") {
		t.Fatal("normalization mutated the original Master payload")
	}
}

func TestNormalizeMihomoTUNForRuntimePreservesConfigWhenSupported(t *testing.T) {
	input := []byte("tun:\n  enable: true\n  auto-route: true\n")
	got, err := normalizeMihomoTUNForRuntime(input, true)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(input) {
		t.Fatalf("supported TUN config must remain byte-identical: %q", got)
	}
}

func TestNormalizeMihomoTUNForRuntimeRejectsMalformedTUNWhenUnsupported(t *testing.T) {
	if _, err := normalizeMihomoTUNForRuntime([]byte("tun: true\n"), false); err == nil {
		t.Fatal("expected malformed TUN mapping to be rejected")
	}
	if _, err := normalizeMihomoTUNForRuntime([]byte("- invalid-root\n"), false); err == nil {
		t.Fatal("expected non-mapping root to be rejected")
	}
}

func TestNormalizeMihomoTUNForRuntimeRejectsInvalidEnableType(t *testing.T) {
	for _, tunSupported := range []bool{false, true} {
		for _, input := range []string{
			"tun:\n  enable: \"true\"\n",
			"tun:\n  enable: 1\n",
			"tun:\n",
			"tun: true\n",
		} {
			if _, err := normalizeMihomoTUNForRuntime([]byte(input), tunSupported); err == nil {
				t.Errorf("tunSupported=%t: expected invalid tun config to fail closed: %q", tunSupported, input)
			}
		}
	}
}

func TestControllerTUNCapabilityResync(t *testing.T) {
	controller := []byte("tun:\n  enable: true\n")
	runtimeDisabled := []byte("tun:\n  enable: false\n")
	runtimeEnabled := []byte("tun:\n  enable: true\n")
	if !controllerTUNNeedsCapabilityResync(controller, runtimeDisabled, true) {
		t.Fatal("newly available TUN capability should force a controller config refresh")
	}
	if controllerTUNNeedsCapabilityResync(controller, runtimeDisabled, false) {
		t.Fatal("unsupported container must not repeatedly request the same controller config")
	}
	if controllerTUNNeedsCapabilityResync(controller, runtimeEnabled, true) {
		t.Fatal("already enabled runtime must not request a refresh")
	}
	if controllerTUNNeedsCapabilityResync([]byte("tun:\n  enable: false\n"), runtimeDisabled, true) {
		t.Fatal("Master-disabled TUN must not request a refresh")
	}
}
