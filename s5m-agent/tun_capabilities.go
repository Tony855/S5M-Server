package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const linuxCAPNETADMIN = 12

// hasEffectiveLinuxCapability checks the process effective capability mask.
// TUN routing requires CAP_NET_ADMIN in the container, not on the host.
func hasEffectiveLinuxCapability(status []byte, capability uint) bool {
	if capability >= 64 {
		return false
	}
	for _, line := range strings.Split(string(status), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[0] != "CapEff:" {
			continue
		}
		mask, err := strconv.ParseUint(fields[1], 16, 64)
		if err != nil {
			return false
		}
		return mask&(uint64(1)<<capability) != 0
	}
	return false
}

// tunRuntimeSupported reports only capabilities available inside this
// container. It never attempts to configure host routes or firewall rules.
func tunRuntimeSupported() bool {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil || !hasEffectiveLinuxCapability(status, linuxCAPNETADMIN) {
		return false
	}
	info, err := os.Stat("/dev/net/tun")
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	device, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if err != nil {
		return false
	}
	_ = device.Close()
	return true
}

// normalizeMihomoTUNForRuntime preserves the Master policy payload while
// disabling only the container runtime copy when TUN is unavailable. If the
// Master switch is off, or the container supports TUN, the bytes are untouched.
func normalizeMihomoTUNForRuntime(data []byte, tunSupported bool) ([]byte, error) {
	if tunSupported {
		return data, nil
	}
	var config map[string]interface{}
	if err := yaml.Unmarshal(data, &config); err != nil {
		return nil, fmt.Errorf("parse Mihomo runtime YAML: %w", err)
	}
	if config == nil {
		return nil, fmt.Errorf("Mihomo runtime YAML root must be a mapping")
	}
	rawTUN, exists := config["tun"]
	if !exists {
		return data, nil
	}
	tun, ok := rawTUN.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("Mihomo tun config must be a mapping")
	}
	rawEnabled, exists := tun["enable"]
	if !exists {
		return nil, fmt.Errorf("Mihomo tun.enable is required")
	}
	enabled, ok := rawEnabled.(bool)
	if !ok {
		return nil, fmt.Errorf("Mihomo tun.enable must be a boolean")
	}
	if tunSupported || !enabled {
		return data, nil
	}
	for _, key := range []string{
		"auto-route",
		"auto-redirect",
		"auto-detect-interface",
		"dns-hijack",
		"route-exclude-address",
		"route-exclude-address6",
		"inet4-address",
		"inet6-address",
		"strict-route",
	} {
		delete(tun, key)
	}
	tun["enable"] = false
	config["tun"] = tun
	normalized, err := yaml.Marshal(config)
	if err != nil {
		return nil, fmt.Errorf("serialize TUN-compatible Mihomo runtime YAML: %w", err)
	}
	return normalized, nil
}


// controllerTUNNeedsCapabilityResync reports when a previously unsupported
// container can now honor the Master TUN switch. The controller snapshot is
// authoritative; only a true->runtime-false mismatch triggers a fresh fetch.
func controllerTUNNeedsCapabilityResync(controllerConfig, runtimeConfig []byte, tunSupported bool) bool {
	if !tunSupported || len(controllerConfig) == 0 || len(runtimeConfig) == 0 {
		return false
	}
	var controller, runtime map[string]interface{}
	if yaml.Unmarshal(controllerConfig, &controller) != nil || yaml.Unmarshal(runtimeConfig, &runtime) != nil {
		return false
	}
	controllerTUN, ok := controller["tun"].(map[string]interface{})
	if !ok || controllerTUN["enable"] != true {
		return false
	}
	runtimeTUN, ok := runtime["tun"].(map[string]interface{})
	if !ok {
		return false
	}
	return runtimeTUN["enable"] == false
}
