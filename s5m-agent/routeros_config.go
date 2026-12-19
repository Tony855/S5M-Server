package main

import (
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// isRouterOSRuntime is intentionally based on the image's explicit build-time
// environment marker, not a heuristic such as CPU architecture.
func isRouterOSRuntime() bool {
	return strings.TrimSpace(os.Getenv("S5M_ROUTEROS")) == "1"
}

// validateRouterOSYAMLKeys rejects ambiguous mappings, including nested ones.
// The visited set also makes recursive YAML aliases safe to inspect.
func validateRouterOSYAMLKeys(node *yaml.Node) error {
	visited := make(map[*yaml.Node]bool)
	var walk func(*yaml.Node) error
	walk = func(current *yaml.Node) error {
		if current == nil || visited[current] {
			return nil
		}
		visited[current] = true
		if current.Kind == yaml.AliasNode {
			return walk(current.Alias)
		}
		if current.Kind == yaml.MappingNode {
			seen := make(map[string]struct{}, len(current.Content)/2)
			for i := 0; i+1 < len(current.Content); i += 2 {
				key := current.Content[i]
				if key.Kind != yaml.ScalarNode {
					return fmt.Errorf("YAML mapping key 必须是标量")
				}
				if key.Tag == "!!merge" || key.Value == "<<" {
					return fmt.Errorf("不允许 YAML merge key，避免别名覆盖配置")
				}
				identity := key.Tag + "\x00" + key.Value
				if _, ok := seen[identity]; ok {
					return fmt.Errorf("YAML 存在重复键 %q", key.Value)
				}
				seen[identity] = struct{}{}
				if err := walk(current.Content[i+1]); err != nil {
					return err
				}
			}
			return nil
		}
		for _, child := range current.Content {
			if err := walk(child); err != nil {
				return err
			}
		}
		return nil
	}
	return walk(node)
}

// normalizeRouterOSRuntimeYAML applies the RouterOS capability boundary to a
// runtime copy of controller YAML. The exact controller payload is retained
// separately for WebSocket SHA-256 acknowledgement.
func normalizeRouterOSRuntimeYAML(data []byte) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("解析 YAML 失败: %w", err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("配置根节点必须是 YAML mapping")
	}
	if err := validateRouterOSYAMLKeys(&doc); err != nil {
		return nil, fmt.Errorf("配置包含歧义: %w", err)
	}

	var config map[string]interface{}
	if err := yaml.Unmarshal(data, &config); err != nil {
		return nil, fmt.Errorf("读取 RouterOS 运行配置失败: %w", err)
	}
	if config == nil {
		return nil, fmt.Errorf("RouterOS 运行配置为空")
	}

	rawTUN, tunExists := config["tun"]
	tun, ok := rawTUN.(map[string]interface{})
	if !ok {
		if tunExists {
			return nil, fmt.Errorf("tun 配置必须是 mapping")
		}
		tun = map[string]interface{}{}
	}
	blockedTUNKeys := map[string]bool{
		"auto-route": true,
		"auto-redirect": true,
		"auto-detect-interface": true,
		"dns-hijack": true,
		"route-exclude-address": true,
		"route-exclude-address6": true,
		"inet4-address": true,
		"inet6-address": true,
		"strict-route": true,
	}
	for key := range blockedTUNKeys {
		delete(tun, key)
	}
	tun["enable"] = false
	config["tun"] = tun

	rawDNS, dnsExists := config["dns"]
	dns, ok := rawDNS.(map[string]interface{})
	if !ok {
		if dnsExists {
			return nil, fmt.Errorf("Mihomo dns 配置必须是 mapping")
		}
		dns = map[string]interface{}{}
	}
	// Keep Mihomo's dataplane DNS listener enabled and stable for node DNS
	// traffic. The Agent control plane uses the independent platform resolver.
	dns["enable"] = true
	dns["listen"] = "127.0.0.1:5353"
	// RouterOS has no TUN route to consume synthetic Fake-IP answers. Use
	// redir-host so IPv4/IPv6 DNS responses contain the real destination IPs.
	dns["enhanced-mode"] = "redir-host"
	delete(dns, "fake-ip-range")
	delete(dns, "fake-ip-range6")
	dns["ipv6"] = true
	config["dns"] = dns
	config["ipv6"] = true

	if _, err := ensureV2NetDNSBootstrap(config); err != nil {
		return nil, fmt.Errorf("强制启用 RouterOS v2net.cc DNS 引导失败: %w", err)
	}
	ensureV2NetDirectRule(config)

	out, err := yaml.Marshal(config)
	if err != nil {
		return nil, fmt.Errorf("序列化 RouterOS 安全配置失败: %w", err)
	}
	return out, nil
}
