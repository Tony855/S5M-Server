package app

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// SmartDNS DNS transforms are isolated here so runtime policy selection stays separate.
var smartDNSLoopbackResolverValues = map[string]bool{
	"127.0.0.1:6053": true,
	"127.0.0.1:6054": true,
	"[::1]:6053": true,
	"[::1]:6054": true,
}

func isSmartDNSLoopbackResolver(node *yaml.Node) bool {
	return node != nil && node.Kind == yaml.ScalarNode && smartDNSLoopbackResolverValues[strings.TrimSpace(node.Value)]
}

func fallbackResolverNodes(domestic bool) []*yaml.Node {
	values := []string{"https://dns.cloudflare.com/dns-query", "https://dns.google/dns-query"}
	if domestic {
		values = []string{"https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"}
	}
	nodes := make([]*yaml.Node, 0, len(values))
	for _, value := range values {
		nodes = append(nodes, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value})
	}
	return nodes
}

// routeAgentDNSFallbackIfSmartDNS removes every reference to the local SmartDNS
// listeners, including the domestic nameserver-policy endpoint. A fallback of
// dns.nameserver alone is insufficient because nameserver-policy takes
// precedence for matching domains such as geosite:cn.
func routeAgentDNSFallbackIfSmartDNS(yml string) (string, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(yml), &doc); err != nil {
		return "", fmt.Errorf("解析 Agent DNS 回退配置失败: %w", err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return "", fmt.Errorf("Agent DNS 回退配置必须是 YAML 对象")
	}
	root := doc.Content[0]
	var dns *yaml.Node
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "dns" {
			dns = root.Content[i+1]
			break
		}
	}
	if dns == nil || dns.Kind != yaml.MappingNode {
		return yml, nil
	}

	changed := false
	for i := 0; i+1 < len(dns.Content); i += 2 {
		key, value := dns.Content[i].Value, dns.Content[i+1]
		switch key {
		case "nameserver":
			if value.Kind == yaml.ScalarNode && isSmartDNSLoopbackResolver(value) {
				dns.Content[i+1] = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: fallbackResolverNodes(false)}
				changed = true
				continue
			}
			if value.Kind != yaml.SequenceNode {
				continue
			}
			kept := make([]*yaml.Node, 0, len(value.Content))
			removed := false
			for _, server := range value.Content {
				if isSmartDNSLoopbackResolver(server) {
					removed = true
					continue
				}
				kept = append(kept, server)
			}
			if removed {
				if len(kept) == 0 {
					kept = fallbackResolverNodes(false)
				}
				value.Content = kept
				changed = true
			}
		case "nameserver-policy":
			if value.Kind != yaml.MappingNode {
				continue
			}
			for j := 0; j+1 < len(value.Content); j += 2 {
				policyName, policyServers := strings.TrimSpace(value.Content[j].Value), value.Content[j+1]
				domestic := strings.EqualFold(policyName, "geosite:cn")
				if policyServers.Kind == yaml.ScalarNode && isSmartDNSLoopbackResolver(policyServers) {
					value.Content[j+1] = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: fallbackResolverNodes(domestic)}
					changed = true
					continue
				}
				if policyServers.Kind != yaml.SequenceNode {
					continue
				}
				kept := make([]*yaml.Node, 0, len(policyServers.Content))
				removed, removedDomestic := false, false
				for _, server := range policyServers.Content {
					if isSmartDNSLoopbackResolver(server) {
						removed = true
						if strings.Contains(server.Value, ":6054") {
							removedDomestic = true
						}
						continue
					}
					kept = append(kept, server)
				}
				if removed {
					if len(kept) == 0 {
						kept = fallbackResolverNodes(domestic || removedDomestic)
					}
					policyServers.Content = kept
					changed = true
				}
			}
		}
	}
	if !changed {
		return yml, nil
	}
	out, err := yaml.Marshal(&doc)
	if err != nil {
		return "", fmt.Errorf("序列化 Agent DNS 回退配置失败: %w", err)
	}
	return string(out), nil
}

// restoreAgentDNSNameserver restores only dns.nameserver from a freshly generated baseline.
// It is intentionally limited to the legacy SmartDNS-only value so operator DNS
// settings are never overwritten during ordinary config delivery.
func restoreAgentDNSNameserver(yml, fallbackYML string) (string, bool, error) {
	var currentDoc, fallbackDoc yaml.Node
	if err := yaml.Unmarshal([]byte(yml), &currentDoc); err != nil {
		return "", false, fmt.Errorf("解析现有 Agent DNS 配置失败: %w", err)
	}
	if err := yaml.Unmarshal([]byte(fallbackYML), &fallbackDoc); err != nil {
		return "", false, fmt.Errorf("解析基准 Agent DNS 配置失败: %w", err)
	}
	findMappingValue := func(root *yaml.Node, key string) *yaml.Node {
		if root == nil || len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode { return nil }
		mapping := root.Content[0]
		for i := 0; i+1 < len(mapping.Content); i += 2 {
			if mapping.Content[i].Value == key { return mapping.Content[i+1] }
		}
		return nil
	}
	currentDNS := findMappingValue(&currentDoc, "dns")
	fallbackDNS := findMappingValue(&fallbackDoc, "dns")
	if currentDNS == nil || currentDNS.Kind != yaml.MappingNode { return yml, false, nil }
	var currentNameserver *yaml.Node
	for i := 0; i+1 < len(currentDNS.Content); i += 2 {
		if currentDNS.Content[i].Value == "nameserver" { currentNameserver = currentDNS.Content[i+1]; break }
	}
	if currentNameserver == nil || currentNameserver.Kind != yaml.SequenceNode || len(currentNameserver.Content) != 1 ||
		currentNameserver.Content[0].Value != "127.0.0.1:6053" {
		return yml, false, nil
	}
	if fallbackDNS == nil || fallbackDNS.Kind != yaml.MappingNode {
		return "", false, fmt.Errorf("基准 Agent 配置缺少 dns 对象，拒绝保留失效的 SmartDNS 地址")
	}
	var fallbackNameserver *yaml.Node
	for i := 0; i+1 < len(fallbackDNS.Content); i += 2 {
		if fallbackDNS.Content[i].Value == "nameserver" { fallbackNameserver = fallbackDNS.Content[i+1]; break }
	}
	if fallbackNameserver == nil || fallbackNameserver.Kind != yaml.SequenceNode || len(fallbackNameserver.Content) == 0 {
		return "", false, fmt.Errorf("基准 Agent 配置缺少有效 dns.nameserver，拒绝保留失效的 SmartDNS 地址")
	}
	// The generated baseline now prefers SmartDNS. Legacy migration while
	// SmartDNS is unhealthy must restore independent bootstrap resolvers instead.
	if len(fallbackNameserver.Content) == 1 && fallbackNameserver.Content[0].Value == "127.0.0.1:6053" {
		fallbackNameserver = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: []*yaml.Node{
			{Kind: yaml.ScalarNode, Tag: "!!str", Value: "https://dns.cloudflare.com/dns-query"},
			{Kind: yaml.ScalarNode, Tag: "!!str", Value: "https://dns.google/dns-query"},
		}}
	}
	for i := 0; i+1 < len(currentDNS.Content); i += 2 {
		if currentDNS.Content[i].Value == "nameserver" {
			copyNode := *fallbackNameserver
			copyNode.Content = append([]*yaml.Node(nil), fallbackNameserver.Content...)
			currentDNS.Content[i+1] = &copyNode
			out, err := yaml.Marshal(&currentDoc)
			if err != nil { return "", false, fmt.Errorf("序列化恢复后的 Agent DNS 配置失败: %w", err) }
			return string(out), true, nil
		}
	}
	return yml, false, nil
}

// removeSmartDNSFallback disables Mihomo's parallel fallback pool while SmartDNS
// is healthy. SmartDNS owns DNS answer selection and caching in this mode; leaving
// fallback/fallback-filter active creates a second independent answer path and can
// bypass the configured SmartDNS upstream policy. The unhealthy-runtime path
// deliberately keeps its independent resolvers and does not call this helper.
func removeSmartDNSFallback(dns *yaml.Node) {
	if dns == nil || dns.Kind != yaml.MappingNode { return }
	kept := make([]*yaml.Node, 0, len(dns.Content))
	for i := 0; i+1 < len(dns.Content); i += 2 {
		key := dns.Content[i].Value
		if key == "fallback" || key == "fallback-filter" { continue }
		kept = append(kept, dns.Content[i], dns.Content[i+1])
	}
	dns.Content = kept
}

// routeAgentDNSViaSmartDNS changes only the ordinary nameserver list. Bootstrap
// and proxy-server DNS stay on literal IP resolvers to avoid resolver loops.
func routeAgentDNSViaSmartDNS(yml string) (string, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(yml), &doc); err != nil {
		return "", fmt.Errorf("解析 Agent DNS 配置失败: %w", err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return "", fmt.Errorf("Agent DNS 配置必须是 YAML 对象")
	}
	root := doc.Content[0]
	var dns *yaml.Node
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "dns" { dns = root.Content[i+1]; break }
	}
	if dns == nil || dns.Kind != yaml.MappingNode { return "", fmt.Errorf("Agent DNS 配置缺少 dns 对象") }
	removeSmartDNSFallback(dns)
	var nameserver *yaml.Node
	for i := 0; i+1 < len(dns.Content); i += 2 {
		if dns.Content[i].Value == "nameserver" { nameserver = dns.Content[i+1]; break }
	}
	local := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: []*yaml.Node{
		{Kind: yaml.ScalarNode, Tag: "!!str", Value: "127.0.0.1:6053"},
	}}
	if nameserver == nil {
		dns.Content = append(dns.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "nameserver"}, local)
	} else if nameserver.Kind != yaml.SequenceNode {
		return "", fmt.Errorf("dns.nameserver 必须是 YAML 列表")
	} else {
		for i := 0; i+1 < len(dns.Content); i += 2 {
			if dns.Content[i].Value == "nameserver" { dns.Content[i+1] = local; break }
		}
	}
	out, err := yaml.Marshal(&doc)
	if err != nil { return "", fmt.Errorf("序列化 Agent DNS 配置失败: %w", err) }
	return string(out), nil
}

func routeAgentDNSViaSmartDNSWithDomestic(yml string) (string, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(yml), &doc); err != nil {
		return "", fmt.Errorf("解析 Agent DNS 配置失败: %w", err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return "", fmt.Errorf("Agent DNS 配置必须是 YAML 对象")
	}
	root := doc.Content[0]
	var dns *yaml.Node
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "dns" { dns = root.Content[i+1]; break }
	}
	if dns == nil || dns.Kind != yaml.MappingNode {
		return "", fmt.Errorf("Agent DNS 配置缺少 dns 对象")
	}
	removeSmartDNSFallback(dns)
	setScalar := func(mapping *yaml.Node, key, value string) error {
		if mapping == nil || mapping.Kind != yaml.MappingNode { return fmt.Errorf("%s 必须是 YAML 对象", key) }
		for i := 0; i+1 < len(mapping.Content); i += 2 {
			if mapping.Content[i].Value == key {
				mapping.Content[i+1] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value}
				return nil
			}
		}
		mapping.Content = append(mapping.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value},
		)
		return nil
	}
	var nameserver *yaml.Node
	for i := 0; i+1 < len(dns.Content); i += 2 {
		if dns.Content[i].Value == "nameserver" { nameserver = dns.Content[i+1]; break }
	}
	localNameserver := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: []*yaml.Node{
		{Kind: yaml.ScalarNode, Tag: "!!str", Value: "127.0.0.1:6053"},
	}}
	if nameserver == nil {
		dns.Content = append(dns.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "nameserver"}, localNameserver)
	} else if nameserver.Kind != yaml.SequenceNode {
		return "", fmt.Errorf("dns.nameserver 必须是 YAML 列表")
	} else {
		for i := range dns.Content {
			if dns.Content[i].Value == "nameserver" { dns.Content[i+1] = localNameserver; break }
		}
	}
	var policy *yaml.Node
	for i := 0; i+1 < len(dns.Content); i += 2 {
		if dns.Content[i].Value == "nameserver-policy" { policy = dns.Content[i+1]; break }
	}
	if policy == nil {
		policy = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		dns.Content = append(dns.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "nameserver-policy"}, policy)
	}
	if policy.Kind != yaml.MappingNode {
		return "", fmt.Errorf("dns.nameserver-policy 必须是 YAML 对象")
	}
	if err := setScalar(policy, "geosite:cn", "127.0.0.1:6054"); err != nil { return "", err }
	out, err := yaml.Marshal(&doc)
	if err != nil { return "", fmt.Errorf("序列化 Agent SmartDNS DNS 配置失败: %w", err) }
	return string(out), nil
}


