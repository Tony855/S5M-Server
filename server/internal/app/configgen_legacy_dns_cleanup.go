package app

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// Legacy SmartDNS listener cleanup is retained only to sanitize old persisted Agent YAML.
var legacyAgentDNSResolverValues = map[string]bool{
	"127.0.0.1:6053": true,
	"127.0.0.1:6054": true,
	"[::1]:6053": true,
	"[::1]:6054": true,
}

func isLegacyAgentDNSResolver(node *yaml.Node) bool {
	if node == nil || node.Kind != yaml.ScalarNode {
		return false
	}
	value := strings.TrimSpace(strings.Trim(node.Value, "\\\"'"))
	if schemeEnd := strings.Index(value, "://"); schemeEnd >= 0 {
		scheme := strings.ToLower(value[:schemeEnd])
		switch scheme {
		case "udp", "tcp", "tls", "quic", "http", "https":
			value = value[schemeEnd+3:]
			if pathStart := strings.IndexAny(value, "/?#"); pathStart >= 0 {
				value = value[:pathStart]
			}
		}
	}
	value = strings.TrimSpace(value)
	if legacyAgentDNSResolverValues[value] {
		return true
	}
	return strings.EqualFold(value, "localhost:6053") || strings.EqualFold(value, "localhost:6054")
}

func legacyDNSFallbackResolverNodesForKey(key string, domestic bool) []*yaml.Node {
	if key == "default-nameserver" || key == "proxy-server-nameserver" {
		return []*yaml.Node{
			{Kind: yaml.ScalarNode, Tag: "!!str", Value: "tls://223.5.5.5"},
			{Kind: yaml.ScalarNode, Tag: "!!str", Value: "tls://223.6.6.6"},
		}
	}
	return legacyDNSFallbackResolverNodes(domestic)
}

func legacyDNSFallbackResolverNodes(domestic bool) []*yaml.Node {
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

// removeLegacyAgentDNSResolverReferences removes retired local resolver references,
// including the domestic nameserver-policy endpoint. A fallback of
// dns.nameserver alone is insufficient because nameserver-policy takes
// precedence for matching domains such as geosite:cn.
func removeLegacyAgentDNSResolverReferences(yml string) (string, error) {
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
		case "nameserver", "fallback", "default-nameserver", "proxy-server-nameserver":
			fallback := legacyDNSFallbackResolverNodesForKey(key, false)
			if value.Kind == yaml.ScalarNode && isLegacyAgentDNSResolver(value) {
				dns.Content[i+1] = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: fallback}
				changed = true
				continue
			}
			if value.Kind != yaml.SequenceNode {
				continue
			}
			kept := make([]*yaml.Node, 0, len(value.Content))
			removed := false
			for _, server := range value.Content {
				if isLegacyAgentDNSResolver(server) {
					removed = true
					continue
				}
				kept = append(kept, server)
			}
			if removed {
				if len(kept) == 0 {
					kept = fallback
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
				if policyServers.Kind == yaml.ScalarNode && isLegacyAgentDNSResolver(policyServers) {
					value.Content[j+1] = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: legacyDNSFallbackResolverNodesForKey("nameserver-policy", domestic)}
					changed = true
					continue
				}
				if policyServers.Kind != yaml.SequenceNode {
					continue
				}
				kept := make([]*yaml.Node, 0, len(policyServers.Content))
				removed, removedDomestic := false, false
				for _, server := range policyServers.Content {
					if isLegacyAgentDNSResolver(server) {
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
						kept = legacyDNSFallbackResolverNodesForKey("nameserver-policy", domestic || removedDomestic)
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

