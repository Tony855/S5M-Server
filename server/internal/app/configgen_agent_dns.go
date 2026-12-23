package app

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// agentHasHealthySmartDNS reports whether the authenticated Agent heartbeat
// confirms that the combined image has a working local SmartDNS resolver.
// applyAgentNativeDNSPolicy derives the outgoing Agent config without mutating its persisted source.
func applyAgentNativeDNSPolicy(yml string, _ bool, _ ...bool) (string, error) {
	// SmartDNS is no longer a runtime capability. Always remove its generated
	// loopback listeners and routing exceptions, regardless of stale heartbeat
	// fields or legacy desired-state settings. Mihomo owns DNS resolution and
	// sends its configured encrypted upstreams through the proxy rules.
	result, err := routeAgentDNSFallbackIfSmartDNS(yml)
	if err != nil {
		return "", err
	}
	return setAgentDNSRespectRules(result)
}

func setAgentDNSRespectRules(yml string) (string, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(yml), &doc); err != nil { return "", fmt.Errorf("解析 Agent DNS 配置失败: %w", err) }
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode { return "", fmt.Errorf("Agent DNS 配置必须是 YAML 对象") }
	root := doc.Content[0]
	var dns *yaml.Node
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "dns" { dns = root.Content[i+1]; break }
	}
	if dns == nil {
		dns = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "dns"}, dns)
	}
	if dns.Kind != yaml.MappingNode { return "", fmt.Errorf("Agent dns 配置必须是 YAML 对象") }
	found := false
	for i := 0; i+1 < len(dns.Content); i += 2 {
		if dns.Content[i].Value == "respect-rules" {
			dns.Content[i+1] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"}
			found = true
			break
		}
	}
	if !found {
		dns.Content = append(dns.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "respect-rules"}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"})
	}
	if err := pinMihomoDNSUpstreamsToProxy(&doc); err != nil {
		return "", fmt.Errorf("固定 Agent DNS 上游代理出口失败: %w", err)
	}
	var out strings.Builder
	enc := yaml.NewEncoder(&out); enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil { return "", err }
	if err := enc.Close(); err != nil { return "", err }
	return out.String(), nil
}
