package app

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// setAgentRuntimeYAMLScalar inserts or replaces a scalar mapping entry.
func setAgentRuntimeYAMLScalar(mapping *yaml.Node, key, value, tag string) {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			mapping.Content[i+1].Kind = yaml.ScalarNode
			mapping.Content[i+1].Tag = tag
			mapping.Content[i+1].Value = value
			mapping.Content[i+1].Content = nil
			return
		}
	}
	mapping.Content = append(mapping.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		&yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: value},
	)
}

// validateAgentRuntimeYAMLKeys rejects duplicate mapping keys before
// capability rewriting. yaml.v3's Node decoder preserves duplicates, so
// checking them here prevents ambiguous input from being normalized silently.
func validateAgentRuntimeYAMLKeys(node *yaml.Node) error {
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
					return fmt.Errorf("YAML mapping key must be a scalar")
				}
				if key.Tag == "!!merge" || key.Value == "<<" {
					return fmt.Errorf("YAML merge keys are not allowed in runtime capability YAML")
				}
				identity := key.Tag + "\x00" + key.Value
				if _, ok := seen[identity]; ok {
					return fmt.Errorf("YAML contains duplicate mapping key %q", key.Value)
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

// decodeAgentRuntimeCapabilitySnapshot accepts only a fresh, unambiguous
// authenticated heartbeat snapshot before it controls per-node runtime policy.
func decodeAgentRuntimeCapabilitySnapshot(raw string) (map[string]any, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	payload := []byte(raw)
	if err := rejectDuplicateAgentJSONMembers(payload); err != nil {
		return nil, fmt.Errorf("Agent runtime capability snapshot is ambiguous: %w", err)
	}
	var status map[string]any
	if err := json.Unmarshal(payload, &status); err != nil || status == nil {
		if err == nil {
			err = fmt.Errorf("snapshot must be a JSON object")
		}
		return nil, fmt.Errorf("decode Agent runtime capability snapshot: %w", err)
	}
	platformValue, platformPresent := status["runtime_platform"]
	tunValue, tunPresent := status["tun_supported"]
	if !platformPresent && !tunPresent {
		// Older Linux Agents predate the explicit capability fields. Preserve
		// their config sync; RouterOS still enforces TUN-off at its local apply
		// transaction boundary, independent of this optional projection.
		return status, nil
	}
	platform, platformOK := platformValue.(string)
	tunSupported, tunOK := tunValue.(bool)
	if !platformOK || !tunOK {
		return nil, fmt.Errorf("Agent runtime capability fields are missing or have invalid types")
	}
	if platform != strings.TrimSpace(platform) {
		return nil, fmt.Errorf("Agent runtime platform value is not canonical")
	}
	switch platform {
	case "routeros_container":
		if tunSupported {
			return nil, fmt.Errorf("RouterOS Agent reported TUN support inconsistently")
		}
	case "linux_container":
		if !tunSupported {
			return nil, fmt.Errorf("Linux Agent reported an unsupported TUN capability")
		}
	default:
		return nil, fmt.Errorf("Agent runtime platform is unknown")
	}
	receivedAt, ok := status["received_at"].(float64)
	if !ok || math.IsNaN(receivedAt) || math.IsInf(receivedAt, 0) || receivedAt <= 0 || receivedAt > 9.0e15 || math.Trunc(receivedAt) != receivedAt {
		return nil, fmt.Errorf("Agent runtime capability snapshot has no valid receive timestamp")
	}
	age := time.Since(time.Unix(int64(receivedAt), 0))
	if age > 90*time.Second || age < -30*time.Second {
		return nil, fmt.Errorf("Agent runtime capability snapshot is stale")
	}
	return status, nil
}

// applyAgentRuntimeCapabilities changes only the per-delivery YAML. The
// operator's saved node YAML remains untouched, so capability policy does not
// silently rewrite an independently managed node configuration.
func applyAgentRuntimeCapabilities(yml string, status map[string]any) (string, error) {
	if status == nil || status["runtime_platform"] != "routeros_container" {
		return yml, nil
	}
	if supported, ok := status["tun_supported"].(bool); !ok || supported {
		return "", fmt.Errorf("RouterOS Agent capability report is missing or inconsistent; refusing to send a TUN-enabled configuration")
	}

	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(yml), &doc); err != nil {
		return "", fmt.Errorf("parse RouterOS runtime YAML: %w", err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return "", fmt.Errorf("RouterOS runtime YAML root must be a mapping")
	}
	if err := validateAgentRuntimeYAMLKeys(&doc); err != nil {
		return "", fmt.Errorf("RouterOS runtime YAML is ambiguous: %w", err)
	}
	root := doc.Content[0]
	var tun *yaml.Node
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "tun" {
			tun = root.Content[i+1]
			break
		}
	}
	if tun == nil {
		tun = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		root.Content = append(root.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "tun"}, tun)
	}
	if tun.Kind != yaml.MappingNode {
		return "", fmt.Errorf("RouterOS TUN configuration must be a mapping")
	}
	blocked := map[string]bool{
		"auto-route": true, "auto-redirect": true,
		"auto-detect-interface": true, "dns-hijack": true,
		"route-exclude-address": true, "route-exclude-address6": true,
		"inet4-address": true, "inet6-address": true, "strict-route": true,
	}
	filtered := make([]*yaml.Node, 0, len(tun.Content))
	for i := 0; i+1 < len(tun.Content); i += 2 {
		key := tun.Content[i]
		if key.Kind != yaml.ScalarNode {
			return "", fmt.Errorf("RouterOS TUN mapping contains a non-scalar key")
		}
		if key.Value == "enable" || blocked[key.Value] {
			continue
		}
		filtered = append(filtered, key, tun.Content[i+1])
	}
	tun.Content = append(filtered,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "enable"},
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "false"})

	// RouterOS has no TUN route to consume synthetic Fake-IP addresses.
	// Project real A/AAAA answers instead of a Fake-IP pool the host cannot route.
	var dns *yaml.Node
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "dns" {
			dns = root.Content[i+1]
			break
		}
	}
	if dns == nil {
		dns = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		root.Content = append(root.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "dns"}, dns)
	}
	if dns.Kind != yaml.MappingNode {
		return "", fmt.Errorf("RouterOS DNS configuration must be a mapping")
	}
	// Keep Mihomo's dataplane DNS listener available on loopback and dual-stack;
	// Agent control-plane lookups use the independent platform resolver.
	setAgentRuntimeYAMLScalar(dns, "enable", "true", "!!bool")
	setAgentRuntimeYAMLScalar(dns, "listen", "127.0.0.1:5353", "!!str")
	setAgentRuntimeYAMLScalar(dns, "ipv6", "true", "!!bool")
	setAgentRuntimeYAMLScalar(root, "ipv6", "true", "!!bool")
	dnsFiltered := make([]*yaml.Node, 0, len(dns.Content))
	for i := 0; i+1 < len(dns.Content); i += 2 {
		key := dns.Content[i]
		if key.Kind != yaml.ScalarNode {
			return "", fmt.Errorf("RouterOS DNS mapping contains a non-scalar key")
		}
		if key.Value == "fake-ip-range" || key.Value == "fake-ip-range6" {
			continue
		}
		dnsFiltered = append(dnsFiltered, key, dns.Content[i+1])
	}
	dns.Content = dnsFiltered
	dnsModeFound := false
	for i := 0; i+1 < len(dns.Content); i += 2 {
		if dns.Content[i].Value == "enhanced-mode" {
			dns.Content[i+1] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "redir-host"}
			dnsModeFound = true
			break
		}
	}
	if !dnsModeFound {
		dns.Content = append(dns.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "enhanced-mode"},
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "redir-host"})
	}
	encoded, err := yaml.Marshal(&doc)
	if err != nil {
		return "", fmt.Errorf("marshal RouterOS runtime YAML: %w", err)
	}
	return string(encoded), nil
}
