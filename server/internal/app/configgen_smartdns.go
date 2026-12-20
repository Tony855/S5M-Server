package app

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// agentHasHealthySmartDNS reports whether the authenticated Agent heartbeat
// confirms that the combined image has a working local SmartDNS resolver.
func (a *App) agentHasHealthySmartDNS(machineCode string) bool {
	if strings.TrimSpace(machineCode) == "" {
		return false
	}
	// A successful explicit disable takes precedence over stale healthy telemetry.
	if desired, err := a.store.GetSetting("smartdns_enabled_" + machineCode); err == nil && desired == "false" {
		return false
	}
	value, err := a.store.GetSetting("agent_status_" + machineCode)
	if err != nil || strings.TrimSpace(value) == "" {
		return false
	}
	var status map[string]any
	if err := json.Unmarshal([]byte(value), &status); err != nil {
		return false
	}
	// A just-ACKed enable command already completed local UDP/TCP DNS probes.
	// Trust that verified result until a newer heartbeat supersedes it, avoiding
	// a stale "disabled" heartbeat reverting the just-applied Mihomo config.
	if desired, err := a.store.GetSetting("smartdns_enabled_" + machineCode); err == nil {
		if desired == "false" { return false }
		if desired == "true" {
			var result map[string]any
			if raw, readErr := a.store.GetSetting("agent_command_result_" + machineCode); readErr == nil &&
				json.Unmarshal([]byte(raw), &result) == nil &&
				result["type"] == "set_smartdns_enabled" && result["status"] == "success" && result["enabled"] == true {
				if updatedAt, ok := result["updated_at"].(float64); ok && updatedAt > 0 && updatedAt <= 9.0e15 {
					commandAge := time.Since(time.Unix(int64(updatedAt), 0))
					receivedAt, _ := status["received_at"].(float64)
					if commandAge >= -30*time.Second && commandAge <= agentWSHeartbeatTTL && updatedAt >= receivedAt {
						return true
					}
				}
			}
		}
	}
	// A stale healthy heartbeat must never keep the local SmartDNS endpoint
	// selected after an Agent disconnects or stops reporting health. Use the
	// server-stamped received_at field, not agent_lastseen (config requests also
	// update agent_lastseen and therefore cannot prove a fresh health report).
	receivedAt, ok := status["received_at"].(float64)
	if !ok || receivedAt <= 0 || receivedAt > 9.0e15 {
		return false
	}
	age := time.Since(time.Unix(int64(receivedAt), 0))
	if age > agentWSHeartbeatTTL || age < -30*time.Second {
		return false
	}
	// Primary SmartDNS health remains usable for legacy/custom configs that
	// intentionally lack the optional domestic listener. The separate
	// domestic capability check controls whether 6054 is injected.
	return status["smartdns_available"] == true &&
		status["smartdns_running"] == true &&
		status["smartdns_dns_healthy"] == true
}

func (a *App) agentSmartDNSDomesticListenerStatus(machineCode string) (bool, bool) {
	if strings.TrimSpace(machineCode) == "" { return false, false }
	value, err := a.store.GetSetting("agent_status_" + machineCode)
	if err == nil && strings.TrimSpace(value) != "" {
		var status map[string]any
		if json.Unmarshal([]byte(value), &status) == nil {
			if domestic, reported := status["smartdns_domestic_listener"].(bool); reported {
				return domestic, true
			}
		}
	}
	// A successful enable ACK proves that the Agent validated and probed both listeners.
	if desired, err := a.store.GetSetting("smartdns_enabled_" + machineCode); err == nil && desired == "true" {
		var result map[string]any
		if raw, readErr := a.store.GetSetting("agent_command_result_" + machineCode); readErr == nil &&
			json.Unmarshal([]byte(raw), &result) == nil &&
			result["type"] == "set_smartdns_enabled" && result["status"] == "success" && result["enabled"] == true {
			if updatedAt, ok := result["updated_at"].(float64); ok && updatedAt > 0 && updatedAt <= 9.0e15 {
				commandAge := time.Since(time.Unix(int64(updatedAt), 0))
				if commandAge >= -30*time.Second && commandAge <= agentWSHeartbeatTTL { return true, true }
			}
		}
	}
	return false, false
}

// applyAgentRuntimeDNS derives the outgoing Agent config without mutating its persisted source.
func applyAgentRuntimeDNS(yml string, smartDNSHealthy bool, domesticListener ...bool) (string, error) {
	var result string
	var err error
	if smartDNSHealthy {
		if len(domesticListener) > 0 {
			if domesticListener[0] {
				result, err = routeAgentDNSViaSmartDNSWithDomestic(yml)
			} else {
				// A new Agent explicitly reports that the domestic listener is
				// absent: keep primary SmartDNS, but restore domestic fallback DNS.
				var fallback string
				fallback, err = routeAgentDNSFallbackIfSmartDNS(yml)
				if err == nil { result, err = routeAgentDNSViaSmartDNS(fallback) }
			}
		} else {
			// Older Agent builds do not report the domestic listener capability.
			// Preserve their exact historical primary-only routing and policy.
			result, err = routeAgentDNSViaSmartDNS(yml)
		}
	} else {
		// Never leave the generated SmartDNS loopback as the only resolver when
		// SmartDNS is unhealthy. Preserve operator-selected nameservers otherwise.
		result, err = routeAgentDNSFallbackIfSmartDNS(yml)
	}
	if err != nil { return "", err }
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

// removeGeneratedSmartDNSProcessRules removes the complete SmartDNS-only
// routing chain when SmartDNS is unavailable/disabled: bootstrap DNS, family
// upstream routes, literal bootstrap exceptions, and the process fallback.
func removeGeneratedSmartDNSProcessRules(yml string) (string, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(yml), &doc); err != nil {
		return "", fmt.Errorf("解析 SmartDNS 规则清理配置失败: %w", err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return "", fmt.Errorf("SmartDNS 规则清理配置必须是 YAML 对象")
	}
	root := doc.Content[0]
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != "rules" { continue }
		rules := root.Content[i+1]
		if rules.Kind != yaml.SequenceNode {
			return "", fmt.Errorf("SmartDNS 规则清理配置的 rules 必须是数组")
		}
		kept := make([]*yaml.Node, 0, len(rules.Content))
		for _, rule := range rules.Content {
			if rule == nil { continue }
			if rule.Kind == yaml.ScalarNode {
				value := strings.TrimSpace(rule.Value)
				parts := strings.Split(value, ",")
				if len(parts) >= 2 &&
					strings.EqualFold(strings.TrimSpace(parts[0]), "PROCESS-NAME") &&
					strings.EqualFold(strings.TrimSpace(parts[1]), "smartdns") {
					continue
				}
				if isSmartDNSBootstrapRouteRule(value) ||
					isSmartDNSFamilyRouteRule(value) ||
					isSmartDNSBootstrapDirectRule(value) {
					continue
				}
			}
			kept = append(kept, rule)
		}
		rules.Content = kept
		break
	}
	out, err := yaml.Marshal(&doc)
	if err != nil { return "", fmt.Errorf("序列化 SmartDNS 规则清理配置失败: %w", err) }
	return string(out), nil
}
