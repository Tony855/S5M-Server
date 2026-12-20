package app

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// mihomoRuleTargetIndex returns the policy target field for a Mihomo rule.
// AND/OR/NOT/SUB-RULE rules contain nested commas, so their target is the
// final field; treating field 2 as the target corrupts nested conditions.
func mihomoRuleTargetIndex(parts []string) int {
	if len(parts) == 0 { return -1 }
	switch strings.ToUpper(strings.TrimSpace(parts[0])) {
	case "MATCH":
		return 1
	case "AND", "OR", "NOT", "SUB-RULE":
		return len(parts) - 1
	default:
		return 2
	}
}

func mergeManagedProxySections(customYAML, generatedYAML string) (string, error) {
	var customNode, generatedNode yaml.Node
	if err := yaml.Unmarshal([]byte(customYAML), &customNode); err != nil {
		return "", fmt.Errorf("节点 YAML 语法错误: %w", err)
	}
	if err := validateUniqueYAMLMappingKeys(&customNode); err != nil {
		return "", fmt.Errorf("节点 YAML 存在歧义: %w", err)
	}
	if err := yaml.Unmarshal([]byte(generatedYAML), &generatedNode); err != nil {
		return "", fmt.Errorf("生成的 YAML 无效: %w", err)
	}
	if err := validateUniqueYAMLMappingKeys(&generatedNode); err != nil {
		return "", fmt.Errorf("生成的 YAML 存在歧义: %w", err)
	}
	var customDoc map[string]any
	if err := yaml.Unmarshal([]byte(customYAML), &customDoc); err != nil {
		return "", fmt.Errorf("节点 YAML 语法错误: %w", err)
	}
	if len(customDoc) == 0 {
		return "", fmt.Errorf("节点 YAML 必须是非空映射")
	}

	var generatedDoc map[string]any
	if err := yaml.Unmarshal([]byte(generatedYAML), &generatedDoc); err != nil {
		return "", fmt.Errorf("生成的 YAML 无效: %w", err)
	}
	// The top-level Mihomo mode is managed: generated rules (including the
	// terminal MATCH policy) are only authoritative when Mihomo evaluates rules.
	if value, ok := generatedDoc["mode"]; ok {
		customDoc["mode"] = value
	}
	if value, ok := generatedDoc["proxies"]; ok {
		customDoc["proxies"] = value
	}
	mergedGroups, err := mergeManagedProxyGroupValues(customDoc["proxy-groups"], generatedDoc["proxy-groups"])
	if err != nil {
		return "", fmt.Errorf("合并代理组失败: %w", err)
	}
	if len(mergedGroups) > 0 {
		customDoc["proxy-groups"] = mergedGroups
	}
	mergedRules, err := mergeManagedRuleValues(customDoc["rules"], generatedDoc["rules"])
	if err != nil {
		return "", fmt.Errorf("合并自定义规则失败: %w", err)
	}
	// When no database-managed outbound group exists, custom YAML must not
	// retain references to the missing PROXY policy. Rewrite only policy targets
	// and group members to REJECT; never turn these routes into DIRECT.
	generatedGroups, _ := generatedDoc["proxy-groups"].([]any)
	generatedHasProxy := false
	for _, raw := range generatedGroups {
		if group, ok := raw.(map[string]any); ok && strings.EqualFold(strings.TrimSpace(fmt.Sprint(group["name"])), "PROXY") {
			generatedHasProxy = true
			break
		}
	}
	if !generatedHasProxy {
		for _, raw := range mergedGroups {
			group, ok := raw.(map[string]any)
			if !ok { continue }
			members, ok := group["proxies"].([]any)
			if !ok { continue }
			for i, member := range members {
				if name, ok := member.(string); ok && strings.EqualFold(strings.TrimSpace(name), "PROXY") {
					members[i] = "REJECT"
				}
			}
			group["proxies"] = members
		}
		for i, raw := range mergedRules {
			rule, ok := raw.(string)
			if !ok { continue }
			parts := strings.Split(rule, ",")
			if strings.EqualFold(strings.TrimSpace(parts[0]), "SUB-RULE") {
				continue // The final field names a sub-rule set, not a proxy target.
			}
			targetIndex := mihomoRuleTargetIndex(parts)
			if targetIndex >= 0 && targetIndex < len(parts) && strings.EqualFold(strings.TrimSpace(parts[targetIndex]), "PROXY") {
				parts[targetIndex] = "REJECT"
				mergedRules[i] = strings.Join(parts, ",")
			}
		}
	}
	mergedGroups, mergedRules, err = pruneDanglingProxyReferences(customDoc["proxies"], mergedGroups, mergedRules)
	if err != nil {
		return "", fmt.Errorf("清理失效代理引用失败: %w", err)
	}
	if len(mergedGroups) > 0 { customDoc["proxy-groups"] = mergedGroups }
	customDoc["rules"] = mergedRules
	merged, err := yaml.Marshal(customDoc)
	if err != nil {
		return "", fmt.Errorf("序列化节点 YAML 失败: %w", err)
	}
	// The merged config is consumed by Mihomo too. Enforce rule-aware DNS
	// routing here so custom/global fallback resolvers cannot bypass policy.
	mergedYAML, err := setAgentDNSRespectRules(string(merged))
	if err != nil {
		return "", fmt.Errorf("设置合并配置 DNS 规则路由失败: %w", err)
	}
	if err := validateMihomoProxyGraph(mergedYAML, false); err != nil {
		return "", fmt.Errorf("合并后的 Mihomo 代理图无效: %w", err)
	}
	return mergedYAML, nil
}

func pruneDanglingProxyReferences(proxiesValue, groupsValue, rulesValue any) ([]any, []any, error) {
	proxies, ok := proxiesValue.([]any)
	if !ok && proxiesValue != nil { return nil, nil, fmt.Errorf("生成的 proxies 必须是数组") }
	groups, ok := groupsValue.([]any)
	if !ok && groupsValue != nil { return nil, nil, fmt.Errorf("合并后的 proxy-groups 必须是数组") }
	rules, ok := rulesValue.([]any)
	if !ok && rulesValue != nil { return nil, nil, fmt.Errorf("合并后的 rules 必须是数组") }
	valid := map[string]bool{
		"DIRECT": true, "REJECT": true, "REJECT-DROP": true,
		"PASS": true, "COMPATIBLE": true, "GLOBAL": true,
	}
	for _, raw := range proxies {
		proxy, ok := raw.(map[string]any)
		if !ok { return nil, nil, fmt.Errorf("生成的 proxy 项必须是对象") }
		name, ok := proxy["name"].(string)
		if !ok || strings.TrimSpace(name) == "" { return nil, nil, fmt.Errorf("生成的 proxy 名称无效") }
		valid[name] = true
	}
	for _, raw := range groups {
		group, ok := raw.(map[string]any)
		if !ok { return nil, nil, fmt.Errorf("合并后的 proxy-group 项必须是对象") }
		name, ok := group["name"].(string)
		if !ok || strings.TrimSpace(name) == "" { return nil, nil, fmt.Errorf("合并后的 proxy-group 名称无效") }
		valid[name] = true
	}
	for _, raw := range groups {
		group := raw.(map[string]any)
		membersValue, exists := group["proxies"]
		if !exists { continue }
		members, ok := membersValue.([]any)
		if !ok { return nil, nil, fmt.Errorf("proxy-group %q 的 proxies 必须是数组", group["name"]) }
		kept := make([]any, 0, len(members))
		seen := make(map[string]bool, len(members))
		for _, member := range members {
			name, ok := member.(string)
			if !ok || strings.TrimSpace(name) == "" { return nil, nil, fmt.Errorf("proxy-group %q 包含无效成员", group["name"]) }
			name = strings.TrimSpace(name)
			if valid[name] && !seen[name] {
				seen[name] = true
				kept = append(kept, name)
			}
		}
		if len(kept) == 0 {
			// Provider-backed and include-all groups can obtain members dynamically.
			dynamic := false
			if use, ok := group["use"].([]any); ok && len(use) > 0 { dynamic = true }
			for _, key := range []string{"include-all", "include-all-proxies", "include-all-proxy-providers"} {
				if enabled, ok := group[key].(bool); ok && enabled { dynamic = true }
			}
			if !dynamic { kept = []any{"REJECT"} }
		}
		group["proxies"] = kept
	}
	for i, raw := range rules {
		rule, ok := raw.(string)
		if !ok || strings.TrimSpace(rule) == "" { return nil, nil, fmt.Errorf("合并后的规则必须是非空字符串") }
		parts := strings.Split(rule, ",")
		if strings.EqualFold(strings.TrimSpace(parts[0]), "SUB-RULE") {
			continue // Sub-rule names are validated against sub-rules, not proxy inventory.
		}
		targetIndex := mihomoRuleTargetIndex(parts)
		if targetIndex < 0 || len(parts) <= targetIndex { continue }
		target := strings.TrimSpace(parts[targetIndex])
		if !valid[target] {
			parts[targetIndex] = "REJECT"
			rules[i] = strings.Join(parts, ",")
		}
	}
	return groups, rules, nil
}

func mergeManagedProxyGroupValues(customValue, generatedValue any) ([]any, error) {
	var custom, generated []any
	if customValue != nil {
		var ok bool
		custom, ok = customValue.([]any)
		if !ok { return nil, fmt.Errorf("自定义 proxy-groups 必须是数组") }
	}
	if generatedValue != nil {
		var ok bool
		generated, ok = generatedValue.([]any)
		if !ok { return nil, fmt.Errorf("生成的 proxy-groups 必须是数组") }
	}
	merged := make([]any, 0, len(custom)+len(generated))
	seen := make(map[string]bool, len(custom)+len(generated))
	customGroupNames := make(map[string]bool, len(custom))
	for _, raw := range custom {
		if group, ok := raw.(map[string]any); ok {
			if name, ok := group["name"].(string); ok {
				customGroupNames[strings.TrimSpace(name)] = true
			}
		}
	}
	generatedProxyNames := make(map[string]bool)
	generatedHasProxyGroup := false
	for _, raw := range generated {
		group, ok := raw.(map[string]any)
		if !ok { continue }
		if group["name"] == "PROXY" { generatedHasProxyGroup = true }
		if members, ok := group["proxies"].([]any); ok {
			for _, member := range members {
				if name, ok := member.(string); ok && strings.TrimSpace(name) != "" {
					generatedProxyNames[name] = true
				}
			}
		}
	}
	for _, raw := range custom {
		group, ok := raw.(map[string]any)
		if !ok { return nil, fmt.Errorf("自定义 proxy-groups 项必须是对象") }
		name, ok := group["name"].(string)
		if !ok || strings.TrimSpace(name) == "" { return nil, fmt.Errorf("自定义 proxy-group 名称不能为空") }
		name = strings.TrimSpace(name)
		if seen[name] { return nil, fmt.Errorf("自定义 proxy-group 名称重复: %q", name) }
		// PROXY is database-managed. If this machine has no eligible
		// outbound proxies, discard a stale custom copy as well, or Mihomo
		// will still reject an empty group after the managed sections merge.
		if name == "PROXY" && !generatedHasProxyGroup {
			continue
		}
		seen[name] = true
		merged = append(merged, raw)
	}
	for _, raw := range generated {
		group, ok := raw.(map[string]any)
		if !ok { return nil, fmt.Errorf("生成的 proxy-groups 项必须是对象") }
		name, ok := group["name"].(string)
		if !ok || strings.TrimSpace(name) == "" { return nil, fmt.Errorf("生成的 proxy-group 名称不能为空") }
		name = strings.TrimSpace(name)
		if seen[name] {
			// Preserve operator-selected PROXY group options, but always inject the
			// current database-managed proxy nodes. Previously a custom group such
			// as "proxies: [DIRECT]" shadowed the generated group entirely, leaving
			// ordinary proxy selection with no real outbound nodes.
			if name == "PROXY" {
				for i, existing := range merged {
					current, ok := existing.(map[string]any)
					if !ok || current["name"] != "PROXY" {
						continue
					}
					generatedMembers, ok := group["proxies"].([]any)
					if !ok {
						return nil, fmt.Errorf("生成的 PROXY 分组缺少有效节点列表")
					}
					customMembers, ok := current["proxies"].([]any)
					if current["proxies"] != nil && !ok {
						return nil, fmt.Errorf("自定义 PROXY 分组的 proxies 必须是数组")
					}
					members := make([]any, 0, len(generatedMembers)+len(customMembers))
					memberSeen := make(map[string]bool, len(generatedMembers)+len(customMembers))
					// Generated proxy inventory is authoritative. Retain custom members
					// only when they still resolve to a generated proxy or a declared
					// custom group; otherwise deleted node names survive the merge and
					// Mihomo rejects the complete Agent configuration.
					for _, member := range generatedMembers {
						value, ok := member.(string)
						if !ok || strings.TrimSpace(value) == "" {
							return nil, fmt.Errorf("生成的 PROXY 分组成员必须是非空字符串")
						}
						if !memberSeen[value] {
							memberSeen[value] = true
							members = append(members, value)
						}
					}
					for _, member := range customMembers {
						value, ok := member.(string)
						if !ok || strings.TrimSpace(value) == "" {
							return nil, fmt.Errorf("PROXY 分组成员必须是非空字符串")
						}
						if strings.EqualFold(strings.TrimSpace(value), "DIRECT") {
							continue
						}
						if !generatedProxyNames[value] && !customGroupNames[value] {
							continue
						}
						if !memberSeen[value] {
							memberSeen[value] = true
							members = append(members, value)
						}
					}
					current["proxies"] = members
				merged[i] = current
				break
				}
				continue
			}
			if name == SmartDNSGroupName {
				// The fallback group is generated on every sync. Replace a prior
				// managed instance so membership tracks current enabled machine nodes,
				// but never overwrite an operator-owned group with a different shape.
				managed := false
				for i, existing := range merged {
					current, ok := existing.(map[string]any)
					if !ok || current["name"] != SmartDNSGroupName { continue }
					managed = (current["type"] == "fallback" || current["type"] == "url-test") &&
						(current["url"] == "https://ipv6.google.com/generate_204" || current["url"] == "https://www.gstatic.com/generate_204")
					if !managed { break }
					merged[i] = raw
					break
				}
				if managed { continue }
			}
			return nil, fmt.Errorf("proxy-group 名称冲突: %q", name)
		}
		seen[name] = true
		merged = append(merged, raw)
	}
	return merged, nil
}

func mergeManagedRuleValues(customValue, generatedValue any) ([]any, error) {
	generated, ok := generatedValue.([]any)
	if !ok {
		return nil, fmt.Errorf("生成的 rules 必须是数组")
	}
	var custom []any
	if customValue != nil {
		var valid bool
		custom, valid = customValue.([]any)
		if !valid {
			return nil, fmt.Errorf("自定义 rules 必须是数组")
		}
	}
	merged := make([]any, 0, len(generated)+len(custom))
	var terminal any
	terminalCount := 0
	for _, raw := range generated {
		rule, valid := raw.(string)
		if !valid || strings.TrimSpace(rule) == "" {
			return nil, fmt.Errorf("生成的规则必须是非空字符串")
		}
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(rule)), "MATCH,") {
			terminal = strings.TrimSpace(rule)
			terminalCount++
			continue
		}
		merged = append(merged, rule)
	}
	seen := make(map[string]bool, len(merged)+len(custom))
	for _, raw := range merged {
		seen[strings.TrimSpace(raw.(string))] = true
	}
	for _, raw := range custom {
		rule, valid := raw.(string)
		if !valid || strings.TrimSpace(rule) == "" {
			return nil, fmt.Errorf("自定义规则必须是非空字符串")
		}
		rule = strings.TrimSpace(rule)
		upper := strings.ToUpper(rule)
		parts := strings.Split(rule, ",")
		isSmartDNSProcessRule := len(parts) >= 2 &&
			strings.EqualFold(strings.TrimSpace(parts[0]), "PROCESS-NAME") &&
			strings.EqualFold(strings.TrimSpace(parts[1]), "smartdns")
		if strings.HasPrefix(upper, "MATCH,") || isSmartDNSProcessRule || seen[rule] {
			// The generated SmartDNS process route is authoritative. Do not
			// append stale custom rules such as PROCESS-NAME,smartdns,REJECT.
			continue
		}
		merged = append(merged, rule)
		seen[rule] = true
	}
	if terminalCount != 1 {
		return nil, fmt.Errorf("生成的 rules 必须且只能包含一条最终 MATCH 规则，实际为 %d 条", terminalCount)
	}
	merged = append(merged, terminal)
	return merged, nil
}
