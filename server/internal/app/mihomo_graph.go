package app

import (
	"fmt"
	"net/netip"
	"strings"

	"gopkg.in/yaml.v3"
)

var mihomoBuiltinPolicies = map[string]bool{
	"DIRECT": true, "REJECT": true, "REJECT-DROP": true,
	"PASS": true, "COMPATIBLE": true, "GLOBAL": true,
}

// validateMihomoProxyGraph validates the reference graph after managed and
// operator-owned sections have been merged. Mihomo's syntax checker catches
// malformed YAML, but it does not provide the policy guarantees required here:
// unique names, resolvable group members, acyclic group nesting, valid rule
// targets, and an isolated fail-closed SmartDNS egress route.
func validateMihomoProxyGraph(document string, requireSmartDNS bool) error {
	var root map[string]any
	if err := yaml.Unmarshal([]byte(document), &root); err != nil {
		return fmt.Errorf("解析 Mihomo 代理图失败: %w", err)
	}
	if len(root) == 0 {
		return fmt.Errorf("Mihomo 配置必须是非空对象")
	}
	subRules := make(map[string][]any)
	if rawSubRules, exists := root["sub-rules"]; exists && rawSubRules != nil {
		entries, ok := rawSubRules.(map[string]any)
		if !ok {
			return fmt.Errorf("Mihomo sub-rules 必须是对象")
		}
		for name, rawRules := range entries {
			name = strings.TrimSpace(name)
			ruleList, ok := rawRules.([]any)
			if name == "" || !ok || len(ruleList) == 0 {
				return fmt.Errorf("sub-rules 包含无效名称或空规则集 %q", name)
			}
			if _, exists := subRules[name]; exists {
				return fmt.Errorf("sub-rule 名称重复: %q", name)
			}
			subRules[name] = ruleList
		}
	}

	proxyNames := make(map[string]bool)
	proxies, proxiesOK := root["proxies"].([]any)
	if raw, exists := root["proxies"]; exists && raw != nil && !proxiesOK {
		return fmt.Errorf("Mihomo proxies 必须是数组")
	}
	for i, raw := range proxies {
		proxy, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("proxies[%d] 必须是对象", i)
		}
		name := strings.TrimSpace(fmt.Sprint(proxy["name"]))
		if name == "" || name == "<nil>" {
			return fmt.Errorf("proxies[%d] 名称不能为空", i)
		}
		if proxyNames[name] || mihomoBuiltinPolicies[strings.ToUpper(name)] {
			return fmt.Errorf("代理名称重复或占用内置策略: %q", name)
		}
		proxyNames[name] = true
	}

	providers := make(map[string]bool)
	if raw, exists := root["proxy-providers"]; exists && raw != nil {
		rawProviders, ok := raw.(map[string]any)
		if !ok { return fmt.Errorf("Mihomo proxy-providers 必须是对象") }
		for name := range rawProviders {
			name = strings.TrimSpace(name)
			if name == "" || providers[name] {
				return fmt.Errorf("proxy-provider 名称无效或重复: %q", name)
			}
			providers[name] = true
		}
	}

	groups := make(map[string]map[string]any)
	if raw, exists := root["proxy-groups"]; exists && raw != nil {
		rawGroups, ok := raw.([]any)
		if !ok { return fmt.Errorf("Mihomo proxy-groups 必须是数组") }
		for i, raw := range rawGroups {
			group, ok := raw.(map[string]any)
			if !ok {
				return fmt.Errorf("proxy-groups[%d] 必须是对象", i)
			}
			name := strings.TrimSpace(fmt.Sprint(group["name"]))
			if name == "" || name == "<nil>" {
				return fmt.Errorf("proxy-groups[%d] 名称不能为空", i)
			}
			if _, exists := groups[name]; exists || proxyNames[name] || mihomoBuiltinPolicies[strings.ToUpper(name)] {
				return fmt.Errorf("proxy-group 名称重复或与代理/内置策略冲突: %q", name)
			}
			groups[name] = group
		}
	}

	validTarget := func(name string) bool {
		return proxyNames[name] || groups[name] != nil || mihomoBuiltinPolicies[strings.ToUpper(name)]
	}
	edges := make(map[string][]string, len(groups))
	for name, group := range groups {
		if rawMembers, exists := group["proxies"]; exists {
			members, ok := rawMembers.([]any)
			if !ok {
				return fmt.Errorf("proxy-group %q 的 proxies 必须是数组", name)
			}
			seen := make(map[string]bool, len(members))
			for _, rawMember := range members {
				member, ok := rawMember.(string)
				if !ok || strings.TrimSpace(member) == "" {
					return fmt.Errorf("proxy-group %q 包含无效成员", name)
				}
				member = strings.TrimSpace(member)
				if seen[member] {
					return fmt.Errorf("proxy-group %q 包含重复成员 %q", name, member)
				}
				seen[member] = true
				if !validTarget(member) {
					return fmt.Errorf("proxy-group %q 引用了不存在的代理或分组 %q", name, member)
				}
				if groups[member] != nil {
					edges[name] = append(edges[name], member)
				}
			}
		}
		if rawUse, exists := group["use"]; exists {
			use, ok := rawUse.([]any)
			if !ok {
				return fmt.Errorf("proxy-group %q 的 use 必须是数组", name)
			}
			for _, rawProvider := range use {
				provider, ok := rawProvider.(string)
				if !ok || !providers[strings.TrimSpace(provider)] {
					return fmt.Errorf("proxy-group %q 引用了不存在的 proxy-provider %q", name, rawProvider)
				}
			}
		}
	}

	// A group cycle can make selection and fallback behavior ambiguous and
	// should be rejected before the configuration reaches Mihomo.
	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	state := make(map[string]int, len(groups))
	var visit func(string) error
	visit = func(name string) error {
		switch state[name] {
		case visiting:
			return fmt.Errorf("proxy-group 存在循环引用，涉及 %q", name)
		case visited:
			return nil
		}
		state[name] = visiting
		for _, child := range edges[name] {
			if err := visit(child); err != nil {
				return err
			}
		}
		state[name] = visited
		return nil
	}
	for name := range groups {
		if err := visit(name); err != nil {
			return err
		}
	}

	// A DNS egress group must never reach DIRECT, even indirectly through a
	// nested group. An unavailable proxy is represented by REJECT, not DIRECT.
	var reachesDirect func(string, map[string]bool) bool
	reachesDirect = func(name string, seen map[string]bool) bool {
		switch strings.ToUpper(strings.TrimSpace(name)) {
		case "DIRECT", "GLOBAL", "PASS", "COMPATIBLE":
			return true
		case "REJECT", "REJECT-DROP":
			return false
		}
		if seen[name] {
			return false
		}
		seen[name] = true
		for _, child := range edges[name] {
			if reachesDirect(child, seen) {
				return true
			}
		}
		group := groups[name]
		if group != nil {
			if members, ok := group["proxies"].([]any); ok {
				for _, raw := range members {
					if member, ok := raw.(string); ok && reachesDirect(strings.TrimSpace(member), seen) {
						return true
					}
				}
			}
		}
		return false
	}
	if groups["SMARTDNS-PROXY"] != nil && reachesDirect("SMARTDNS-PROXY", make(map[string]bool)) {
		return fmt.Errorf("SMARTDNS-PROXY 不能直接或间接包含 DIRECT 出口")
	}

	rules, ok := root["rules"].([]any)
	if !ok {
		return fmt.Errorf("Mihomo rules 必须是数组")
	}
	matchCount := 0
	matchIndex := -1
	smartDNSCount := 0
	smartDNSIndex := -1
	familyRouteIndexes := make(map[string]int, 2)
	bootstrapRouteIndexes := make(map[string]int, 2)
	bootstrapSOCKSRouteIndex := -1
	bootstrapSOCKSTarget := ""
	bootstrapDirectIndexes := make(map[string]int, 6)
	for i, raw := range rules {
		rule, ok := raw.(string)
		if !ok || strings.TrimSpace(rule) == "" {
			return fmt.Errorf("rules[%d] 必须是非空字符串", i)
		}
		trimmedRule := strings.TrimSpace(rule)
		if strings.HasPrefix(strings.ToUpper(trimmedRule), "IN-PORT,7891,") {
			parts := strings.Split(trimmedRule, ",")
			if len(parts) != 3 || strings.TrimSpace(parts[2]) == "" || bootstrapSOCKSRouteIndex >= 0 {
				return fmt.Errorf("SmartDNS 专用 SOCKS 7891 出口规则缺失、无效或重复")
			}
			bootstrapSOCKSRouteIndex = i
			bootstrapSOCKSTarget = strings.TrimSpace(parts[2])
			if strings.EqualFold(bootstrapSOCKSTarget, "DIRECT") ||
				(mihomoBuiltinPolicies[strings.ToUpper(bootstrapSOCKSTarget)] && !strings.EqualFold(bootstrapSOCKSTarget, "REJECT") && !strings.EqualFold(bootstrapSOCKSTarget, "REJECT-DROP")) {
				return fmt.Errorf("SmartDNS 专用 SOCKS 7891 出口不能使用不安全策略 %q", bootstrapSOCKSTarget)
			}
			if !validTarget(bootstrapSOCKSTarget) {
				return fmt.Errorf("SmartDNS 专用 SOCKS 7891 出口引用了不存在的代理 %q", bootstrapSOCKSTarget)
			}
			if groups[bootstrapSOCKSTarget] != nil && reachesDirect(bootstrapSOCKSTarget, make(map[string]bool)) {
				return fmt.Errorf("SmartDNS 专用 SOCKS 7891 出口 %q 可直接或间接到达 DIRECT", bootstrapSOCKSTarget)
			}
		}
		if network, target, ok := parseSmartDNSBootstrapRouteRule(rule); ok {
			if _, exists := bootstrapRouteIndexes[network]; exists { return fmt.Errorf("SmartDNS Bootstrap %s/53 路由规则重复", network) }
			bootstrapRouteIndexes[network] = i
			if strings.EqualFold(target, "DIRECT") { return fmt.Errorf("SmartDNS Bootstrap %s/53 出口不能使用 DIRECT", network) }
			if mihomoBuiltinPolicies[strings.ToUpper(target)] && !strings.EqualFold(target, "REJECT") && !strings.EqualFold(target, "REJECT-DROP") {
				return fmt.Errorf("SmartDNS Bootstrap %s/53 出口不能使用不安全的内置策略 %q", network, target)
			}
			if !validTarget(target) { return fmt.Errorf("SmartDNS Bootstrap %s/53 出口引用了不存在的代理 %q", network, target) }
			if groups[target] != nil && reachesDirect(target, make(map[string]bool)) { return fmt.Errorf("SmartDNS Bootstrap %s/53 出口 %q 可直接或间接到达 DIRECT", network, target) }
		}
		for _, required := range smartDNSBootstrapDirectRules() {
			if strings.EqualFold(trimmedRule, required) {
				if _, exists := bootstrapDirectIndexes[required]; exists {
					return fmt.Errorf("SmartDNS DNS bootstrap 直连规则重复: %q", required)
				}
				bootstrapDirectIndexes[required] = i
			}
		}
		parts := strings.Split(trimmedRule, ",")
		if family, target, ok := parseSmartDNSFamilyRouteRule(rule); ok {
			if _, exists := familyRouteIndexes[family]; exists {
				return fmt.Errorf("SmartDNS %s DoH 出口规则重复", family)
			}
			familyRouteIndexes[family] = i
			if strings.EqualFold(target, "DIRECT") ||
				(mihomoBuiltinPolicies[strings.ToUpper(target)] &&
					!strings.EqualFold(target, "REJECT") &&
					!strings.EqualFold(target, "REJECT-DROP")) {
				return fmt.Errorf("SmartDNS %s DoH 出口不能使用不安全的内置策略 %q", family, target)
			}
			if !validTarget(target) {
				return fmt.Errorf("SmartDNS %s DoH 出口引用了不存在的代理 %q", family, target)
			}
			if groups[target] != nil && reachesDirect(target, make(map[string]bool)) {
				return fmt.Errorf("SmartDNS %s DoH 出口 %q 可直接或间接到达 DIRECT", family, target)
			}
		}
		kind := strings.ToUpper(strings.TrimSpace(parts[0]))
		if kind == "MATCH" {
			matchCount++
			matchIndex = i
		}
		if kind == "PROCESS-NAME" && len(parts) >= 3 && strings.EqualFold(strings.TrimSpace(parts[1]), "smartdns") {
			smartDNSCount++
			smartDNSIndex = i
			target := strings.TrimSpace(parts[2])
			if strings.EqualFold(target, "DIRECT") {
				return fmt.Errorf("SmartDNS 进程路由不能指向 DIRECT")
			}
			if mihomoBuiltinPolicies[strings.ToUpper(target)] &&
				!strings.EqualFold(target, "REJECT") && !strings.EqualFold(target, "REJECT-DROP") {
				return fmt.Errorf("SmartDNS 进程路由不能使用可能继续匹配或绕过代理的内置策略 %q", target)
			}
			if !validTarget(target) {
				return fmt.Errorf("SmartDNS 进程路由引用了不存在的出口 %q", target)
			}
			if groups[target] != nil && reachesDirect(target, make(map[string]bool)) {
				return fmt.Errorf("SmartDNS 进程路由目标 %q 可直接或间接到达 DIRECT", target)
			}
		}
		targetIndex := mihomoRuleTargetIndex(parts)
		if targetIndex < 0 || targetIndex >= len(parts) {
			return fmt.Errorf("rules[%d] 缺少有效策略目标", i)
		}
		target := strings.TrimSpace(parts[targetIndex])
		if kind == "SUB-RULE" {
			if _, exists := subRules[target]; !exists {
				return fmt.Errorf("rules[%d] 引用了不存在的 sub-rule %q", i, target)
			}
		} else if target != "" && !validTarget(target) {
			return fmt.Errorf("rules[%d] 引用了不存在的策略或代理组 %q", i, target)
		}
	}
	// Validate every sub-rule's policy targets and reject recursive references.
	var visitSubRule func(string, map[string]bool) error
	visitSubRule = func(name string, visiting map[string]bool) error {
		if visiting[name] {
			return fmt.Errorf("sub-rule 存在循环引用，涉及 %q", name)
		}
		visiting[name] = true
		defer delete(visiting, name)
		for i, raw := range subRules[name] {
			rule, ok := raw.(string)
			if !ok || strings.TrimSpace(rule) == "" {
				return fmt.Errorf("sub-rules[%s][%d] 必须是非空字符串", name, i)
			}
			parts := strings.Split(strings.TrimSpace(rule), ",")
			kind := strings.ToUpper(strings.TrimSpace(parts[0]))
			targetIndex := mihomoRuleTargetIndex(parts)
			if targetIndex < 0 || targetIndex >= len(parts) {
				return fmt.Errorf("sub-rules[%s][%d] 缺少有效策略目标", name, i)
			}
			target := strings.TrimSpace(parts[targetIndex])
			if kind == "SUB-RULE" {
				if _, exists := subRules[target]; !exists {
					return fmt.Errorf("sub-rules[%s][%d] 引用了不存在的 sub-rule %q", name, i, target)
				}
				if err := visitSubRule(target, visiting); err != nil {
					return err
				}
			} else if !validTarget(target) {
				return fmt.Errorf("sub-rules[%s][%d] 引用了不存在的策略或代理组 %q", name, i, target)
			}
		}
		return nil
	}
	for name := range subRules {
		if err := visitSubRule(name, make(map[string]bool)); err != nil {
			return err
		}
	}

	if matchCount != 1 || matchIndex != len(rules)-1 {
		return fmt.Errorf("rules 必须且只能在末尾包含一条 MATCH 终止规则")
	}
	if len(familyRouteIndexes) > 0 && smartDNSCount == 0 {
		return fmt.Errorf("SmartDNS IPv4/IPv6 DoH 出口规则必须配有进程级 fail-closed fallback")
	}
	for family, index := range familyRouteIndexes {
		if index >= smartDNSIndex {
			return fmt.Errorf("SmartDNS %s DoH 出口规则必须位于进程级 fallback 之前", family)
		}
	}
	if smartDNSCount > 0 {
		// Only the exact controller bypasses and validated family-specific DoH
		// rules may precede the SmartDNS process fallback. Any business rule (GEOIP, DOMAIN-SUFFIX, SRC-IP-CIDR, etc.)
		// ahead of it could shadow DNS egress and inherit a DIRECT policy.
		seenControllerHost := false
		for i := 0; i < smartDNSIndex; i++ {
			preRule := strings.Split(strings.TrimSpace(rules[i].(string)), ",")
			kind := strings.ToUpper(strings.TrimSpace(preRule[0]))
			target := ""
			if len(preRule) >= 3 {
				target = strings.TrimSpace(preRule[2])
			}
			// Only a single exact hostname or host-address bypass may precede
			// SmartDNS. DOMAIN-SUFFIX is intentionally forbidden: even the
			// controller's parent domain would create a broad DIRECT escape.
			if _, _, ok := parseSmartDNSFamilyRouteRule(rules[i].(string)); ok {
				continue
			}
			if isSmartDNSBootstrapRouteRule(rules[i].(string)) || isSmartDNSBootstrapDirectRule(rules[i].(string)) {
				continue
			}
			if kind == "DOMAIN" && len(preRule) == 3 &&
				strings.TrimSpace(preRule[1]) != "" &&
				!strings.ContainsAny(strings.TrimSpace(preRule[1]), "*+/ ") &&
				strings.EqualFold(target, "DIRECT") && !seenControllerHost {
				seenControllerHost = true
				continue
			}
			if (kind == "IP-CIDR" || kind == "IP-CIDR6") && len(preRule) == 4 &&
				strings.EqualFold(target, "DIRECT") && strings.EqualFold(strings.TrimSpace(preRule[3]), "no-resolve") && !seenControllerHost {
				prefix, parseErr := netip.ParsePrefix(strings.TrimSpace(preRule[1]))
				if parseErr == nil && prefix.Bits() == prefix.Addr().BitLen() {
					seenControllerHost = true
					continue
				}
			}
			return fmt.Errorf("SmartDNS 进程路由之前存在非控制端例外规则 %q，可能覆盖 DNS 出口策略", strings.TrimSpace(rules[i].(string)))
		}
	}
	if smartDNSCount > 0 {
		if bootstrapSOCKSRouteIndex < 0 {
			return fmt.Errorf("SmartDNS 启用时必须包含 IN-PORT,7891 专用 SOCKS 代理出口规则")
		}
		if bootstrapSOCKSRouteIndex >= smartDNSIndex {
			return fmt.Errorf("SmartDNS 专用 SOCKS 7891 出口规则必须位于进程兜底之前")
		}
		for required, directIndex := range bootstrapDirectIndexes {
			if bootstrapSOCKSRouteIndex >= directIndex {
				return fmt.Errorf("SmartDNS 专用 SOCKS 7891 出口规则必须位于 DNS 直连例外之前: %q", required)
			}
		}
		_ = bootstrapSOCKSTarget
		for _, network := range []string{"udp", "tcp"} {
			index, exists := bootstrapRouteIndexes[network]
			if !exists { return fmt.Errorf("SmartDNS 启用时必须包含 %s/53 Bootstrap 强制出口规则", strings.ToUpper(network)) }
			if index >= smartDNSIndex { return fmt.Errorf("SmartDNS Bootstrap %s/53 规则必须位于进程兜底之前", strings.ToUpper(network)) }
			for family, familyIndex := range familyRouteIndexes {
				if index >= familyIndex { return fmt.Errorf("SmartDNS Bootstrap %s/53 规则必须位于 %s DoH 专用路由之前", strings.ToUpper(network), family) }
			}
			for required, directIndex := range bootstrapDirectIndexes {
				if index >= directIndex { return fmt.Errorf("SmartDNS Bootstrap %s/53 规则必须位于全局 DNS 直连例外之前: %q", strings.ToUpper(network), required) }
			}
		}
		for family, familyIndex := range familyRouteIndexes {
			for required, directIndex := range bootstrapDirectIndexes {
				if directIndex >= familyIndex { return fmt.Errorf("SmartDNS 全局 DNS 直连例外必须位于 %s DoH 专用路由之前: %q", family, required) }
			}
		}
		for _, required := range smartDNSBootstrapDirectRules() {
			if index, exists := bootstrapDirectIndexes[required]; exists && index >= smartDNSIndex {
				return fmt.Errorf("SmartDNS DNS 直连例外必须位于进程兜底之前: %q", required)
			}
		}
	}
	if requireSmartDNS {
		if smartDNSCount != 1 {
			return fmt.Errorf("SmartDNS 启用时必须且只能有一条 PROCESS-NAME,smartdns 路由，实际为 %d 条", smartDNSCount)
		}
		if smartDNSIndex < 0 || smartDNSIndex >= matchIndex {
			return fmt.Errorf("SmartDNS 进程路由必须位于最终 MATCH 规则之前")
		}
	}
	// Validate the endpoint inventory alongside the proxy graph. This keeps
	// malformed or insecure remote downloads out of every generated candidate.
	// Inventory is not authorization: providers and data sources remain routed-only.
	dnsUpstreams, err := ExtractMihomoDNSUpstreams(document)
	if err != nil {
		return fmt.Errorf("Mihomo DNS 上游语义校验失败: %w", err)
	}
	for _, endpoint := range dnsUpstreams {
		if endpoint.EndpointRole == "direct-upstream" {
			return fmt.Errorf("DNS 上游 %s 使用未授权直连出口；DNS 上游必须绑定代理或拒绝策略", endpoint.SourcePath)
		}
		// Application-query resolvers must not inherit business-mode MATCH,DIRECT
		// through #RULES. The managed normalizer pins nameserver/fallback/policy
		// endpoints to PROXY; when no proxy is configured, that group contains only REJECT.
		if !strings.HasPrefix(endpoint.SourcePath, "dns.nameserver[") &&
			!strings.HasPrefix(endpoint.SourcePath, "dns.fallback[") &&
			!strings.HasPrefix(endpoint.SourcePath, "dns.nameserver-policy[") {
			continue
		}
		// Generic templates/controller configs may deliberately use #RULES.
		// Every Agent config passes through pinMihomoDNSUpstreamsToProxy first,
		// which replaces rule inheritance with explicit PROXY/REJECT routing.
		if endpoint.RoutingIntent == "rules" {
			continue
		}
		if endpoint.RoutingIntent != "proxy" || endpoint.ProxyGroup == nil {
			return fmt.Errorf("DNS 上游 %s 未绑定明确的代理出口或 REJECT 策略", endpoint.SourcePath)
		}
		target := strings.TrimSpace(*endpoint.ProxyGroup)
		if strings.EqualFold(target, "REJECT") || strings.EqualFold(target, "REJECT-DROP") {
			continue
		}
		if mihomoBuiltinPolicies[strings.ToUpper(target)] {
			return fmt.Errorf("DNS 上游 %s 使用不安全内置策略 %q", endpoint.SourcePath, target)
		}
		if groups[target] != nil && reachesDirect(target, make(map[string]bool)) {
			return fmt.Errorf("DNS 上游 %s 的代理组 %q 可直接或间接到达 DIRECT", endpoint.SourcePath, target)
		}
		if !proxyNames[target] && groups[target] == nil {
			return fmt.Errorf("DNS 上游 %s 引用了不存在的代理出口 %q", endpoint.SourcePath, target)
		}
	}
	if _, err := ExtractMihomoEgressCandidates(document); err != nil {
		return fmt.Errorf("Mihomo 出口端点盘点失败: %w", err)
	}
	return nil
}
