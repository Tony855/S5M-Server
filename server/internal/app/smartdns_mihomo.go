package app

import (
	"fmt"
	"net/netip"
	"strings"

	"gopkg.in/yaml.v3"
)

// smartDNSFamilyRouteRules creates optional, explicit TCP/443 routes before the
// shared process fallback. The destination address family, not the proxy
// server's own address family, determines which selected node receives a DoH
// connection.
func smartDNSFamilyRouteRules(plan SmartDNSRoutingPlan) []string {
	// Every DoH address family gets an explicit rule. An unset family is
	// deliberately rejected instead of falling through to the shared group,
	// whose members may not support that address family.
	ipv4Target := strings.TrimSpace(plan.IPv4ProxyName)
	if ipv4Target == "" {
		ipv4Target = "REJECT"
	}
	ipv6Target := strings.TrimSpace(plan.IPv6ProxyName)
	if ipv6Target == "" {
		ipv6Target = "REJECT"
	}
	return []string{
		"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/0))," + ipv4Target,
		"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0))," + ipv6Target,
	}
}

func isSmartDNSFamilyRouteRule(rule string) bool {
	rule = strings.TrimSpace(rule)
	return strings.HasPrefix(rule, "AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/0)),") ||
		strings.HasPrefix(rule, "AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0)),")
}

// smartDNSBootstrapRouteRules forces SmartDNS's plain-DNS bootstrap lookups
// through the selected proxy. REJECT is used when no proxy is available; these
// rules must precede the global literal-IP exceptions used by Mihomo itself.
func smartDNSBootstrapRouteRules(target string) []string {
	target = strings.TrimSpace(target)
	if target == "" { target = "REJECT" }
	return []string{
		"IN-PORT,7891," + target,
		"AND,((PROCESS-NAME,smartdns),(NETWORK,udp),(DST-PORT,53))," + target,
		"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,53))," + target,
	}
}

func parseSmartDNSBootstrapRouteRule(rule string) (network, target string, ok bool) {
	rule = strings.TrimSpace(rule)
	for _, item := range []struct{ network, prefix string }{
		{"udp", "AND,((PROCESS-NAME,smartdns),(NETWORK,udp),(DST-PORT,53)),"},
		{"tcp", "AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,53)),"},
	} {
		if strings.HasPrefix(rule, item.prefix) {
			target = strings.TrimSpace(strings.TrimPrefix(rule, item.prefix))
			return item.network, target, target != "" && !strings.Contains(target, ",")
		}
	}
	return "", "", false
}

func isSmartDNSBootstrapRouteRule(rule string) bool {
	rule = strings.TrimSpace(rule)
	return strings.HasPrefix(strings.ToUpper(rule), "IN-PORT,7891,") ||
		strings.HasPrefix(rule, "AND,((PROCESS-NAME,smartdns),(NETWORK,udp),(DST-PORT,53)),") ||
		strings.HasPrefix(rule, "AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,53)),")
}

func smartDNSBootstrapDirectRules() []string {
	return []string{
		"IP-CIDR,223.5.5.5/32,DIRECT,no-resolve",
		"IP-CIDR,223.6.6.6/32,DIRECT,no-resolve",
		"IP-CIDR,1.12.12.12/32,DIRECT,no-resolve",
		"IP-CIDR,120.53.53.53/32,DIRECT,no-resolve",
		"IP-CIDR6,2400:3200::1/128,DIRECT,no-resolve",
		"IP-CIDR6,2400:3200:baba::1/128,DIRECT,no-resolve",
	}
}

func isSmartDNSBootstrapDirectRule(rule string) bool {
	rule = strings.TrimSpace(rule)
	for _, required := range smartDNSBootstrapDirectRules() {
		if strings.EqualFold(rule, required) {
			return true
		}
	}
	return false
}

func parseSmartDNSFamilyRouteRule(rule string) (family, target string, ok bool) {
	rule = strings.TrimSpace(rule)
	for _, item := range []struct{ family, prefix string }{
		{"ipv4", "AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/0)),"},
		{"ipv6", "AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0)),"},
	} {
		if strings.HasPrefix(rule, item.prefix) {
			target = strings.TrimSpace(strings.TrimPrefix(rule, item.prefix))
			return item.family, target, target != "" && !strings.Contains(target, ",")
		}
	}
	return "", "", false
}

// applySmartDNSSharedFallback wires the validated shared routing plan into a
// generated Mihomo document. Legacy documents are returned byte-for-byte when
// the mode is not shared; per-client mode is deliberately not synthesized here.
func applySmartDNSSharedFallback(document string, plan SmartDNSRoutingPlan) (string, error) {
	if plan.Mode != SmartDNSProxyModeShared {
		return document, nil
	}
	if plan.Strategy != "" && plan.Strategy != SmartDNSStrategyFallback && plan.Strategy != SmartDNSStrategyURLTest && plan.Strategy != SmartDNSStrategySelect {
		return "", fmt.Errorf("SmartDNS shared proxy 策略无效: %q", plan.Strategy)
	}
	var root map[string]any
	if err := yaml.Unmarshal([]byte(document), &root); err != nil {
		return "", fmt.Errorf("解析 Mihomo YAML 失败: %w", err)
	}
	if len(root) == 0 {
		return "", fmt.Errorf("Mihomo YAML 必须是非空对象")
	}
	groups, _ := root["proxy-groups"].([]any)
	// Refuse to silently replace an operator-owned group with the reserved name.
	if plan.Strategy != SmartDNSStrategySelect {
	for _, raw := range groups {
		group, ok := raw.(map[string]any)
		if ok && group["name"] == SmartDNSGroupName {
			return "", fmt.Errorf("代理组名称 %q 已被占用", SmartDNSGroupName)
		}
	}
	}
	if len(plan.ProxyNames) > 0 && plan.Strategy != SmartDNSStrategySelect {
		proxies := make([]any, 0, len(plan.ProxyNames))
		for _, name := range plan.ProxyNames {
			if strings.TrimSpace(name) == "" {
				return "", fmt.Errorf("SmartDNS Fallback 代理名称不能为空")
			}
			proxies = append(proxies, name)
		}
		group := map[string]any{
			"name": SmartDNSGroupName,
			"type": plan.Strategy,
			"proxies": proxies,
		}
		// url-test continuously probes every eligible proxy and automatically
		// selects the lowest-latency healthy egress. fallback preserves ordered
		// failover, while select exposes a persistent operator-controlled choice.
		if plan.Strategy == SmartDNSStrategyURLTest || plan.Strategy == SmartDNSStrategyFallback {
			group["url"] = "https://www.gstatic.com/generate_204"
			group["interval"] = 30
			group["timeout"] = 5000
			group["lazy"] = false
			group["expected-status"] = 204
		}
		if plan.Strategy == SmartDNSStrategyURLTest {
			group["tolerance"] = 50
		}
		groups = append(groups, group)
		root["proxy-groups"] = groups
	}
	if plan.Strategy == SmartDNSStrategySelect && len(plan.ProxyNames) > 0 {
		foundSelectableProxyGroup := false
		for _, raw := range groups {
			group, ok := raw.(map[string]any)
			if !ok || group["name"] != "PROXY" { continue }
			if group["type"] != "select" {
				return "", fmt.Errorf("SmartDNS 手动出口模式要求 PROXY 分组类型为 select")
			}
			members, ok := group["proxies"].([]any)
			if !ok { return "", fmt.Errorf("PROXY 手动选择分组缺少有效节点列表") }
			memberSet := make(map[string]bool, len(members))
			for _, member := range members {
				if name, ok := member.(string); ok { memberSet[name] = true }
			}
			foundSelectableProxyGroup = true
			for _, name := range plan.ProxyNames {
				if !memberSet[name] {
					return "", fmt.Errorf("PROXY 手动选择分组缺少启用的代理 %q", name)
				}
			}
		}
		if !foundSelectableProxyGroup { return "", fmt.Errorf("SmartDNS 手动出口模式需要存在 PROXY 选择分组") }
	}

	rules, ok := root["rules"].([]any)
	if !ok {
		return "", fmt.Errorf("Mihomo rules 必须是数组")
	}
	replaced := false
	normalizedRules := make([]any, 0, len(rules))
	for i, raw := range rules {
		rule, ok := raw.(string)
		if !ok {
			return "", fmt.Errorf("Mihomo rules 第 %d 项不是字符串", i)
		}
		if isSmartDNSBootstrapRouteRule(rule) || isSmartDNSFamilyRouteRule(rule) || isSmartDNSBootstrapDirectRule(rule) {
			// Regenerate the managed DNS bootstrap and family routes below so
			// stale or duplicate copies cannot change first-match priority.
			continue
		}
		parts := strings.Split(rule, ",")
		if len(parts) >= 3 && strings.EqualFold(strings.TrimSpace(parts[0]), "PROCESS-NAME") &&
			strings.EqualFold(strings.TrimSpace(parts[1]), "smartdns") {
			// Keep exactly one authoritative SmartDNS process route. Remove
			// stale duplicate rules such as PROCESS-NAME,smartdns,REJECT.
			if replaced {
				continue
			}
			target := plan.GroupName
			if target == "" { target = SmartDNSGroupName }
			if len(plan.ProxyNames) == 0 {
				target = "REJECT"
			}
			for _, bootstrapRule := range smartDNSBootstrapRouteRules(target) {
				normalizedRules = append(normalizedRules, bootstrapRule)
			}
			for _, directRule := range smartDNSBootstrapDirectRules() {
				normalizedRules = append(normalizedRules, directRule)
			}
			for _, familyRule := range smartDNSFamilyRouteRules(plan) {
				normalizedRules = append(normalizedRules, familyRule)
			}
			normalizedRules = append(normalizedRules, "PROCESS-NAME,smartdns,"+target)
			replaced = true
			continue
		}
		normalizedRules = append(normalizedRules, raw)
	}
	rules = normalizedRules
	if !replaced {
		// Return-to-China mode historically omitted the SmartDNS process rule
			// because DNS was expected to follow destination geography. Shared
		// SmartDNS mode explicitly selects one DNS egress group, so add its rule
		// after the controller/domain bypasses and before client/terminal rules.
		// Only the generated controller bypasses may precede this process rule.
		// Never skip arbitrary operator DOMAIN/IP-CIDR rules: doing so could let
		// a broad custom rule shadow the explicit SmartDNS egress policy.
		insertAt := 0
		// Only treat a directly following DOMAIN rule as the controller bypass
		// when the generated v2net.cc suffix bypass is present. An arbitrary
		// operator DOMAIN rule at the beginning must not be mistaken for it.
		controllerBypassPrefix := false
		if insertAt < len(rules) {
			if rule, ok := rules[insertAt].(string); ok &&
				strings.HasPrefix(strings.ToUpper(strings.TrimSpace(rule)), "DOMAIN-SUFFIX,V2NET.CC,DIRECT") {
				insertAt++
				controllerBypassPrefix = true
			}
		}
		if controllerBypassPrefix && insertAt < len(rules) {
			if rule, ok := rules[insertAt].(string); ok {
				upper := strings.ToUpper(strings.TrimSpace(rule))
				if strings.HasPrefix(upper, "DOMAIN,") && strings.HasSuffix(upper, ",DIRECT") {
					insertAt++
				}
			}
		}
		target := plan.GroupName
		if target == "" { target = SmartDNSGroupName }
		if len(plan.ProxyNames) == 0 { target = "REJECT" }
		bootstrapRouteRules := smartDNSBootstrapRouteRules(target)
		familyRules := smartDNSFamilyRouteRules(plan)
		bootstrapDirectRules := smartDNSBootstrapDirectRules()
		updatedRules := make([]any, 0, len(rules)+len(bootstrapRouteRules)+len(familyRules)+len(bootstrapDirectRules)+1)
		updatedRules = append(updatedRules, rules[:insertAt]...)
		for _, bootstrapRule := range bootstrapRouteRules { updatedRules = append(updatedRules, bootstrapRule) }
		for _, directRule := range bootstrapDirectRules { updatedRules = append(updatedRules, directRule) }
		for _, familyRule := range familyRules { updatedRules = append(updatedRules, familyRule) }
		updatedRules = append(updatedRules, "PROCESS-NAME,smartdns,"+target)
		updatedRules = append(updatedRules, rules[insertAt:]...)
		rules = updatedRules
	}
	root["rules"] = rules
	out, err := yaml.Marshal(root)
	if err != nil {
		return "", fmt.Errorf("序列化 SmartDNS Fallback 配置失败: %w", err)
	}
	return string(out), nil
}


// SmartDNSClientRuntimeMapping is the single resolved client-to-Mihomo
// listener assignment. DNS runtime generation must consume this exact mapping
// rather than independently allocating ports or deriving listener names.
type SmartDNSClientRuntimeMapping struct {
	ClientCIDR      string
	Family          string
	GroupName       string
	ProxyName       string
	ListenerName    string
	ListenerAddress string
	ListenerPort    int
}

func allocateSmartDNSFamilyListenerPort(preferred, start int, used map[int]bool) (int, error) {
	port := preferred
	if port == 0 {
		port = start
		for port <= 65535 && (used[port] || port == 6053 || port == 6054) { port++ }
	}
	if port < 1024 || port > 65535 || port == 6053 || port == 6054 || used[port] {
		return 0, fmt.Errorf("Mihomo SOCKS family listener port %d is invalid, reserved, or already in use", port)
	}
	used[port] = true
	return port, nil
}

func buildSmartDNSClientRuntimeMappings(plan SmartDNSRoutingPlan, usedPorts map[int]bool, usedNames map[string]bool) ([]SmartDNSClientRuntimeMapping, error) {
	if plan.Mode != SmartDNSProxyModePerClient || len(plan.Clients) == 0 {
		return nil, fmt.Errorf("SmartDNS per-client 映射计划为空或模式无效")
	}
	mappings := make([]SmartDNSClientRuntimeMapping, 0, len(plan.Clients)*2)
	for _, client := range plan.Clients {
		v4Proxy, v6Proxy := strings.TrimSpace(client.IPv4ProxyName), strings.TrimSpace(client.IPv6ProxyName)
		if v4Proxy == "" { v4Proxy = strings.TrimSpace(client.ProxyName) }
		if v6Proxy == "" { v6Proxy = strings.TrimSpace(client.ProxyName) }
		if v4Proxy == "" || v6Proxy == "" { return nil, fmt.Errorf("客户端 %s 缺少 IPv4/IPv6 代理节点", client.ClientCIDR) }
		v4Preferred := client.IPv4ListenPort
		if v4Preferred == 0 { v4Preferred = client.ListenPort }
		v4Port, err := allocateSmartDNSFamilyListenerPort(v4Preferred, 16000, usedPorts)
		if err != nil { return nil, fmt.Errorf("客户端 %s IPv4 Listener: %w", client.ClientCIDR, err) }
		v6Port, err := allocateSmartDNSFamilyListenerPort(client.IPv6ListenPort, 26000, usedPorts)
		if err != nil { return nil, fmt.Errorf("客户端 %s IPv6 Listener: %w", client.ClientCIDR, err) }
		groupName := fmt.Sprintf("s5m-smartdns-group-%d-%d", v4Port, v6Port)
		for _, item := range []struct{ family, proxy string; port int }{
			{"ipv4", v4Proxy, v4Port},
			{"ipv6", v6Proxy, v6Port},
		} {
			name := fmt.Sprintf("s5m-smartdns-%s-%d", item.family, item.port)
			if usedNames[name] { return nil, fmt.Errorf("Mihomo Listener 名称 %q 已被占用", name) }
			usedNames[name] = true
			mappings = append(mappings, SmartDNSClientRuntimeMapping{
				ClientCIDR: client.ClientCIDR, Family: item.family, GroupName: groupName,
				ProxyName: item.proxy, ListenerName: name, ListenerAddress: "127.0.0.1", ListenerPort: item.port,
			})
		}
	}
	return mappings, nil
}

 
// applySmartDNSPerClientListenersWithMappings returns the exact assignments
// serialized into Mihomo. SmartDNS generation must consume this returned slice;
// it must not allocate listener ports a second time.
func applySmartDNSPerClientListenersWithMappings(document string, plan SmartDNSRoutingPlan) (string, []SmartDNSClientRuntimeMapping, error) {
	updated, err := applySmartDNSPerClientListeners(document, plan)
	if err != nil {
		return "", nil, err
	}
	if plan.Mode != SmartDNSProxyModePerClient {
		return updated, nil, nil
	}
	var root map[string]any
	if err := yaml.Unmarshal([]byte(updated), &root); err != nil {
		return "", nil, fmt.Errorf("解析已生成的 Mihomo Listener 配置失败: %w", err)
	}
	listeners, ok := root["listeners"].([]any)
	if !ok || len(listeners) < len(plan.Clients)*2 {
		return "", nil, fmt.Errorf("生成后的 Mihomo Listener 数量不足")
	}
	managed := listeners[len(listeners)-len(plan.Clients)*2:]
	mappings := make([]SmartDNSClientRuntimeMapping, 0, len(plan.Clients))
	for i, raw := range managed {
		item, ok := raw.(map[string]any)
		if !ok {
			return "", nil, fmt.Errorf("生成的 Mihomo Listener %d 格式无效", i)
		}
		name, nameOK := item["name"].(string)
		address, addressOK := item["listen"].(string)
		proxy, proxyOK := item["proxy"].(string)
		port, portOK := item["port"].(int)
		if !nameOK || !addressOK || !proxyOK || !portOK {
			return "", nil, fmt.Errorf("生成的 Mihomo Listener %d 缺少有效映射字段", i)
		}
		clientIndex := i / 2
		family := "ipv4"
		if i%2 == 1 { family = "ipv6" }
		// The pair identity is copied from the deterministic listener port pair.
		// Re-read the matching generated listener pair to avoid deriving a proxy
		// or listener assignment independently from SmartDNS output.
		pairStart := clientIndex * 2
		pairV4 := listeners[len(listeners)-len(plan.Clients)*2+pairStart].(map[string]any)
		pairV6 := listeners[len(listeners)-len(plan.Clients)*2+pairStart+1].(map[string]any)
		v4Port, v4PortOK := pairV4["port"].(int)
		v6Port, v6PortOK := pairV6["port"].(int)
		if !v4PortOK || !v6PortOK { return "", nil, fmt.Errorf("generated family listener pair has invalid ports") }
		groupName := fmt.Sprintf("s5m-smartdns-group-%d-%d", v4Port, v6Port)
		mappings = append(mappings, SmartDNSClientRuntimeMapping{
			ClientCIDR: plan.Clients[clientIndex].ClientCIDR, Family: family, GroupName: groupName,
			ProxyName: proxy, ListenerName: name,
			ListenerAddress: address, ListenerPort: port,
		})
	}
	return updated, mappings, nil
}

// applySmartDNSPerClientListeners creates one loopback-only SOCKS listener per
// client mapping. Each listener is pinned directly to the selected Mihomo
// outbound; it never traverses the global rules or a shared proxy group.
func applySmartDNSPerClientListeners(document string, plan SmartDNSRoutingPlan) (string, error) {
	if plan.Mode != SmartDNSProxyModePerClient {
		return document, nil
	}
	if len(plan.Clients) == 0 || len(plan.ProxyNames) == 0 {
		return "", fmt.Errorf("SmartDNS per-client 缺少客户端映射或可用代理")
	}
	allowed := make(map[string]bool, len(plan.ProxyNames))
	for _, name := range plan.ProxyNames {
		if strings.TrimSpace(name) == "" {
			return "", fmt.Errorf("SmartDNS per-client 代理名称不能为空")
		}
		allowed[name] = true
	}
	var root map[string]any
	if err := yaml.Unmarshal([]byte(document), &root); err != nil {
		return "", fmt.Errorf("解析 Mihomo YAML 失败: %w", err)
	}
	if len(root) == 0 {
		return "", fmt.Errorf("Mihomo YAML 必须是非空对象")
	}
	proxies, ok := root["proxies"].([]any)
	if !ok {
		return "", fmt.Errorf("Mihomo proxies 必须是数组")
	}
	existingProxies := make(map[string]bool, len(proxies))
	for _, raw := range proxies {
		p, ok := raw.(map[string]any)
		if !ok { return "", fmt.Errorf("Mihomo proxies 包含无效项目") }
		if name, ok := p["name"].(string); ok { existingProxies[name] = true }
	}
	var listeners []any
	if rawListeners, exists := root["listeners"]; exists {
		var ok bool
		listeners, ok = rawListeners.([]any)
		if !ok {
			return "", fmt.Errorf("Mihomo listeners 必须是数组，拒绝覆盖现有配置")
		}
	}
	usedPorts := make(map[int]bool, len(listeners))
	usedNames := make(map[string]bool, len(listeners))
	for index, raw := range listeners {
		item, ok := raw.(map[string]any)
		if !ok {
			return "", fmt.Errorf("Mihomo listeners 第 %d 项不是对象", index)
		}
		if name, exists := item["name"]; exists {
			value, ok := name.(string)
			if !ok || strings.TrimSpace(value) == "" {
				return "", fmt.Errorf("Mihomo listeners 第 %d 项名称无效", index)
			}
			if usedNames[value] {
				return "", fmt.Errorf("Mihomo Listener 名称 %q 重复", value)
			}
			usedNames[value] = true
		}
		if rawPort, exists := item["port"]; exists {
			var port int
			switch value := rawPort.(type) {
			case int:
				port = value
			case int64:
				port = int(value)
			case uint64:
				if value > 65535 { return "", fmt.Errorf("Mihomo listeners 第 %d 项端口越界", index) }
				port = int(value)
			case float64:
				if value != float64(int(value)) { return "", fmt.Errorf("Mihomo listeners 第 %d 项端口不是整数", index) }
				port = int(value)
			default:
				return "", fmt.Errorf("Mihomo listeners 第 %d 项端口类型无效", index)
			}
			if port < 1 || port > 65535 {
				return "", fmt.Errorf("Mihomo listeners 第 %d 项端口越界", index)
			}
			if usedPorts[port] {
				return "", fmt.Errorf("Mihomo Listener 端口 %d 重复", port)
			}
			usedPorts[port] = true
		}
	}
	seenClientCIDRs := make(map[string]bool, len(plan.Clients))
	for _, client := range plan.Clients {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(client.ClientCIDR))
		if err != nil {
			return "", fmt.Errorf("客户端网段 %q 无效: %w", client.ClientCIDR, err)
		}
		canonicalCIDR := prefix.Masked().String()
		if seenClientCIDRs[canonicalCIDR] {
			return "", fmt.Errorf("客户端网段 %q 重复，拒绝生成重复出口 Listener", canonicalCIDR)
		}
		seenClientCIDRs[canonicalCIDR] = true
		v4Proxy := strings.TrimSpace(client.IPv4ProxyName)
		if v4Proxy == "" { v4Proxy = strings.TrimSpace(client.ProxyName) }
		v6Proxy := strings.TrimSpace(client.IPv6ProxyName)
		if v6Proxy == "" { v6Proxy = strings.TrimSpace(client.ProxyName) }
		if !allowed[v4Proxy] || !existingProxies[v4Proxy] {
			return "", fmt.Errorf("客户端 %s IPv4 DoH 代理 %q 未出现在当前 Mihomo 配置中", client.ClientCIDR, v4Proxy)
		}
		if !allowed[v6Proxy] || !existingProxies[v6Proxy] {
			return "", fmt.Errorf("客户端 %s IPv6 DoH 代理 %q 未出现在当前 Mihomo 配置中", client.ClientCIDR, v6Proxy)
		}
	}
	mappings, err := buildSmartDNSClientRuntimeMappings(plan, usedPorts, usedNames)
	if err != nil {
		return "", err
	}
	for _, mapping := range mappings {
		listeners = append(listeners, map[string]any{
			"name": mapping.ListenerName, "type": "socks", "listen": mapping.ListenerAddress,
			"port": mapping.ListenerPort, "udp": true, "proxy": mapping.ProxyName,
		})
	}
	root["listeners"] = listeners
	out, err := yaml.Marshal(root)
	if err != nil { return "", fmt.Errorf("序列化 Mihomo per-client Listener 失败: %w", err) }
	return string(out), nil
}

// buildSmartDNSPerClientRuntimeConfigs is the single orchestration entry point
// for an isolated per-client runtime. It validates the requested routes,
// allocates Mihomo loopback listeners once, then renders SmartDNS from the exact
// listener mappings returned by Mihomo. Callers must publish both documents
// through the Agent's joint config transaction; neither output is independently
// safe to activate.


// buildSmartDNSPerClientRuntimeConfigsWithIngress is used only after the
// Master-side readiness gate has validated the current Agent's exact ingress
// contract. It adds the 6055 listeners while preserving loopback 6053 service.



