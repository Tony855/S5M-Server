package app

import (
	"fmt"
	"net"
	"strings"

	"gopkg.in/yaml.v3"
)

// validateUniqueYAMLMappingKeys rejects ambiguous YAML mappings before policy
// normalization. yaml.Node intentionally preserves duplicate keys, while later
// decoders may choose a different duplicate value than mappingValue (first-wins).
// That discrepancy is unsafe for policy-controlled keys such as dns, tun and
// proxy-groups, so reject duplicates recursively before mutating the tree.
func validateUniqueYAMLMappingKeys(node *yaml.Node) error {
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
					return fmt.Errorf("YAML 映射键必须是标量")
				}
				identity := key.Tag + "\x00" + key.Value
				if _, exists := seen[identity]; exists {
					return fmt.Errorf("YAML 映射包含重复键 %q", key.Value)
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

// pinMihomoDNSUpstreamsToProxy keeps DNS transport independent from business
// routing modes. Public query upstreams are pinned to the managed PROXY group;
// when no proxy group exists they are pinned to REJECT. Bootstrap resolvers and
// the two Agent-local SmartDNS listeners are deliberately left untouched.
func pinMihomoDNSUpstreamsToProxy(root *yaml.Node) error {
	if root == nil || len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("Agent Mihomo 配置必须是 YAML 对象")
	}
	rootMap := root.Content[0]
	var find func(*yaml.Node, string) *yaml.Node
	find = func(mapping *yaml.Node, key string) *yaml.Node {
		visitedMappings := make(map[*yaml.Node]bool)
		var resolve func(*yaml.Node) *yaml.Node
		resolve = func(node *yaml.Node) *yaml.Node {
			seenAliases := make(map[*yaml.Node]bool)
			for node != nil && node.Kind == yaml.AliasNode && !seenAliases[node] {
				seenAliases[node] = true
				node = node.Alias
			}
			return node
		}
		var lookup func(*yaml.Node) *yaml.Node
		var searchMerge func(*yaml.Node) *yaml.Node
		searchMerge = func(node *yaml.Node) *yaml.Node {
			node = resolve(node)
			if node == nil { return nil }
			switch node.Kind {
			case yaml.MappingNode:
				return lookup(node)
			case yaml.SequenceNode:
				for _, item := range node.Content {
					if value := searchMerge(item); value != nil { return value }
				}
			}
			return nil
		}
		lookup = func(current *yaml.Node) *yaml.Node {
			current = resolve(current)
			if current == nil || visitedMappings[current] || current.Kind != yaml.MappingNode { return nil }
			visitedMappings[current] = true
			// Explicit keys override YAML merge keys.
			for i := 0; i+1 < len(current.Content); i += 2 {
				if current.Content[i].Value == key { return resolve(current.Content[i+1]) }
			}
			for i := 0; i+1 < len(current.Content); i += 2 {
				if current.Content[i].Value == "<<" {
					if value := searchMerge(current.Content[i+1]); value != nil { return value }
				}
			}
			return nil
		}
		return lookup(mapping)
	}
	dns := find(rootMap, "dns")
	if dns == nil { return nil }
	if dns.Kind != yaml.MappingNode { return fmt.Errorf("Agent dns 配置必须是 YAML 对象") }

	target := "REJECT"
	outboundNames := map[string]bool{"REJECT":true,"REJECT-DROP":true}
	for _, key := range []string{"proxies","proxy-groups"} {
		items := find(rootMap,key)
		if items == nil || items.Kind != yaml.SequenceNode { continue }
		for _, item := range items.Content {
			name := find(item,"name")
			if name == nil || name.Kind != yaml.ScalarNode { continue }
			value := strings.TrimSpace(name.Value)
			if value != "" { outboundNames[value] = true }
			if key == "proxy-groups" && value == "PROXY" { target = "PROXY" }
		}
	}

	if direct := find(dns,"direct-nameserver"); direct != nil {
		if direct.Kind != yaml.ScalarNode || strings.TrimSpace(direct.Value) != "" {
			return fmt.Errorf("dns.direct-nameserver 属于未授权直连上游，拒绝发布")
		}
	}
	visitedDNSNodes := make(map[*yaml.Node]bool)
	var pinValue func(*yaml.Node, string) error
	pinValue = func(node *yaml.Node, source string) error {
		if node == nil || visitedDNSNodes[node] { return nil }
		visitedDNSNodes[node] = true
		switch node.Kind {
		case yaml.AliasNode:
			return pinValue(node.Alias,source)
		case yaml.ScalarNode:
			value := strings.TrimSpace(node.Value)
			if value == "" { return fmt.Errorf("%s 不能为空",source) }
			if isMihomoLocalSmartDNSStub(value) { return nil }
			base, fragment, hasFragment := strings.Cut(value,"#")
			if base == "" { return fmt.Errorf("%s DNS endpoint 无效",source) }
			if strings.EqualFold(base,"system") || strings.HasPrefix(strings.ToLower(base),"dhcp://") {
				return fmt.Errorf("%s 不允许 system/DHCP DNS 别名",source)
			}
			if !strings.Contains(base,"://") { base = "udp://" + base }
			options := make([]string,0,1)
			routeSeen := false
			pinnedTarget := target
			if hasFragment {
				if fragment == "" { return fmt.Errorf("%s DNS endpoint modifier 不能为空",source) }
				for _, token := range strings.Split(fragment,"&") {
					if token == "" { return fmt.Errorf("%s DNS endpoint 存在空 modifier",source) }
					switch {
					case strings.EqualFold(token,"DIRECT"):
						return fmt.Errorf("%s DNS endpoint 不允许 #DIRECT 直连出口",source)
					case strings.EqualFold(token,"interface"):
						return fmt.Errorf("%s DNS endpoint 不允许未建模的 interface 路由",source)
					case strings.EqualFold(token,"RULES"), strings.EqualFold(token,"PROXY"), strings.EqualFold(token,"REJECT"), strings.EqualFold(token,"REJECT-DROP"), outboundNames[token]:
						if routeSeen { return fmt.Errorf("%s DNS endpoint 包含多个路由目标",source) }
						routeSeen = true
						if strings.EqualFold(token,"REJECT") || strings.EqualFold(token,"REJECT-DROP") { pinnedTarget = strings.ToUpper(token) }
					case strings.Contains(token,"="):
						if !strings.EqualFold(token,"h3=true") || len(options)>0 {
							return fmt.Errorf("%s DNS endpoint 包含不支持或重复的 modifier %q",source,token)
						}
						options = append(options,token)
					default:
						return fmt.Errorf("%s DNS endpoint 引用了未知路由目标或 modifier %q",source,token)
					}
				}
			}
			node.Value = base + "#" + pinnedTarget
			if len(options)>0 { node.Value += "&" + strings.Join(options,"&") }
			return nil
		case yaml.SequenceNode:
			for i,item := range node.Content {
				if err := pinValue(item,fmt.Sprintf("%s[%d]",source,i)); err != nil { return err }
			}
			return nil
		default:
			return fmt.Errorf("%s 必须是字符串或字符串数组",source)
		}
	}
	for _, key := range []string{"nameserver","fallback"} {
		if value := find(dns,key); value != nil {
			if err := pinValue(value,"dns."+key); err != nil { return err }
		}
	}
	if policy := find(dns,"nameserver-policy"); policy != nil {
		if policy.Kind != yaml.MappingNode { return fmt.Errorf("dns.nameserver-policy 必须是对象") }
		for i:=0;i+1<len(policy.Content);i+=2 {
			if err := pinValue(policy.Content[i+1],"dns.nameserver-policy["+policy.Content[i].Value+"]"); err != nil { return err }
		}
	}
	return nil
}

// normalizeAgentProxyConfig applies the Agent policy until the serialized YAML reaches a stable fixed point.
// This keeps persisted configuration and its SHA-256 stable across repeated WebSocket requests.
func normalizeAgentProxyConfig(yml string) (string, error) {
	current := yml
	for attempt := 0; attempt < 8; attempt++ {
		next, err := normalizeAgentProxyConfigOnce(current)
		if err != nil {
			return "", err
		}
		if next == current {
			return next, nil
		}
		current = next
	}
	return "", fmt.Errorf("Agent Mihomo 配置归一化未能在 8 次内收敛")
}

// normalizeAgentProxyConfigOnce performs one policy-normalization pass.
func normalizeAgentProxyConfigOnce(yml string) (string, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(yml), &doc); err != nil {
		return "", fmt.Errorf("解析 Agent Mihomo 配置失败: %w", err)
	}
	if err := validateUniqueYAMLMappingKeys(&doc); err != nil {
		return "", fmt.Errorf("Agent Mihomo 配置存在歧义: %w", err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return "", fmt.Errorf("Agent Mihomo 配置必须是 YAML 对象")
	}
	root := doc.Content[0]
	setScalar := func(mapping *yaml.Node, key, value, tag string) {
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
	mappingValue := func(mapping *yaml.Node, key string) *yaml.Node {
		for i := 0; i+1 < len(mapping.Content); i += 2 {
			if mapping.Content[i].Value == key {
				return mapping.Content[i+1]
			}
		}
		return nil
	}
	deleteKeys := map[string]bool{"mixed-port": true, "port": true, "redir-port": true, "tproxy-port": true, "listeners": true, "allow-lan": true, "bind-address": true, "external-controller": true}
	filtered := make([]*yaml.Node, 0, len(root.Content))
	for i := 0; i+1 < len(root.Content); i += 2 {
		if !deleteKeys[root.Content[i].Value] {
			filtered = append(filtered, root.Content[i], root.Content[i+1])
		}
	}
	root.Content = filtered
	// Keep the Agent proxy listener private to the container itself. Publishing
	// Keep the shared mixed listener and a separate loopback-only SOCKS listener.
	// SmartDNS Bootstrap uses only the dedicated SOCKS port; it is never published.
	setScalar(root, "mixed-port", "7890", "!!int")
	setScalar(root, "socks-port", "7891", "!!int")
	setScalar(root, "allow-lan", "false", "!!bool")
	setScalar(root, "bind-address", "127.0.0.1", "!!str")
	setScalar(root, "external-controller", "127.0.0.1:8088", "!!str")
	// PROCESS-NAME rules route SmartDNS DoT sockets through the selected proxy.
	setScalar(root, "find-process-mode", "strict", "!!str")
	// Preserve AAAA answers end-to-end; TUN auto-route handles IPv6 traffic.
	setScalar(root, "ipv6", "true", "!!bool")

	// Keep the controller's own hostname out of fake-IP answers to avoid breaking
	// Agent registration/heartbeats when strict-route TUN is enabled.
	dns := mappingValue(root, "dns")
	if dns == nil || dns.Kind != yaml.MappingNode {
		dns = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "dns"}
		root.Content = append(root.Content, setNode, dns)
	}
	filter := mappingValue(dns, "fake-ip-filter")
	if filter == nil || filter.Kind != yaml.SequenceNode {
		filter = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for i := 0; i+1 < len(dns.Content); i += 2 {
			if dns.Content[i].Value == "fake-ip-filter" {
				dns.Content[i+1] = filter
				break
			}
		}
		if mappingValue(dns, "fake-ip-filter") == nil {
			dns.Content = append(dns.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "fake-ip-filter"}, filter)
		}
	}
	// Preserve AAAA answers and keep local/private/controller names out of fake-IP.
	setScalar(dns, "ipv6", "true", "!!bool")
	setScalar(dns, "fake-ip-range6", "fd42:6b7c:8d9e::1/64", "!!str")
	setScalar(dns, "fake-ip-filter-mode", "blacklist", "!!str")
	for _, pattern := range []string{"*.lan", "*.local", "geosite:private", "v2net.cc", "*.v2net.cc", "+.v2net.cc", "bind.v2net.cc"} {
		found := false
		for _, item := range filter.Content {
			if item.Value == pattern {
				found = true
				break
			}
		}
		if !found {
			filter.Content = append(filter.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: pattern})
		}
	}

	// Resolve DoH endpoint hostnames through explicit bootstrap DNS servers.
	defaultDNS := mappingValue(dns, "default-nameserver")
	if defaultDNS == nil || defaultDNS.Kind != yaml.SequenceNode {
		defaultDNS = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		found := false
		for i := 0; i+1 < len(dns.Content); i += 2 {
			if dns.Content[i].Value == "default-nameserver" {
				dns.Content[i+1] = defaultDNS
				found = true
				break
			}
		}
		if !found {
			dns.Content = append(dns.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "default-nameserver"}, defaultDNS)
		}
	}
	// Bootstrap resolvers must use encrypted DNS with literal IP endpoints.
	// This avoids plaintext bootstrap queries and hostname-resolution loops.
	filterLiteralBootstrap := func(sequence *yaml.Node) {
		kept := make([]*yaml.Node, 0, len(sequence.Content))
		for _, item := range sequence.Content {
			if item.Kind != yaml.ScalarNode { continue }
			value := strings.TrimSpace(item.Value)
			if strings.HasPrefix(value, "tls://") {
				value = strings.TrimPrefix(value, "tls://")
			} else if strings.Contains(value, "://") {
				continue
			}
			if net.ParseIP(strings.Trim(value, "[]")) == nil ||
				value == "127.0.0.1" || value == "127.0.0.1:6053" {
				continue
			}
			item.Value = "tls://" + value
			kept = append(kept, item)
		}
		sequence.Content = kept
	}
	filterLiteralBootstrap(defaultDNS)
	for _, server := range []string{"tls://223.5.5.5", "tls://223.6.6.6"} {
		found := false
		for _, item := range defaultDNS.Content {
			if item.Value == server { found = true; break }
		}
		if !found { defaultDNS.Content = append(defaultDNS.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: server}) }
	}

	// Resolve proxy endpoint hostnames through explicit bootstrap DNS servers rather
	// than fake-IP answers. Preserve existing entries and append missing defaults.
	proxyDNS := mappingValue(dns, "proxy-server-nameserver")
	if proxyDNS == nil || proxyDNS.Kind != yaml.SequenceNode {
		proxyDNS = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		found := false
		for i := 0; i+1 < len(dns.Content); i += 2 {
			if dns.Content[i].Value == "proxy-server-nameserver" {
				dns.Content[i+1] = proxyDNS
				found = true
				break
			}
		}
		if !found {
			dns.Content = append(dns.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "proxy-server-nameserver"}, proxyDNS)
		}
	}
	// Proxy endpoint bootstrap follows the same literal-IP-only policy.
	filterLiteralBootstrap(proxyDNS)
	for _, server := range []string{"tls://223.5.5.5", "tls://223.6.6.6"} {
		found := false
		for _, item := range proxyDNS.Content {
			if item.Value == server { found = true; break }
		}
		if !found { proxyDNS.Content = append(proxyDNS.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: server}) }
	}

	// Use independent international DoH resolvers as fallback. Preserve any
	// configured fallback endpoints and append defaults only when missing.
	fallback := mappingValue(dns, "fallback")
	if fallback == nil || fallback.Kind != yaml.SequenceNode {
		fallback = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		found := false
		for i := 0; i+1 < len(dns.Content); i += 2 {
			if dns.Content[i].Value == "fallback" {
				dns.Content[i+1] = fallback
				found = true
				break
			}
		}
		if !found {
			dns.Content = append(dns.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "fallback"}, fallback)
		}
	}
	for _, server := range []string{"https://dns.cloudflare.com/dns-query", "https://dns.google/dns-query"} {
		found := false
		for _, item := range fallback.Content {
			valueNode := item
			seenAliases := make(map[*yaml.Node]bool)
			for valueNode != nil && valueNode.Kind == yaml.AliasNode && !seenAliases[valueNode] {
				seenAliases[valueNode] = true
				valueNode = valueNode.Alias
			}
			if valueNode == nil || valueNode.Kind != yaml.ScalarNode { continue }
			value := strings.TrimSpace(valueNode.Value)
			base, _, _ := strings.Cut(value, "#")
			if base == server {
				found = true
				break
			}
		}
		if !found {
			fallback.Content = append(fallback.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: server})
		}
	}
	fallbackFilter := mappingValue(dns, "fallback-filter")
	if fallbackFilter == nil || fallbackFilter.Kind != yaml.MappingNode {
		fallbackFilter = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		dns.Content = append(dns.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "fallback-filter"}, fallbackFilter)
	}
	if mappingValue(fallbackFilter, "geoip") == nil {
		fallbackFilter.Content = append(fallbackFilter.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "geoip"},
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"})
	}
	if mappingValue(fallbackFilter, "geoip-code") == nil {
		fallbackFilter.Content = append(fallbackFilter.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "geoip-code"},
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "CN"})
	}

	// Route mainland China domains to the dedicated SmartDNS DoT listener.
	// This listener is pinned to the china-dot group (AliDNS/Tencent DoT only);
	// it is deliberately separate from the shared/default SmartDNS upstream.
	nameserverPolicy := mappingValue(dns, "nameserver-policy")
	if nameserverPolicy == nil || nameserverPolicy.Kind != yaml.MappingNode {
		nameserverPolicy = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		found := false
		for i := 0; i+1 < len(dns.Content); i += 2 {
			if dns.Content[i].Value == "nameserver-policy" {
				dns.Content[i+1] = nameserverPolicy
				found = true
				break
			}
		}
		if !found {
			dns.Content = append(dns.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "nameserver-policy"}, nameserverPolicy)
		}
	}
	setScalar(nameserverPolicy, "geosite:cn", "127.0.0.1:6054", "!!str")
	if err := pinMihomoDNSUpstreamsToProxy(&doc); err != nil { return "", fmt.Errorf("固定 DNS 上游代理出口失败: %w", err) }

	// Exclude private/local ranges from TUN route capture and also exclude literal
	// proxy endpoint IPs so TUN cannot recursively route its own upstream transport.
	excluded := []string{
		"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12",
		"192.168.0.0/16", "::1/128", "fe80::/10",
	}
	seen := make(map[string]bool, len(excluded))
	for _, cidr := range excluded {
		seen[cidr] = true
	}
	if proxies := mappingValue(root, "proxies"); proxies != nil && proxies.Kind == yaml.SequenceNode {
		for _, proxy := range proxies.Content {
			if proxy.Kind != yaml.MappingNode {
				continue
			}
			server := mappingValue(proxy, "server")
			if server == nil || server.Kind != yaml.ScalarNode {
				continue
			}
			ip := net.ParseIP(strings.Trim(server.Value, "[]"))
			if ip == nil {
				continue
			}
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			cidr := fmt.Sprintf("%s/%d", ip.String(), bits)
			if !seen[cidr] {
				excluded = append(excluded, cidr)
				seen[cidr] = true
			}
		}
	}
	tun := mappingValue(root, "tun")
	if tun == nil || tun.Kind != yaml.MappingNode {
		tun = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		root.Content = append(root.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "tun"}, tun)
	}
	// Mihomo only installs IPv6 TUN routes when the TUN device has an IPv6
	// address. Keep this interface prefix separate from the Fake-IP /64.
	tunEnabled := mappingValue(tun, "enable")
	if tunEnabled != nil && tunEnabled.Kind == yaml.ScalarNode && tunEnabled.Tag == "!!bool" && tunEnabled.Value == "true" {
		inet6Address := mappingValue(tun, "inet6-address")
		if inet6Address == nil || inet6Address.Kind != yaml.SequenceNode || len(inet6Address.Content) == 0 {
			inet6Address = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: []*yaml.Node{
				{Kind: yaml.ScalarNode, Tag: "!!str", Value: "fd42:6b7c:8d9e:1::1/126"},
			}}
			found := false
			for i := 0; i+1 < len(tun.Content); i += 2 {
				if tun.Content[i].Value == "inet6-address" {
					tun.Content[i+1] = inet6Address
					found = true
					break
				}
			}
			if !found {
				tun.Content = append(tun.Content,
					&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "inet6-address"}, inet6Address)
			}
		}
	}
	dnsHijack := mappingValue(tun, "dns-hijack")
	if dnsHijack == nil || dnsHijack.Kind != yaml.SequenceNode {
		dnsHijack = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		found := false
		for i := 0; i+1 < len(tun.Content); i += 2 {
			if tun.Content[i].Value == "dns-hijack" {
				tun.Content[i+1] = dnsHijack
				found = true
				break
			}
		}
		if !found {
			tun.Content = append(tun.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "dns-hijack"}, dnsHijack)
		}
	}
	foundDNSHijack := false
	for _, item := range dnsHijack.Content {
		if item.Value == "any:53" {
			foundDNSHijack = true
			break
		}
	}
	if !foundDNSHijack {
		dnsHijack.Content = append(dnsHijack.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "any:53"})
	}
	// TCP DNS must be intercepted as well as UDP; otherwise clients can bypass
	// the local resolver by switching transports while TUN is enabled.
	foundTCPDNSHijack := false
	for _, item := range dnsHijack.Content {
		if item.Value == "tcp://any:53" {
			foundTCPDNSHijack = true
			break
		}
	}
	if !foundTCPDNSHijack {
		dnsHijack.Content = append(dnsHijack.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "tcp://any:53"})
	}

	routeExclude := mappingValue(tun, "route-exclude-address")
	if routeExclude == nil || routeExclude.Kind != yaml.SequenceNode {
		routeExclude = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		found := false
		for i := 0; i+1 < len(tun.Content); i += 2 {
			if tun.Content[i].Value == "route-exclude-address" {
				tun.Content[i+1] = routeExclude
				found = true
				break
			}
		}
		if !found {
			tun.Content = append(tun.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "route-exclude-address"}, routeExclude)
		}
	}
	// Remove legacy public DNS bypasses and the broad ULA exclusion from
	// persisted/custom TUN exclusions. The latter also captures the Fake-IP /64.
	// Keep operator-specified, narrower LAN/WireGuard prefixes intact.
	legacyRouteExclusions := map[string]bool{
		"223.5.5.5/32": true,
		"119.29.29.29/32": true,
		"fc00::/7": true,
	}
	filteredRouteExcludes := routeExclude.Content[:0]
	for _, item := range routeExclude.Content {
		// Drop malformed nil YAML nodes instead of carrying them into the
		// subsequent CIDR merge loop, which expects every entry to be non-nil.
		if item == nil {
			continue
		}
		if !legacyRouteExclusions[item.Value] {
			filteredRouteExcludes = append(filteredRouteExcludes, item)
		}
	}
	routeExclude.Content = filteredRouteExcludes
	for _, cidr := range excluded {
		found := false
		for _, item := range routeExclude.Content {
			if item.Value == cidr {
				found = true
				break
			}
		}
		if !found {
			routeExclude.Content = append(routeExclude.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: cidr})
		}
	}

	var out strings.Builder
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return "", fmt.Errorf("序列化 Agent Mihomo 配置失败: %w", err)
	}
	if err := enc.Close(); err != nil {
		return "", fmt.Errorf("关闭 Agent YAML 编码器失败: %w", err)
	}
	return out.String(), nil
}
