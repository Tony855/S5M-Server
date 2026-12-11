package app

import (
	"fmt"
	"net"
	"strings"

	"gopkg.in/yaml.v3"
)

const baseTemplate = `mode: rule
mixed-port: 8080
allow-lan: false
log-level: info
find-process-mode: strict
ipv6: true
external-controller: 127.0.0.1:8088
secret: "__S5M_MIHOMO_SECRET__"
profile:
    store-selected: true
    store-fake-ip: true
dns:
    enable: true
    ipv6: true
    listen: 127.0.0.1:5353
    enhanced-mode: fake-ip
    fake-ip-range: 198.18.0.1/16
    fake-ip-range6: fdfe:dcba:9876::1/64
    fake-ip-filter-mode: blacklist
    fake-ip-filter:
        - '*.lan'
        - '*.local'
        - 'v2net.cc'
        - '*.v2net.cc'
        - '+.v2net.cc'
        - 'bind.v2net.cc'
        - 'geosite:private'
    default-nameserver:
        - tls://223.5.5.5
        - tls://223.6.6.6
    proxy-server-nameserver:
        - tls://223.5.5.5
        - tls://223.6.6.6
    # Mihomo DoH/DoT requests must obey the generated proxy rules.
    respect-rules: true
    nameserver:
        - 127.0.0.1:6053
    nameserver-policy:
        "bind.v2net.cc":
            - tls://223.5.5.5
            - tls://223.6.6.6
        "geosite:cn": 127.0.0.1:6054
    fallback:
        - https://dns.cloudflare.com/dns-query
        - https://dns.google/dns-query
    fallback-filter:
        geoip: true
        geoip-code: CN
tun:
    enable: true
    stack: system
    auto-route: true
    auto-detect-interface: true
    dns-hijack:
        - 'any:53'
        - 'tcp://any:53'
proxies:__PROXIES__
proxy-groups:__PROXY_GROUPS__
rules:__RULES__`

type proxyOut struct {
	Name   string         `yaml:"name"`
	Type   string         `yaml:"type"`
	Server string         `yaml:"server"`
	Port   int            `yaml:"port"`
	Extra  map[string]any `yaml:",inline"`
}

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
	deleteKeys := map[string]bool{"mixed-port": true, "port": true, "socks-port": true, "redir-port": true, "tproxy-port": true, "listeners": true, "allow-lan": true, "bind-address": true, "external-controller": true}
	filtered := make([]*yaml.Node, 0, len(root.Content))
	for i := 0; i+1 < len(root.Content); i += 2 {
		if !deleteKeys[root.Content[i].Value] {
			filtered = append(filtered, root.Content[i], root.Content[i+1])
		}
	}
	root.Content = filtered
	// Keep the Agent proxy listener private to the container itself. Publishing
	// port 7890 on the host is a separate, explicit deployment decision.
	// Never expose an unauthenticated mixed proxy to the LAN by default.
	setScalar(root, "mixed-port", "7890", "!!int")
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
	setScalar(dns, "fake-ip-range6", "fdfe:dcba:9876::1/64", "!!str")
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
			if item.Value == server {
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

	// Exclude private/local ranges from TUN route capture and also exclude literal
	// proxy endpoint IPs so TUN cannot recursively route its own upstream transport.
	excluded := []string{
		"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12",
		"192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10",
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
	// Remove legacy public DNS bypasses from persisted/custom TUN exclusions.
	// These addresses were previously excluded to reach bootstrap resolvers, but
	// doing so lets plaintext DNS escape the TUN. Proxy endpoint exclusions are
	// added separately above and remain intact.
	legacyDNSBypasses := map[string]bool{
		"223.5.5.5/32": true,
		"119.29.29.29/32": true,
	}
	filteredRouteExcludes := routeExclude.Content[:0]
	for _, item := range routeExclude.Content {
		// Drop malformed nil YAML nodes instead of carrying them into the
		// subsequent CIDR merge loop, which expects every entry to be non-nil.
		if item == nil {
			continue
		}
		if !legacyDNSBypasses[item.Value] {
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

func indent(s, prefix string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		lines[i] = prefix + l
	}
	return strings.Join(lines, "\n") + "\n"
}


// buildConfigForMachineWithSmartDNSOverride evaluates a requested node SmartDNS
// state without committing that desired state before the Agent acknowledges it.

// The WebSocket publisher may request the pre-rendered Mihomo document only
// after it has a fresh ingress contract; all other callers remain fail-closed.

// getOrCreateMihomoSecret creates a cryptographically random API secret once per controller/Agent.

// syncAuthorizedNodeConfigs refreshes cached YAML for machines with dedicated tokens.
// It does not publish or reload the controller's own Mihomo configuration.





// marshalProxiesWithSharedAnchor emits a YAML merge anchor only when every
// generated proxy has identical protocol, server and protocol-specific options.
// Name and port are intentionally excluded: aliases override those per node.
// Mixed endpoints/protocols fall back to ordinary YAML serialization.






// mergeManagedProxySections keeps the Agent's per-node YAML settings but refreshes
// proxies/rules from the authoritative proxy database before node Apply.
// mergeManagedRuleValues keeps operator rules ahead of the generated terminal MATCH.
// System bypasses (v2net.cc/controller) and generated safety rules remain first.
// Operator-provided MATCH rules are ignored so they cannot shadow the final policy.




// pruneDanglingProxyReferences removes references to nodes that are no longer
// present in the generated database inventory. Unknown group members are
// removed, empty static groups become REJECT-only, and rule targets fail closed.




// syncConfigDirectory persists directory-entry changes made by rename/remove.
// writeConfigFileAtomic writes and fsyncs a sibling temporary file before
// atomically replacing the destination and syncing its containing directory.
