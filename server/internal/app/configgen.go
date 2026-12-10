package app

import (
	"crypto/rand"
		"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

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
	if smartDNSHealthy {
		if len(domesticListener) > 0 {
			if domesticListener[0] {
				return routeAgentDNSViaSmartDNSWithDomestic(yml)
			}
			// A new Agent explicitly reports that the domestic listener is
			// absent: keep primary SmartDNS, but restore domestic fallback DNS.
			fallback, err := routeAgentDNSFallbackIfSmartDNS(yml)
			if err != nil { return "", err }
			return routeAgentDNSViaSmartDNS(fallback)
		}
		// Older Agent builds do not report the domestic listener capability.
		// Preserve their exact historical primary-only routing and policy.
		return routeAgentDNSViaSmartDNS(yml)
	}
	// Never leave the generated SmartDNS loopback as the only resolver when
	// SmartDNS is unhealthy. Preserve operator-selected nameservers otherwise.
	return routeAgentDNSFallbackIfSmartDNS(yml)
}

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
	for i := 0; i+1 < len(dns.Content); i += 2 {
		if dns.Content[i].Value == "respect-rules" {
			dns.Content[i+1] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"}
			var out strings.Builder
			enc := yaml.NewEncoder(&out); enc.SetIndent(2)
			if err := enc.Encode(&doc); err != nil { return "", err }
			if err := enc.Close(); err != nil { return "", err }
			return out.String(), nil
		}
	}
	dns.Content = append(dns.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "respect-rules"}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"})
	var out strings.Builder
	enc := yaml.NewEncoder(&out); enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil { return "", err }
	if err := enc.Close(); err != nil { return "", err }
	return out.String(), nil
}

// removeGeneratedSmartDNSProcessRules removes SmartDNS-only process routing
// from controller configs and Agent nodes where SmartDNS is unavailable/disabled.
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
				parts := strings.Split(rule.Value, ",")
				if len(parts) >= 2 &&
					strings.EqualFold(strings.TrimSpace(parts[0]), "PROCESS-NAME") &&
					strings.EqualFold(strings.TrimSpace(parts[1]), "smartdns") {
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

func (a *App) BuildConfigForMachine(machineCode string) (string, error) {
	return a.buildConfigForMachineWithSmartDNSOverride(machineCode, nil)
}

// buildConfigForMachineWithSmartDNSOverride evaluates a requested node SmartDNS
// state without committing that desired state before the Agent acknowledges it.
func (a *App) buildConfigForMachineWithSmartDNSOverride(machineCode string, smartDNSEnabled *bool) (string, error) {
	return a.buildConfigForMachineWithSmartDNSOverrideAndPerClient(machineCode, smartDNSEnabled, false)
}

// The WebSocket publisher may request the pre-rendered Mihomo document only
// after it has a fresh ingress contract; all other callers remain fail-closed.
func (a *App) buildConfigForMachineWithSmartDNSOverrideAndPerClient(machineCode string, smartDNSEnabled *bool, allowPerClient bool) (string, error) {
	proxies, err := a.store.ListProxies()
	if err != nil {
		return "", err
	}
	secretKey := "mihomo_secret_controller"
	if machineCode != "" {
		secretKey = "agent_mihomo_secret_" + machineCode
	}
	secret, err := a.getOrCreateMihomoSecret(secretKey)
	if err != nil {
		return "", err
	}
	settings, err := a.store.GetSettings()
	if err != nil {
		return "", fmt.Errorf("读取 Mihomo 设置失败: %w", err)
	}
	if smartDNSEnabled != nil && strings.TrimSpace(machineCode) != "" {
		settings["smartdns_enabled_"+machineCode] = fmt.Sprint(*smartDNSEnabled)
	}
	mode := "rule"
	if strings.TrimSpace(machineCode) != "" {
		mode, err = a.store.GetMachineProxyMode(machineCode)
		if err != nil { return "", fmt.Errorf("读取机器代理模式失败: %w", err) }
	}
	controllerHost := controllerHostFromSettings(settings)
	yml, err := buildConfigFromProxiesWithMode(proxies, machineCode, secret, mode, controllerHost)
	if err != nil {
		return "", err
	}
	// An explicit negative capability report identifies the no-SmartDNS image.
	// Older Agents omit this field, so absence remains backward compatible.
	noSmartDNSAgent := false
	if strings.TrimSpace(machineCode) != "" {
		var status map[string]any
		if raw := strings.TrimSpace(settings["agent_status_"+machineCode]); raw != "" &&
			json.Unmarshal([]byte(raw), &status) == nil {
			if available, reported := status["smartdns_available"].(bool); reported && !available {
				noSmartDNSAgent = true
			}
		}
	}
	// Capability, desired state, and routing strategy are per Agent. An explicit node disable wins
	// over any stale global strategy or healthy heartbeat.
	nodeSmartDNSDisabled := strings.TrimSpace(machineCode) != "" &&
		strings.EqualFold(strings.TrimSpace(settings["smartdns_enabled_"+machineCode]), "false")
		if strings.TrimSpace(machineCode) == "" || nodeSmartDNSDisabled || noSmartDNSAgent {
			yml, err = removeGeneratedSmartDNSProcessRules(yml)
			if err != nil { return "", err }
		}
	routingKey := "smartdns_routing_config_" + strings.TrimSpace(machineCode)
	rawRouting, routingSettingExists := settings[routingKey]
	applySharedFallback := false
	var routing SmartDNSRoutingConfig
	if routingSettingExists && strings.TrimSpace(rawRouting) != "" {
		if err := json.Unmarshal([]byte(rawRouting), &routing); err != nil {
			return "", fmt.Errorf("SmartDNS 路由设置 JSON 无效: %w", err)
		}
		if strings.EqualFold(strings.TrimSpace(routing.Mode), SmartDNSProxyModePerClient) && !allowPerClient {
			return "", fmt.Errorf("按客户端独立出口尚未接入隔离 DNS 运行时或通过 Agent ingress 合同发布，拒绝生成普通配置")
		}
		applySharedFallback = strings.TrimSpace(machineCode) != "" && !nodeSmartDNSDisabled && !noSmartDNSAgent
	} else if strings.TrimSpace(machineCode) != "" &&
		strings.EqualFold(strings.TrimSpace(settings["smartdns_enabled_"+machineCode]), "true") && !noSmartDNSAgent {
		routing = SmartDNSRoutingConfig{Mode: SmartDNSProxyModeShared, Strategy: SmartDNSDefaultStrategy}
		applySharedFallback = true
	}
	if applySharedFallback {
		routing.Mode = strings.ToLower(strings.TrimSpace(routing.Mode))
		routing.Strategy = strings.ToLower(strings.TrimSpace(routing.Strategy))
		if routing.Mode == "" {
			routing = SmartDNSRoutingConfig{Mode: SmartDNSProxyModeShared, Strategy: SmartDNSDefaultStrategy}
		}
		if routing.Mode == SmartDNSProxyModePerClient && !allowPerClient {
			return "", fmt.Errorf("按客户端独立出口尚未接入隔离 DNS 运行时或通过 Agent ingress 合同发布，拒绝生成普通配置")
		}
		refs := make([]SmartDNSProxyRef, 0, len(proxies))
		for _, p := range proxies {
			machine := strings.TrimSpace(p.MachineCode)
			matches := machine == "__GLOBAL__" || (machineCode != "" && machine == machineCode)
			if matches { refs = append(refs, SmartDNSProxyRef{Name: p.Name, Enabled: p.Enabled}) }
		}
		hasEnabledProxy := false
		for _, ref := range refs { if ref.Enabled { hasEnabledProxy = true; break } }
		if routing.Mode == SmartDNSProxyModeShared {
			if !hasEnabledProxy {
				// No eligible outbound means SmartDNS must be rejected, never sent direct.
				yml, err = applySmartDNSSharedFallback(yml, SmartDNSRoutingPlan{
					Mode: SmartDNSProxyModeShared, Strategy: SmartDNSDefaultStrategy,
				})
			} else {
				plan, planErr := BuildSmartDNSRoutingPlan(routing, refs)
				if planErr != nil { return "", fmt.Errorf("SmartDNS 路由计划无效: %w", planErr) }
				yml, err = applySmartDNSSharedFallback(yml, plan)
			}
			if err != nil { return "", err }
		} else {
			if _, planErr := BuildSmartDNSRoutingPlan(routing, refs); planErr != nil {
				return "", fmt.Errorf("SmartDNS 路由计划无效: %w", planErr)
			}
		}
	}
	// Controller configs keep their separate listener; Agent configs expose no explicit proxy listener.
	if strings.TrimSpace(machineCode) != "" {
		yml, err = normalizeAgentProxyConfig(yml)
		if err != nil {
			return "", err
		}
		if noSmartDNSAgent || nodeSmartDNSDisabled {
			// An unavailable daemon or an explicit node-level disable must never
			// receive loopback DNS endpoints; switch to normal Mihomo upstreams.
			yml, err = routeAgentDNSFallbackIfSmartDNS(yml)
			if err != nil { return "", fmt.Errorf("清理不可用 SmartDNS Agent 的 DNS 配置失败: %w", err) }
		}
		// All Agent DNS endpoints must follow Mihomo's generated routing rules.
		// Do not inherit respect-rules=false from a controller/global template:
		// that would bypass the proxy policy for DoT/DoH/DoQ fallback resolvers.
		yml, err = setAgentDNSRespectRules(yml)
		if err != nil { return "", fmt.Errorf("设置 Agent DNS 规则路由失败: %w", err) }
	}
	// Validate the complete proxy graph only after all managed routing and
	// Agent-specific DNS transformations have been applied. Shared SmartDNS must
	// have one explicit non-DIRECT process route; per-client routing is validated
	// by its separate ingress/listener contract before publication.
	requireSmartDNSRoute := strings.TrimSpace(machineCode) != "" &&
		!nodeSmartDNSDisabled && !noSmartDNSAgent && applySharedFallback &&
		strings.EqualFold(strings.TrimSpace(routing.Mode), SmartDNSProxyModeShared)
	if err := validateMihomoProxyGraph(yml, requireSmartDNSRoute); err != nil {
		return "", fmt.Errorf("Mihomo 代理图安全校验失败: %w", err)
	}
	// SmartDNS is applied only to the runtime WebSocket payload. Never persist
	// the Agent-local 127.0.0.1:6053 resolver into the operator's source YAML.
	// TUN and DNS remain owned by each node's saved YAML configuration.
	return yml, nil
}

// getOrCreateMihomoSecret creates a cryptographically random API secret once per controller/Agent.
func (a *App) getOrCreateMihomoSecret(key string) (string, error) {
	settings, err := a.store.GetSettings()
	if err != nil {
		return "", fmt.Errorf("读取 Mihomo 密钥失败: %w", err)
	}
	if secret := strings.TrimSpace(settings[key]); secret != "" {
		return secret, nil
	}
	secret := strings.TrimSpace(a.cfg.MihomoSecret)
	if secret == "" {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return "", fmt.Errorf("生成 Mihomo 随机密钥失败: %w", err)
		}
		secret = hex.EncodeToString(buf)
	}
	created, err := a.store.CreateSettingIfAbsent(key, secret)
	if err != nil {
		return "", fmt.Errorf("保存 Mihomo 密钥失败: %w", err)
	}
	if created {
		return secret, nil
	}
	settings, err = a.store.GetSettings()
	if err != nil {
		return "", fmt.Errorf("回读 Mihomo 密钥失败: %w", err)
	}
	if secret = strings.TrimSpace(settings[key]); secret == "" {
		return "", fmt.Errorf("Mihomo 密钥保存后仍不存在")
	}
	return secret, nil
}

// syncAuthorizedNodeConfigs refreshes cached YAML for machines with dedicated tokens.
// It does not publish or reload the controller's own Mihomo configuration.
func (a *App) syncAuthorizedNodeConfigs() error {
	settings, err := a.store.GetSettings()
	if err != nil { return fmt.Errorf("读取机器授权失败: %w",err) }
	const prefix = "agent_machine_"
	reviewUpdates := make(map[string]string)
	for key, token := range settings {
		if !strings.HasPrefix(key,prefix) || strings.TrimSpace(token)=="" { continue }
		machineCode := strings.TrimSpace(strings.TrimPrefix(key,prefix))
		if machineCode=="" { continue }
		generated,err := a.BuildConfigForMachine(machineCode)
		if err!=nil { return fmt.Errorf("为机器 %s 生成配置失败: %w",machineCode,err) }
		existing,err := a.store.GetNodeConfig(machineCode)
		if err!=nil { return fmt.Errorf("读取机器 %s 的独立配置失败: %w",machineCode,err) }
		if existing!=nil && strings.TrimSpace(existing.YAML)!="" {
			var currentDoc,generatedDoc map[string]any
			if err:=yaml.Unmarshal([]byte(existing.YAML),&currentDoc);err!=nil{return fmt.Errorf("机器 %s 的独立 YAML 无效: %w",machineCode,err)}
			if len(currentDoc)==0{return fmt.Errorf("机器 %s 的独立 YAML 必须是非空映射",machineCode)}
			if err:=yaml.Unmarshal([]byte(generated),&generatedDoc);err!=nil{return fmt.Errorf("机器 %s 的生成 YAML 无效: %w",machineCode,err)}
			if value,ok:=generatedDoc["mode"];ok{currentDoc["mode"]=value}
			if value,ok:=generatedDoc["proxies"];ok{currentDoc["proxies"]=value}
			mergedGroups,mergeErr:=mergeManagedProxyGroupValues(currentDoc["proxy-groups"],generatedDoc["proxy-groups"])
			if mergeErr!=nil{return fmt.Errorf("合并机器 %s 的自定义代理分组失败: %w",machineCode,mergeErr)}
			if len(mergedGroups)>0{currentDoc["proxy-groups"]=mergedGroups}
			mergedRules,mergeErr:=mergeManagedRuleValues(currentDoc["rules"],generatedDoc["rules"])
			if mergeErr!=nil{return fmt.Errorf("合并机器 %s 的自定义规则失败: %w",machineCode,mergeErr)}
			// Keep cached-Agent sync consistent with the full custom-YAML merge path.
			// The generated inventory is authoritative after a proxy is deleted or
			// disabled; stale group members are pruned and stale rule targets fail closed.
			mergedGroups,mergedRules,mergeErr=pruneDanglingProxyReferences(currentDoc["proxies"],mergedGroups,mergedRules)
			if mergeErr!=nil{return fmt.Errorf("清理机器 %s 的失效代理引用失败: %w",machineCode,mergeErr)}
			if len(mergedGroups)>0{currentDoc["proxy-groups"]=mergedGroups}
			currentDoc["rules"]=mergedRules
			marshaled,marshalErr:=yaml.Marshal(currentDoc)
			if marshalErr!=nil{return fmt.Errorf("序列化机器 %s 的独立配置失败: %w",machineCode,marshalErr)}
			generated=string(marshaled)
		}
		generated,err=normalizeAgentProxyConfig(generated)
		if err!=nil{return fmt.Errorf("机器 %s 的透明代理配置校正失败: %w",machineCode,err)}
		generated,err=setAgentDNSRespectRules(generated)
		if err!=nil{return fmt.Errorf("机器 %s 的 DNS 规则路由校正失败: %w",machineCode,err)}
		if err:=validateMihomoProxyGraph(generated,false);err!=nil{return fmt.Errorf("机器 %s 的最终 Mihomo 代理图无效: %w",machineCode,err)}
		var doc map[string]any
		if err:=yaml.Unmarshal([]byte(generated),&doc);err!=nil{return fmt.Errorf("机器 %s 的 YAML 校验失败: %w",machineCode,err)}
		if len(doc)==0{return fmt.Errorf("机器 %s 的 YAML 内容为空",machineCode)}
		if existing==nil || strings.TrimSpace(existing.YAML)=="" {
			reviewUpdates[machineCode]="尚无管理员批准的 Agent YAML；请复核初始策略并显式保存后再 Apply"
		} else if strings.TrimSpace(generated)!=strings.TrimSpace(existing.YAML) {
			reviewUpdates[machineCode]="代理授权或路由输入已变化；请复核并显式保存该 Agent 的完整 YAML 后再 Apply"
		} else { reviewUpdates[machineCode]="" }
	}
	// Persist all review markers in one transaction. A partial batch could leave
	// some stale Agent policies unmarked after a binding change.
	reviewSettings := make(map[string]string,len(reviewUpdates))
	for machineCode,reason:=range reviewUpdates {
		reviewSettings[agentPolicyReviewSettingPrefix+machineCode]=reason
	}
	if len(reviewSettings)>0 {
		if err:=a.store.UpdateSettings(reviewSettings);err!=nil{return fmt.Errorf("原子更新 Agent 策略复核状态失败: %w",err)}
	}
	return nil
}

func normalizeProxyRoutingMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "global", "split", "rule", "return", "game":
		return strings.ToLower(strings.TrimSpace(raw))
	case "proxy":
		return "return"
	case "china":
		return "split"
	default:
		return "rule"
	}
}

func controllerHostFromSettings(settings map[string]string) string {
	candidates := []string{settings["central_url"], settings["public_url"], settings["server_url"], settings["agent_central_url"]}
	candidates = append(candidates, os.Getenv("S5M_CENTRAL_URL"), os.Getenv("S5M_PUBLIC_URL"), os.Getenv("PUBLIC_URL"))
	for _, candidate := range candidates {
		raw := strings.TrimSpace(candidate)
		if raw == "" {
			continue
		}
		if !strings.Contains(raw, "://") {
			raw = "https://" + raw
		}
		u, err := url.Parse(raw)
		if err == nil && u.Hostname() != "" {
			return strings.Trim(strings.ToLower(u.Hostname()), "[]")
		}
	}
	return ""
}

// marshalProxiesWithSharedAnchor emits a YAML merge anchor only when every
// generated proxy has identical protocol, server and protocol-specific options.
// Name and port are intentionally excluded: aliases override those per node.
// Mixed endpoints/protocols fall back to ordinary YAML serialization.
func marshalProxiesWithSharedAnchor(proxies []proxyOut) ([]byte, error) {
	if len(proxies) < 2 {
		return yaml.Marshal(proxies)
	}
	options := func(p proxyOut) (string, error) {
		b, err := yaml.Marshal(p.Extra)
		return string(b), err
	}
	firstOptions, err := options(proxies[0])
	if err != nil {
		return nil, err
	}
	for _, p := range proxies[1:] {
		currentOptions, err := options(p)
		if err != nil {
			return nil, err
		}
		if p.Type != proxies[0].Type || p.Server != proxies[0].Server || currentOptions != firstOptions {
			return yaml.Marshal(proxies)
		}
	}
	root := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for i, p := range proxies {
		m := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		add := func(k string, v *yaml.Node) {
			m.Content = append(m.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: k},
				v,
			)
		}
		if i == 0 {
			m.Anchor = "s5m_shared_proxy"
			add("name", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: p.Name})
			add("type", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: p.Type})
			add("server", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: p.Server})
			add("port", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: fmt.Sprint(p.Port)})
			keys := make([]string, 0, len(p.Extra))
			for k := range p.Extra {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				var value yaml.Node
				if err := value.Encode(p.Extra[k]); err != nil {
					return nil, err
				}
				add(k, &value)
			}
		} else {
			alias := &yaml.Node{Kind: yaml.AliasNode, Alias: root.Content[0], Value: "s5m_shared_proxy"}
			add("<<", alias)
			m.Content[len(m.Content)-2].Tag = "!!merge"
			add("name", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: p.Name})
			add("port", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: fmt.Sprint(p.Port)})
		}
		root.Content = append(root.Content, m)
	}
	return yaml.Marshal(root)
}

func buildConfigFromProxies(proxies []Proxy, machineCode, secret string) (string, error) {
	return buildConfigFromProxiesWithMode(proxies, machineCode, secret, "rule", "")
}

func buildConfigFromProxiesWithMode(proxies []Proxy, machineCode, secret, routingMode, controllerHost string) (string, error) {
	routingMode = normalizeProxyRoutingMode(routingMode)
	// Normalize persisted rows before generating either proxy entries or routing
	// rules. Older/imported rows may predate API validation.
	proxies = append([]Proxy(nil), proxies...)
	for i := range proxies {
		proxies[i].Name = strings.TrimSpace(proxies[i].Name)
		proxies[i].Type = strings.ToLower(strings.TrimSpace(proxies[i].Type))
		proxies[i].Server = strings.TrimSpace(proxies[i].Server)
		proxies[i].MachineCode = strings.TrimSpace(proxies[i].MachineCode)
	}
	matchesMachine := func(p Proxy) bool {
		// Global proxies are explicitly marked; an empty machine code stays unbound.
		if p.MachineCode == "__GLOBAL__" {
			return true
		}
		return machineCode != "" && p.MachineCode == machineCode
	}
	// Proxy rows describe outbound nodes only. Their legacy mode column is
	// intentionally ignored; machine_proxy_settings is the sole routing policy.
	eligible := func(p Proxy) bool { return p.Enabled && matchesMachine(p) }
	endpointKey := func(p Proxy) string {
		return strings.ToLower(strings.TrimSpace(p.Type)) + "|" +
			strings.Trim(strings.TrimSpace(p.Server), "[]") + "|" +
			fmt.Sprint(p.Port)
	}

	var outs []proxyOut
	emittedNames := map[string]bool{}
	activeByEndpoint := map[string][]Proxy{}

	for _, p := range proxies {
		if !eligible(p) {
			continue
		}
		if p.Name == "" || len(p.Name) > 100 {
			return "", fmt.Errorf("代理名称不能为空且不能超过 100 个字符")
		}
		// Rule targets are comma-delimited, so commas and control characters
		// in a node name could corrupt or inject generated Mihomo rules.
		if strings.IndexFunc(p.Name, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 || strings.Contains(p.Name, ",") {
			return "", fmt.Errorf("代理名称不能包含逗号或控制字符")
		}
		// Mihomo reserves these names for built-in policies and the managed
		// PROXY select group. Allowing a node to shadow one would create an
		// ambiguous or self-referencing proxy-group in the generated YAML.
		switch strings.ToUpper(p.Name) {
		case "PROXY", "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL":
			return "", fmt.Errorf("代理名称 %q 与 Mihomo 内置策略或托管分组名称冲突", p.Name)
		}
		switch p.Type {
		case "socks5", "http", "ss", "vmess", "vless", "trojan":
		default:
			return "", fmt.Errorf("代理 %q 的类型无效：%q", p.Name, p.Type)
		}
		if p.Server == "" || strings.ContainsAny(p.Server, " \t\r\n") {
			return "", fmt.Errorf("代理 %q 的服务器地址为空或包含空白字符", p.Name)
		}
		if p.Port < 1 || p.Port > 65535 {
			return "", fmt.Errorf("代理 %q 的端口必须在 1-65535 之间", p.Name)
		}
		if emittedNames[p.Name] {
			return "", fmt.Errorf("代理名称重复：%q", p.Name)
		}
		emittedNames[p.Name] = true
		key := endpointKey(p)
		activeByEndpoint[key] = append(activeByEndpoint[key], p)

		ex := map[string]any{}
		for k, v := range p.Extra {
			switch k {
			case "name", "type", "server", "port":
				continue
			}
			ex[k] = v
		}
		outs = append(outs, proxyOut{
			Name: p.Name, Type: p.Type, Server: p.Server,
			Port: p.Port, Extra: ex,
		})
	}

	proxiesYAML := " []"
	if len(outs) > 0 {
		b, err := marshalProxiesWithSharedAnchor(outs)
		if err != nil {
			return "", err
		}
		proxiesYAML = "\n" + indent(string(b), "    ")
	}

	// Expose every eligible node through one selectable group. Do not add
	// DIRECT: the node policy requires outbound traffic to use a real proxy.
	groupProxies := make([]string, 0, len(outs))
	for _, proxy := range outs {
		groupProxies = append(groupProxies, proxy.Name)
	}
	// Mihomo rejects a proxy group whose proxies list is empty. A node with
	// no configured/eligible outbound proxies must therefore have no managed
	// PROXY group at all; rule-mode fallback remains MATCH,REJECT below.
	proxyGroupsYAML := " []"
	if len(groupProxies) > 0 {
		proxyGroups := []map[string]any{{
			"name": "PROXY",
			"type": "select",
			"proxies": groupProxies,
		}}
		groupBytes, err := yaml.Marshal(proxyGroups)
		if err != nil {
			return "", fmt.Errorf("序列化代理分组失败: %w", err)
		}
		proxyGroupsYAML = "\n" + indent(string(groupBytes), "    ")
	}

	rules := make([]string, 0, 8)
	// Keep Agent-to-controller HTTPS/WebSocket traffic direct under TUN strict-route.
	if controllerHost != "" {
		if ip := net.ParseIP(controllerHost); ip != nil {
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			rules = append(rules, fmt.Sprintf("IP-CIDR,%s/%d,DIRECT,no-resolve", ip.String(), bits))
		} else {
			rules = append(rules, fmt.Sprintf("DOMAIN,%s,DIRECT", controllerHost))
		}
	}
	// SmartDNS uses literal-IP DoT upstreams, so it does not need DNS bootstrap
	// through Mihomo. For non-return modes, pin its encrypted upstream sockets
	// to the selected proxy; return mode instead applies the same CN/overseas
	// destination policy to DNS upstreams as it does to ordinary traffic.
	if len(outs) > 0 && routingMode != "return" {
		// Return mode routes DNS egress by destination geography too:
		// mainland DNS upstreams use the mainland proxy, overseas upstreams go direct.
		rules = append(rules, fmt.Sprintf("PROCESS-NAME,smartdns,%s", outs[0].Name))
	}
	// Mihomo's own DoH bootstrap stays independent from SmartDNS and uses literal-IP DNS.
	if len(outs) > 0 && routingMode != "global" && routingMode != "return" {
		for _, domain := range []string{"dns.alidns.com", "doh.pub", "dns.cloudflare.com", "dns.google"} {
			rules = append(rules, fmt.Sprintf("DOMAIN-SUFFIX,%s,PROXY", domain))
		}
	}
	seenCIDR := map[string]string{}

	for _, p := range proxies {
		if !matchesMachine(p) || p.Mode == "direct" || p.Mode == "reject" {
			continue
		}

		target := ""
		if eligible(p) {
			target = p.Name
		} else if !p.Enabled {
			// 禁用记录只能作为映射元数据，不能成为实际出口。
			candidates := activeByEndpoint[endpointKey(p)]
			if len(candidates) == 1 {
				target = candidates[0].Name
			} else {
				continue
			}
		} else {
			continue
		}

		cidr := strings.TrimSpace(p.SourceCIDR)
		if cidr == "" {
			continue
		}

		_, network, parseErr := net.ParseCIDR(cidr)
		if parseErr != nil {
			return "", fmt.Errorf("代理 %q 的 SourceCIDR 无效 %q: %w", p.Name, cidr, parseErr)
		}
		ones, bits := network.Mask.Size()
		if ones == 0 && (bits == 32 || bits == 128) {
			continue
		}

		canonical := network.String()
		if previous, exists := seenCIDR[canonical]; exists {
			return "", fmt.Errorf("客户端网段 %q 重复映射到 %q 和 %q", canonical, previous, target)
		}
		if !emittedNames[target] {
			return "", fmt.Errorf("客户端网段 %q 的目标代理 %q 未生成", canonical, target)
		}

		seenCIDR[canonical] = target
		rules = append(rules, fmt.Sprintf("SRC-IP-CIDR,%s,%s", canonical, target))
	}

	firstProxy := ""
	if len(outs) > 0 { firstProxy = outs[0].Name }
	switch routingMode {
	case "global":
		if firstProxy != "" {
			rules = append(rules, "MATCH,PROXY")
		} else {
			// Global mode promises proxy-only egress. Never silently bypass when
			// the node has no eligible proxy configured.
			rules = append(rules, "MATCH,REJECT")
		}
	case "split":
		// Legacy split mode keeps its historical proxy fallback for existing records.
		if firstProxy != "" {
			rules = append(rules, "MATCH,PROXY")
		} else {
			rules = append(rules, "MATCH,DIRECT")
		}
	case "rule":
		// Rule mode sends unmatched traffic through the selectable proxy group.
		// If no eligible node exists, fail closed rather than falling back to DIRECT.
		if firstProxy != "" {
			rules = append(rules, "MATCH,PROXY")
		} else {
			rules = append(rules, "MATCH,REJECT")
		}
	case "return":
		// Return-to-China mode: mainland destinations must use the selected
		// mainland egress proxy; destinations outside CN go direct.
		// Explicit controller and v2net.cc bypasses above remain higher priority.
		if firstProxy != "" {
			rules = append(rules, "GEOIP,CN,PROXY")
		} else {
			// Without a mainland egress, reject CN traffic rather than leak it direct.
			rules = append(rules, "GEOIP,CN,REJECT")
		}
		rules = append(rules, "MATCH,DIRECT")
	case "game":
		gameTarget := "REJECT"
		if firstProxy != "" {
			gameTarget = "PROXY"
		}
		// Keep non-game traffic direct by design, but never leak configured game
		// destinations direct merely because the node currently has no proxy.
		for _, domain := range []string{"steampowered.com", "steamcommunity.com", "steamcontent.com", "epicgames.com", "playstation.net", "playstation.com", "xboxlive.com", "xbox.com", "battle.net", "blizzard.com", "riotgames.com", "leagueoflegends.com", "valorant.com", "ea.com"} {
			rules = append(rules, fmt.Sprintf("DOMAIN-SUFFIX,%s,%s", domain, gameTarget))
		}
		rules = append(rules, "MATCH,DIRECT")
	}
	rb, err := yaml.Marshal(rules)
	if err != nil {
		return "", err
	}
	rulesYAML := "\n" + indent(string(rb), "    ")

	if strings.TrimSpace(secret) == "" {
		return "", fmt.Errorf("Mihomo API 密钥不能为空")
	}
	out := strings.Replace(baseTemplate, "__S5M_MIHOMO_SECRET__", secret, 1)
	// Only the exact controller hostname needs the independent bootstrap resolver.
	// A parent-domain policy would disclose every v2net.cc lookup to that resolver.
	if controllerHost != "" && net.ParseIP(controllerHost) == nil {
		out = strings.Replace(out, `"bind.v2net.cc":`, fmt.Sprintf("%q:", controllerHost), 1)
	}
	out = strings.Replace(out, "__PROXIES__", proxiesYAML, 1)
	out = strings.Replace(out, "__PROXY_GROUPS__", proxyGroupsYAML, 1)
	out = strings.Replace(out, "__RULES__", rulesYAML, 1)
	return out, nil
}

// mergeManagedProxySections keeps the Agent's per-node YAML settings but refreshes
// proxies/rules from the authoritative proxy database before node Apply.
// mergeManagedRuleValues keeps operator rules ahead of the generated terminal MATCH.
// System bypasses (v2net.cc/controller) and generated safety rules remain first.
// Operator-provided MATCH rules are ignored so they cannot shadow the final policy.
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

// pruneDanglingProxyReferences removes references to nodes that are no longer
// present in the generated database inventory. Unknown group members are
// removed, empty static groups become REJECT-only, and rule targets fail closed.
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
		targetIndex := 2
		if len(parts) > 0 && strings.EqualFold(strings.TrimSpace(parts[0]), "MATCH") { targetIndex = 1 }
		if len(parts) <= targetIndex { continue }
		target := strings.TrimSpace(parts[targetIndex])
		if !valid[target] {
			parts[targetIndex] = "REJECT"
			rules[i] = strings.Join(parts, ",")
		}
	}
	return groups, rules, nil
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
			if len(parts) >= 3 && strings.EqualFold(strings.TrimSpace(parts[2]), "PROXY") {
				parts[2] = "REJECT"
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

// syncConfigDirectory persists directory-entry changes made by rename/remove.
func syncConfigDirectory(path string) error {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// writeConfigFileAtomic writes and fsyncs a sibling temporary file before
// atomically replacing the destination and syncing its containing directory.
func writeConfigFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".s5m-config-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	return syncConfigDirectory(path)
}

func removeConfigFileDurable(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return syncConfigDirectory(path)
}

func renameConfigFileDurable(source, destination string) error {
	if err := os.Rename(source, destination); err != nil {
		return err
	}
	return syncConfigDirectory(destination)
}

