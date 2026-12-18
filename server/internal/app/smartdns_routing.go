package app

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

const (
	SmartDNSProxyModeShared  = "shared"
	SmartDNSProxyModePerClient = "per_client"
	SmartDNSStrategyFallback = "fallback"
	SmartDNSStrategyURLTest  = "url-test"
	SmartDNSStrategySelect   = "select"
	SmartDNSDefaultStrategy  = SmartDNSStrategyFallback
	SmartDNSGroupName = "SMARTDNS-PROXY"
)

// SmartDNSClientRoute binds one client subnet to a real Mihomo proxy name.
// A route is not active until the runtime has provisioned an isolated resolver
// instance for it; generating PROCESS-NAME rules for one shared process is invalid.
type SmartDNSClientRoute struct {
	ClientCIDR string `json:"client_cidr"`
	ProxyName  string `json:"proxy_name,omitempty"`
	IPv4ProxyName string `json:"ipv4_proxy_name"`
	IPv6ProxyName string `json:"ipv6_proxy_name"`
	// ListenPort is the legacy single-listener hint. When family-specific
	// ports are absent it remains the preferred IPv4 listener port; IPv6 is
	// allocated independently by the runtime.
	ListenPort     int `json:"listen_port,omitempty"`
	IPv4ListenPort int `json:"ipv4_listen_port,omitempty"`
	IPv6ListenPort int `json:"ipv6_listen_port,omitempty"`
}

type SmartDNSRoutingConfig struct {
	Mode           string                `json:"mode"`
	Strategy       string                `json:"strategy"`
	IPv4ProxyName  string                `json:"ipv4_proxy_name,omitempty"`
	IPv6ProxyName  string                `json:"ipv6_proxy_name,omitempty"`
	Clients        []SmartDNSClientRoute `json:"clients,omitempty"`
}

type SmartDNSProxyRef struct {
	Name    string
	Enabled bool
}

// SmartDNSRoutingPlan is a validated, deterministic intermediate plan. Runtime
// code must consume this plan and provision the listeners/isolation before
// switching DNS traffic; it must not treat the plan itself as proof of routing.
type SmartDNSRoutingPlan struct {
	Mode          string
	Strategy      string
	GroupName     string
	ProxyNames    []string
	IPv4ProxyName string
	IPv6ProxyName string
	Clients       []SmartDNSClientRoute
}

func BuildSmartDNSRoutingPlan(cfg SmartDNSRoutingConfig, proxies []SmartDNSProxyRef) (SmartDNSRoutingPlan, error) {
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode == "" {
		// Empty config is the legacy state: do not silently alter existing nodes.
		return SmartDNSRoutingPlan{Mode: "legacy"}, nil
	}
	if mode != SmartDNSProxyModeShared && mode != SmartDNSProxyModePerClient {
		return SmartDNSRoutingPlan{}, fmt.Errorf("SmartDNS 代理模式无效: %q", cfg.Mode)
	}
	strategy := strings.ToLower(strings.TrimSpace(cfg.Strategy))
	if strategy == "" {
		strategy = SmartDNSDefaultStrategy
	}
	if strategy != SmartDNSStrategyFallback && strategy != SmartDNSStrategyURLTest && strategy != SmartDNSStrategySelect {
		return SmartDNSRoutingPlan{}, fmt.Errorf("SmartDNS 策略必须是 fallback、url-test 或 select，收到: %q", cfg.Strategy)
	}

	available := make(map[string]bool, len(proxies))
	for _, p := range proxies {
		name := strings.TrimSpace(p.Name)
		if name == "" || len(name) > 100 {
			if p.Enabled {
				return SmartDNSRoutingPlan{}, fmt.Errorf("启用的代理名称不能为空且不能超过 100 个字符")
			}
			continue
		}
		if p.Enabled {
			available[name] = true
		}
	}
	names := make([]string, 0, len(available))
	for name := range available { names = append(names, name) }
	sort.Strings(names)
	if len(names) == 0 {
		return SmartDNSRoutingPlan{}, fmt.Errorf("SmartDNS 代理模式已启用，但没有可用代理节点")
	}

	ipv4ProxyName := strings.TrimSpace(cfg.IPv4ProxyName)
	ipv6ProxyName := strings.TrimSpace(cfg.IPv6ProxyName)
	if ipv4ProxyName != "" && !available[ipv4ProxyName] {
		return SmartDNSRoutingPlan{}, fmt.Errorf("IPv4 DoT 出口引用了不存在或已禁用的代理 %q", ipv4ProxyName)
	}
	if ipv6ProxyName != "" && !available[ipv6ProxyName] {
		return SmartDNSRoutingPlan{}, fmt.Errorf("IPv6 DoT 出口引用了不存在或已禁用的代理 %q", ipv6ProxyName)
	}
	plan := SmartDNSRoutingPlan{
		Mode: mode, Strategy: strategy, ProxyNames: names,
		IPv4ProxyName: ipv4ProxyName, IPv6ProxyName: ipv6ProxyName,
	}
	if mode == SmartDNSProxyModePerClient && (ipv4ProxyName != "" || ipv6ProxyName != "") {
		return SmartDNSRoutingPlan{}, fmt.Errorf("per-client 模式不能同时配置 shared 模式的全局 IPv4/IPv6 出口")
	}
	if mode == SmartDNSProxyModeShared {
		plan.GroupName = SmartDNSGroupName
		if strategy == SmartDNSStrategySelect { plan.GroupName = "PROXY" }
		if len(cfg.Clients) != 0 {
			return SmartDNSRoutingPlan{}, fmt.Errorf("统一动态代理模式不接受客户端独立出口映射")
		}
		return plan, nil
	}

	seen := make(map[string]bool, len(cfg.Clients))
	networks := make([]netip.Prefix, 0, len(cfg.Clients))
	ports := make(map[int]bool, len(cfg.Clients))
	for i, route := range cfg.Clients {
		route.ClientCIDR = strings.TrimSpace(route.ClientCIDR)
		route.ProxyName = strings.TrimSpace(route.ProxyName)
		route.IPv4ProxyName = strings.TrimSpace(route.IPv4ProxyName)
		route.IPv6ProxyName = strings.TrimSpace(route.IPv6ProxyName)
		// proxy_name remains a legacy shorthand for both address families.
		if route.IPv4ProxyName == "" { route.IPv4ProxyName = route.ProxyName }
		if route.IPv6ProxyName == "" { route.IPv6ProxyName = route.ProxyName }
		if route.IPv4ProxyName == "" || route.IPv6ProxyName == "" {
			return SmartDNSRoutingPlan{}, fmt.Errorf("第 %d 条客户端 DNS 映射必须分别指定 IPv4 和 IPv6 DoT 代理节点", i+1)
		}
		if route.ClientCIDR == "" || route.IPv4ProxyName == "" || route.IPv6ProxyName == "" {
			return SmartDNSRoutingPlan{}, fmt.Errorf("第 %d 条客户端 DNS 映射缺少 CIDR 或代理节点", i+1)
		}
		prefix, err := netip.ParsePrefix(route.ClientCIDR)
		if err != nil { return SmartDNSRoutingPlan{}, fmt.Errorf("第 %d 条客户端 CIDR 无效: %w", i+1, err) }
		prefix = prefix.Masked()
		address := prefix.Addr()
		if prefix.Bits() == 0 || !address.IsGlobalUnicast() || address.Is4In6() {
			return SmartDNSRoutingPlan{}, fmt.Errorf("第 %d 条客户端 CIDR 必须是具体的单播网段，不能使用默认路由、回环、链路本地、组播或映射地址", i+1)
		}
		route.ClientCIDR = prefix.String()
		if seen[route.ClientCIDR] { return SmartDNSRoutingPlan{}, fmt.Errorf("客户端网段重复映射: %s", route.ClientCIDR) }
		for _, existing := range networks {
			if prefix.Addr().Is4() == existing.Addr().Is4() &&
				(prefix.Contains(existing.Addr()) || existing.Contains(prefix.Addr())) {
				return SmartDNSRoutingPlan{}, fmt.Errorf("客户端网段存在重叠映射: %s 与 %s", route.ClientCIDR, existing.String())
			}
		}
		networks = append(networks, prefix)
		seen[route.ClientCIDR] = true
		if !available[route.IPv4ProxyName] { return SmartDNSRoutingPlan{}, fmt.Errorf("客户端网段 %s 的 IPv4 DoT 引用了不存在或已禁用的代理 %q", route.ClientCIDR, route.IPv4ProxyName) }
		if !available[route.IPv6ProxyName] { return SmartDNSRoutingPlan{}, fmt.Errorf("客户端网段 %s 的 IPv6 DoT 引用了不存在或已禁用的代理 %q", route.ClientCIDR, route.IPv6ProxyName) }
		// Keep the legacy field populated only when both families share one node.
		if route.IPv4ProxyName == route.IPv6ProxyName { route.ProxyName = route.IPv4ProxyName } else { route.ProxyName = "" }
		// Family listener ports are independent. The legacy listen_port is
		// accepted only as an IPv4 preference when ipv4_listen_port is absent;
		// IPv6 receives its own independently allocated port.
		if route.IPv4ListenPort == 0 {
			route.IPv4ListenPort = route.ListenPort
		}
		if route.ListenPort == 0 {
			route.ListenPort = route.IPv4ListenPort
		}
		for _, assignment := range []struct { family string; port int }{
			{"IPv4", route.IPv4ListenPort}, {"IPv6", route.IPv6ListenPort},
		} {
			port := assignment.port
			if port < 0 || port > 65535 || (port > 0 && port < 1024) || port == 6053 || port == 6054 {
				return SmartDNSRoutingPlan{}, fmt.Errorf("客户端网段 %s 的 %s Mihomo SOCKS 监听端口必须为 0（自动分配）或 1024-65535，且不能占用 SmartDNS 的 6053/6054 服务端口", route.ClientCIDR, assignment.family)
			}
			if port != 0 {
				if ports[port] { return SmartDNSRoutingPlan{}, fmt.Errorf("SmartDNS 地址族监听端口重复: %d", port) }
				ports[port] = true
			}
		}
		plan.Clients = append(plan.Clients, route)
	}
	if len(plan.Clients) == 0 { return SmartDNSRoutingPlan{}, fmt.Errorf("按客户端 IP 独立代理模式至少需要一条映射") }
	sort.Slice(plan.Clients, func(i, j int) bool { return plan.Clients[i].ClientCIDR < plan.Clients[j].ClientCIDR })
	return plan, nil
}
