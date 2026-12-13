package app

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	smartDNSSharedDomesticListenerName      = "s5m-smartdns-shared-domestic"
	smartDNSSharedInternationalListenerName = "s5m-smartdns-shared-international"
	smartDNSSharedDomesticListenerPort      = 16010
	smartDNSSharedInternationalListenerPort = 16011
)

type smartDNSSharedEgressClass struct {
	resolverClass string
	groupName     string
	listenerName  string
	listenerPort  int
}

var smartDNSSharedEgressClasses = []smartDNSSharedEgressClass{
	{resolverClass: DNSEgressClassDomestic, groupName: "s5m-dns-domestic", listenerName: smartDNSSharedDomesticListenerName, listenerPort: smartDNSSharedDomesticListenerPort},
	{resolverClass: DNSEgressClassInternational, groupName: "s5m-dns-international", listenerName: smartDNSSharedInternationalListenerName, listenerPort: smartDNSSharedInternationalListenerPort},
}

// buildSmartDNSSharedEgressPrototype generates two loopback-only Mihomo SOCKS
// listeners pinned to independently validated proxy groups and the matching
// SmartDNS per-upstream proxy directives. It is deliberately not wired into
// production apply: runtime ACK/read-back and packet acceptance are later ADR
// steps. The caller supplies the exact DNS policy snapshot used for both files.
func buildSmartDNSSharedEgressPrototype(document string, policies []DNSEgressPolicy) (string, string, error) {
	if err := ValidateDNSEgressPolicies(policies); err != nil {
		return "", "", fmt.Errorf("DNS egress policy validation failed: %w", err)
	}
	if len(policies) == 0 {
		return "", "", fmt.Errorf("shared DNS egress prototype requires policies")
	}

	classGroups := make(map[string]string, len(smartDNSSharedEgressClasses))
	classPolicies := make(map[string][]DNSEgressPolicy, len(smartDNSSharedEgressClasses))
	for _, policy := range policies {
		if policy.Owner != "shared" || policy.EgressMode != DNSEgressModeProxy ||
			(policy.ResolverClass != DNSEgressClassDomestic && policy.ResolverClass != DNSEgressClassInternational) ||
			policy.Endpoint.Transport != "dot" {
			return "", "", fmt.Errorf("shared DNS prototype accepts only shared domestic/international DoT proxy policies")
		}
		if policy.LifecycleState != DNSEgressStateDesired {
			return "", "", fmt.Errorf("shared DNS prototype requires desired-state policy snapshots")
		}
		if existing := classGroups[policy.ResolverClass]; existing != "" && existing != policy.ProxyGroup {
			return "", "", fmt.Errorf("resolver class %q references multiple proxy groups", policy.ResolverClass)
		}
		classGroups[policy.ResolverClass] = policy.ProxyGroup
		classPolicies[policy.ResolverClass] = append(classPolicies[policy.ResolverClass], policy)
	}
	for _, class := range smartDNSSharedEgressClasses {
		if classGroups[class.resolverClass] == "" || len(classPolicies[class.resolverClass]) == 0 {
			return "", "", fmt.Errorf("shared DNS prototype requires at least one %s resolver policy", class.resolverClass)
		}
	}

	var root map[string]any
	if err := yaml.Unmarshal([]byte(document), &root); err != nil {
		return "", "", fmt.Errorf("decode Mihomo YAML: %w", err)
	}
	if len(root) == 0 {
		return "", "", fmt.Errorf("Mihomo YAML must be a non-empty object")
	}
	if err := validateSmartDNSSharedEgressProxyGroups(root, classGroups); err != nil {
		return "", "", err
	}

	listeners, _ := root["listeners"].([]any)
	for _, raw := range listeners {
		item, ok := raw.(map[string]any)
		if !ok {
			return "", "", fmt.Errorf("Mihomo listener entry is not an object")
		}
		name, _ := item["name"].(string)
		port, _ := item["port"].(int)
		for _, class := range smartDNSSharedEgressClasses {
			if name == class.listenerName || port == class.listenerPort {
				return "", "", fmt.Errorf("reserved shared SmartDNS listener name or port is already occupied")
			}
		}
	}
	for _, class := range smartDNSSharedEgressClasses {
		listeners = append(listeners, map[string]any{
			"name": class.listenerName, "type": "socks", "listen": "127.0.0.1",
			"port": class.listenerPort, "udp": true, "proxy": classGroups[class.resolverClass],
		})
	}
	root["listeners"] = listeners
	mihomoYAML, err := yaml.Marshal(root)
	if err != nil {
		return "", "", fmt.Errorf("encode Mihomo YAML: %w", err)
	}

	var smartDNS strings.Builder
	smartDNS.WriteString("# Prototype shared-mode resolver listeners; replace the existing 6053/6054 bind directives.\n")
	smartDNS.WriteString("bind 127.0.0.1:6053 -group s5m-dns-international\nbind-tcp 127.0.0.1:6053 -group s5m-dns-international\n")
	smartDNS.WriteString("bind 127.0.0.1:6054 -group s5m-dns-domestic\nbind-tcp 127.0.0.1:6054 -group s5m-dns-domestic\n")
	for _, class := range smartDNSSharedEgressClasses {
		fmt.Fprintf(&smartDNS, "proxy-server socks5://127.0.0.1:%d -name %s\n", class.listenerPort, class.listenerName)
	}
	for _, class := range smartDNSSharedEgressClasses {
		entries := append([]DNSEgressPolicy(nil), classPolicies[class.resolverClass]...)
		sort.Slice(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })
		for _, policy := range entries {
			endpoint, err := netip.ParseAddr(policy.Endpoint.Address)
			address := policy.Endpoint.Address
			if err == nil {
				address = endpoint.String()
			}
			target := net.JoinHostPort(address, fmt.Sprint(policy.Endpoint.Port))
			serverName := strings.TrimSpace(policy.Endpoint.TLSServerName)
			certIdentity := strings.TrimSpace(policy.Endpoint.CertIdentity)
			fmt.Fprintf(&smartDNS, "server-tls %s -host-name %s -tls-host-verify %s -group %s -proxy %s -exclude-default-group\n",
				target, serverName, certIdentity, class.groupName, class.listenerName)
		}
	}
	return string(mihomoYAML), smartDNS.String(), nil
}

func validateSmartDNSSharedEgressProxyGroups(root map[string]any, classGroups map[string]string) error {
	proxyNames := make(map[string]bool)
	if proxies, ok := root["proxies"].([]any); ok {
		for _, raw := range proxies {
			item, ok := raw.(map[string]any)
			if !ok { continue }
			name, _ := item["name"].(string)
			if name != "" { proxyNames[name] = true }
		}
	}
	groupMembers := make(map[string][]string)
	if groups, ok := root["proxy-groups"].([]any); ok {
		for _, raw := range groups {
			item, ok := raw.(map[string]any)
			if !ok { continue }
			name, _ := item["name"].(string)
			members, _ := item["proxies"].([]any)
			if name == "" { continue }
			for _, rawMember := range members {
				member, ok := rawMember.(string)
				if !ok || strings.TrimSpace(member) == "" {
					return fmt.Errorf("Mihomo proxy group %q contains an invalid member", name)
				}
				groupMembers[name] = append(groupMembers[name], member)
			}
		}
	}
	var validateGroup func(string, map[string]bool) error
	validateGroup = func(name string, visiting map[string]bool) error {
		if visiting[name] { return fmt.Errorf("Mihomo DNS proxy group %q contains a cycle", name) }
		members, ok := groupMembers[name]
		if !ok || len(members) == 0 { return fmt.Errorf("Mihomo DNS proxy group %q is missing or empty", name) }
		visiting[name] = true
		defer delete(visiting, name)
		for _, member := range members {
			if strings.EqualFold(member, "DIRECT") || strings.EqualFold(member, "REJECT") {
				return fmt.Errorf("Mihomo DNS proxy group %q contains forbidden member %q", name, member)
			}
			if _, nested := groupMembers[member]; nested {
				if err := validateGroup(member, visiting); err != nil { return err }
				continue
			}
			if !proxyNames[member] {
				return fmt.Errorf("Mihomo DNS proxy group %q references unknown proxy %q", name, member)
			}
		}
		return nil
	}
	for _, class := range smartDNSSharedEgressClasses {
		group := classGroups[class.resolverClass]
		if err := validateGroup(group, make(map[string]bool)); err != nil { return err }
	}
	return nil
}
