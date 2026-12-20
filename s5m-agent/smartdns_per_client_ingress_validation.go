package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const smartDNSPerClientIngressContractVersion = 1
const smartDNSPerClientMappingContractVersion = 2

// smartDNSPerClientIngressContract is supplied only after the host-side
// ingress controller has provisioned and attested the routed dataplane.
// This validator is intentionally separate from validateSmartDNSConfig:
// shared-mode policy remains unchanged and never accepts non-loopback binds.
type smartDNSPerClientIngressMapping struct {
	ClientCIDR      string `json:"client_cidr"`
	Family          string `json:"family"`
	GroupName       string `json:"group_name"`
	ProxyName       string `json:"proxy_name"`
	ListenerName    string `json:"listener_name"`
	ListenerAddress string `json:"listener_address"`
	ListenerPort    int    `json:"listener_port"`
}

type smartDNSPerClientIngressContract struct {
	Version      int      `json:"version"`
	MappingVersion int `json:"mapping_version,omitempty"`
	Ready        bool     `json:"ready"`
	IPv4Address  string   `json:"ipv4_address"`
	IPv6Address  string   `json:"ipv6_address"`
	ClientCIDRs  []string `json:"client_cidrs"`
	Mappings     []smartDNSPerClientIngressMapping `json:"mappings"`
	Generation uint64 `json:"generation,omitempty"`
	MihomoSHA256 string `json:"mihomo_sha256,omitempty"`
	SmartDNSSHA256 string `json:"smartdns_sha256,omitempty"`
	MappingSHA256 string `json:"mapping_sha256,omitempty"`
}

type smartDNSPerClientGroup struct {
	cidr string
}

func validateSmartDNSConfigWithIngress(data []byte, contract smartDNSPerClientIngressContract) error {
	return validateSmartDNSConfigWithIngressInternal(data, contract, false)
}

// validateSmartDNSConfigWithContractBoundIngress is required before any
// per-client config transaction. Runtime status may use the host-only
// attestation contract without mappings, but publication must bind every
// CIDR to one exact SmartDNS and Mihomo listener/outbound pair.
func validateSmartDNSConfigWithContractBoundIngress(data []byte, contract smartDNSPerClientIngressContract) error {
	return validateSmartDNSConfigWithIngressInternal(data, contract, true)
}

func validateSmartDNSConfigWithIngressInternal(data []byte, contract smartDNSPerClientIngressContract, requireMappings bool) error {
	if contract.Version != smartDNSPerClientIngressContractVersion || !contract.Ready {
		return fmt.Errorf("per-client DNS ingress contract is missing, unsupported, or not ready")
	}
	if len(data) == 0 || len(data) > 8<<10 {
		return fmt.Errorf("SmartDNS per-client config must be non-empty and at most 8 KiB")
	}
	if smartDNSControlChars.Match(data) {
		return fmt.Errorf("SmartDNS per-client config contains control characters")
	}

	if len(contract.ClientCIDRs) == 0 || len(contract.ClientCIDRs) > 128 {
		return fmt.Errorf("per-client ingress contract must contain 1..128 client CIDRs")
	}
	cidrs := make(map[string]bool, len(contract.ClientCIDRs))
	hasIPv4CIDR, hasIPv6CIDR := false, false
	for _, raw := range contract.ClientCIDRs {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return fmt.Errorf("invalid client CIDR in ingress contract")
		}
		if prefix.String() != raw || prefix != prefix.Masked() {
			return fmt.Errorf("client CIDR in ingress contract is not canonical")
		}
		prefix = prefix.Masked()
		if prefix.Bits() == 0 || !prefix.Addr().IsGlobalUnicast() || prefix.Addr().IsUnspecified() || prefix.Addr().IsLoopback() || prefix.Addr().IsLinkLocalUnicast() || prefix.Addr().IsMulticast() || prefix.Addr().Is4In6() {
			return fmt.Errorf("client CIDR is too broad or uses a reserved address family")
		}
		cidr := prefix.String()
		if cidrs[cidr] {
			return fmt.Errorf("duplicate client CIDR in ingress contract: %s", cidr)
		}
		for existing := range cidrs {
			other, _ := netip.ParsePrefix(existing)
			if prefix.Addr().Is4() == other.Addr().Is4() &&
				(prefix.Contains(other.Addr()) || other.Contains(prefix.Addr())) {
				return fmt.Errorf("overlapping client CIDRs in ingress contract")
			}
		}
		cidrs[cidr] = true
		if prefix.Addr().Is4() {
			hasIPv4CIDR = true
		} else {
			hasIPv6CIDR = true
		}
	}
	if len(cidrs) == 0 {
		return fmt.Errorf("per-client ingress contract has no client CIDRs")
	}
	mappingRequired := requireMappings || len(contract.Mappings) > 0
	if mappingRequired && contract.MappingVersion != smartDNSPerClientMappingContractVersion {
		return fmt.Errorf("per-client mapping contract version is missing or unsupported")
	}
	if requireMappings && len(contract.Mappings) != len(cidrs)*2 {
		return fmt.Errorf("per-client ingress contract must bind exactly one IPv4 and one IPv6 listener to every client CIDR")
	}
	if len(contract.Mappings) > 0 && len(contract.Mappings) != len(cidrs)*2 {
		return fmt.Errorf("per-client ingress contract contains an incomplete family listener mapping set")
	}
	mappingsByCIDR := make(map[string]map[string]smartDNSPerClientIngressMapping, len(cidrs))
	mappingsByListener := make(map[string]smartDNSPerClientIngressMapping, len(contract.Mappings))
	usedListenerPorts := make(map[int]bool, len(contract.Mappings))
	for _, mapping := range contract.Mappings {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(mapping.ClientCIDR))
		if err != nil || prefix.String() != mapping.ClientCIDR || prefix != prefix.Masked() || !cidrs[mapping.ClientCIDR] {
			return fmt.Errorf("per-client ingress mapping contains an invalid or unattested CIDR")
		}
		if mapping.Family != "ipv4" && mapping.Family != "ipv6" {
			return fmt.Errorf("per-client ingress mapping has an invalid address family")
		}
		// DNS egress family is independent of the client's ingress CIDR family:
		// every client receives both IPv4 and IPv6 DoT routes.
		expectedPrefix := "s5m-smartdns-" + mapping.Family + "-"
		if mapping.ProxyName == "" || mapping.ProxyName != strings.TrimSpace(mapping.ProxyName) || mapping.GroupName == "" ||
			mapping.ListenerAddress != "127.0.0.1" || mapping.ListenerPort < 1024 || mapping.ListenerPort > 65535 || mapping.ListenerPort == 6053 || mapping.ListenerPort == 6054 ||
			mapping.ListenerName != fmt.Sprintf("%s%d", expectedPrefix, mapping.ListenerPort) {
			return fmt.Errorf("per-client ingress mapping contains an invalid proxy or family listener assignment")
		}
		if mappingsByCIDR[mapping.ClientCIDR] == nil { mappingsByCIDR[mapping.ClientCIDR] = make(map[string]smartDNSPerClientIngressMapping, 2) }
		if _, duplicate := mappingsByCIDR[mapping.ClientCIDR][mapping.Family]; duplicate || mappingsByListener[mapping.ListenerName].ListenerName != "" || usedListenerPorts[mapping.ListenerPort] {
			return fmt.Errorf("per-client ingress contract contains duplicate CIDR/family, listener name, or listener port")
		}
		mappingsByCIDR[mapping.ClientCIDR][mapping.Family] = mapping
		mappingsByListener[mapping.ListenerName] = mapping
		usedListenerPorts[mapping.ListenerPort] = true
	}
	for cidr := range cidrs {
		pair := mappingsByCIDR[cidr]
		if mappingRequired && (pair["ipv4"].ListenerName == "" || pair["ipv6"].ListenerName == "" ||
			pair["ipv4"].GroupName != pair["ipv6"].GroupName ||
			pair["ipv4"].ListenerPort == pair["ipv6"].ListenerPort) {
			return fmt.Errorf("client %s does not have one complete, uniquely pinned IPv4/IPv6 listener pair", cidr)
		}
	}

	ingressAddresses := make(map[string]bool, 2)
	if hasIPv4CIDR {
		if err := addValidatedIngressAddress(ingressAddresses, contract.IPv4Address, true); err != nil {
			return fmt.Errorf("invalid IPv4 ingress address: %w", err)
		}
	} else if strings.TrimSpace(contract.IPv4Address) != "" {
		return fmt.Errorf("IPv4 ingress address supplied without IPv4 client CIDRs")
	}
	if hasIPv6CIDR {
		if err := addValidatedIngressAddress(ingressAddresses, contract.IPv6Address, false); err != nil {
			return fmt.Errorf("invalid IPv6 ingress address: %w", err)
		}
	} else if strings.TrimSpace(contract.IPv6Address) != "" {
		return fmt.Errorf("IPv6 ingress address supplied without IPv6 client CIDRs")
	}
	for cidr := range cidrs {
		prefix, _ := netip.ParsePrefix(cidr)
		for address := range ingressAddresses {
			ip, _ := netip.ParseAddr(address)
			if prefix.Contains(ip) {
				return fmt.Errorf("client CIDR overlaps an attested ingress address")
			}
		}
	}

	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	var sharedConfig strings.Builder
	ingressUDP, ingressTCP := map[string]int{}, map[string]int{}
	proxies := make(map[string]int)
	groups := make(map[string]*smartDNSPerClientGroup)
	var activeGroup string
	serverGroups := make(map[string]bool)
	serverProxyByGroupFamily := make(map[string]map[string]string)
	upstreamCounts := make(map[string]int)
	upstreamCountsByGroupFamily := make(map[string]int)

	for lineNo, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 && fields[0] != "group-end" {
			return fmt.Errorf("line %d has invalid directive syntax", lineNo+1)
		}

		switch fields[0] {
		case "bind", "bind-tcp":
			if strings.HasSuffix(fields[1], ":6055") {
				if len(fields) != 2 {
					return fmt.Errorf("line %d: ingress bind does not accept extra options", lineNo+1)
				}
				host, port, err := net.SplitHostPort(fields[1])
				if err != nil || port != "6055" {
					return fmt.Errorf("line %d: invalid ingress bind", lineNo+1)
				}
				ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
				if err != nil || !ingressAddresses[ip.String()] {
					return fmt.Errorf("line %d: ingress bind is not an attested address", lineNo+1)
				}
				if fields[0] == "bind" {
					ingressUDP[ip.String()]++
				} else {
					ingressTCP[ip.String()]++
				}
				continue
			}
			sharedConfig.WriteString(line + "\n")
		case "proxy-server":
			if len(fields) != 4 || fields[2] != "-name" {
				return fmt.Errorf("line %d: invalid per-client proxy-server syntax", lineNo+1)
			}
			u, err := url.Parse(fields[1])
			if err != nil || u.Scheme != "socks5" || u.User != nil ||
				u.Hostname() != "127.0.0.1" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
				return fmt.Errorf("line %d: per-client SOCKS endpoint must be loopback-only", lineNo+1)
			}
			port, err := strconv.Atoi(u.Port())
			if err != nil || port < 1024 || port > 65535 {
				return fmt.Errorf("line %d: invalid per-client SOCKS port", lineNo+1)
			}
			name := fields[3]
			mapping, mapped := mappingsByListener[name]
			if mappingRequired && (!mapped || mapping.ListenerPort != port) {
				return fmt.Errorf("line %d: SOCKS endpoint is not bound to the contract-assigned family listener", lineNo+1)
			}
			if mappingRequired && name != fmt.Sprintf("s5m-smartdns-%s-%d", mapping.Family, port) {
				return fmt.Errorf("line %d: proxy name does not encode its assigned address family", lineNo+1)
			}
			if !mappingRequired && !strings.HasPrefix(name, "s5m-smartdns-") {
				return fmt.Errorf("line %d: unmanaged per-client SOCKS proxy name", lineNo+1)
			}
			if proxies[name] != 0 { return fmt.Errorf("line %d: duplicate SOCKS proxy declaration", lineNo+1) }
			proxies[name] = port
		case "group-begin":
			if len(fields) != 2 || activeGroup != "" {
				return fmt.Errorf("line %d: invalid or nested group-begin", lineNo+1)
			}
			group := fields[1]
			if !strings.HasPrefix(group, "s5m-smartdns-group-") {
				return fmt.Errorf("line %d: unmanaged group name", lineNo+1)
			}
			if groups[group] != nil {
				return fmt.Errorf("line %d: duplicate group", lineNo+1)
			}
			groups[group] = &smartDNSPerClientGroup{}
			activeGroup = group
		case "group-match":
			if len(fields) != 3 || fields[1] != "-client-ip" || activeGroup == "" || groups[activeGroup].cidr != "" {
				return fmt.Errorf("line %d: invalid group-match scope or syntax", lineNo+1)
			}
			prefix, err := netip.ParsePrefix(fields[2])
			if err != nil {
				return fmt.Errorf("line %d: invalid group-match CIDR", lineNo+1)
			}
			if prefix.String() != fields[2] || prefix != prefix.Masked() {
				return fmt.Errorf("line %d: group-match CIDR must be canonical", lineNo+1)
			}
			cidr := prefix.String()
			if !cidrs[cidr] {
				return fmt.Errorf("line %d: group-match CIDR is not in the attested allowlist", lineNo+1)
			}
			groups[activeGroup].cidr = cidr
		case "group-end":
			if len(fields) != 1 || activeGroup == "" || groups[activeGroup].cidr == "" {
				return fmt.Errorf("line %d: invalid group-end", lineNo+1)
			}
			activeGroup = ""
		case "server-quic":
			return fmt.Errorf("line %d: per-client mode does not permit DoQ upstreams", lineNo+1)
		case "server-https":
			if activeGroup != "" {
				return fmt.Errorf("line %d: server upstream cannot be nested inside a client match block", lineNo+1)
			}
			group, proxy, hostIP := "", "", ""
			groupCount, proxyCount, excludedCount, hostIPCount := 0, 0, 0, 0
			excluded := false
			for i := 2; i < len(fields); i++ {
				switch fields[i] {
				case "-host-name", "-tls-host-verify", "-host-ip", "-group", "-proxy":
					if i+1 >= len(fields) { return fmt.Errorf("line %d: missing DoH option value", lineNo+1) }
					value := fields[i+1]
					switch fields[i] {
					case "-host-name", "-tls-host-verify":
					case "-host-ip":
						hostIPCount++
						hostIP = value
					case "-group":
						groupCount++
						group = value
					case "-proxy":
						proxyCount++
						proxy = value
					}
					i++
				case "-exclude-default-group":
					excludedCount++
					excluded = true
				default:
					return fmt.Errorf("line %d: unsupported per-client DoH option %q", lineNo+1, fields[i])
				}
			}
			if groupCount != 1 || proxyCount != 1 || excludedCount != 1 || !excluded || hostIPCount != 1 {
				return fmt.Errorf("line %d: every per-client DoH upstream must pin one group, proxy, host IP and exclude the default group", lineNo+1)
			}
			endpointIP, ipErr := netip.ParseAddr(strings.Trim(hostIP, "[]"))
			if ipErr != nil {
				return fmt.Errorf("line %d: per-client DoH host IP must be a literal IP address", lineNo+1)
			}
			if _, ok := proxies[proxy]; !ok {
				return fmt.Errorf("line %d: DoH upstream references an undeclared proxy", lineNo+1)
			}
			if endpointErr := validateSmartDNSUpstreamEndpoint("server-https", fields[1], fields[2:]); endpointErr != nil {
				return fmt.Errorf("line %d: invalid DoH upstream: %w", lineNo+1, endpointErr)
			}
			family := "ipv6"
			if endpointIP.Is4() { family = "ipv4" }
			if mappingRequired {
				var expected *smartDNSPerClientIngressMapping
				for _, pair := range mappingsByCIDR {
					for _, candidate := range pair {
						if candidate.GroupName == group && candidate.Family == family { copy := candidate; expected = &copy; break }
					}
				}
				if expected == nil || expected.ListenerName != proxy {
					return fmt.Errorf("line %d: DoH endpoint family is not pinned to its contract-assigned listener", lineNo+1)
				}
			}
			serverGroups[group] = true
			if serverProxyByGroupFamily[group] == nil { serverProxyByGroupFamily[group] = make(map[string]string) }
			if existingProxy, ok := serverProxyByGroupFamily[group][family]; ok && existingProxy != proxy {
				return fmt.Errorf("line %d: one client group family references multiple proxy listeners", lineNo+1)
			}
			serverProxyByGroupFamily[group][family] = proxy
			upstreamCounts[group]++
			upstreamCountsByGroupFamily[group+"|"+family]++
			sharedConfig.WriteString(line + "\\n")
		case "server-tls":
			if activeGroup != "" {
				return fmt.Errorf("line %d: server upstream cannot be nested inside a client match block", lineNo+1)
			}
			group, proxy, excluded := "", "", false
			groupCount, proxyCount, excludedCount := 0, 0, 0
			for i := 2; i < len(fields); i++ {
				switch fields[i] {
				case "-host-name", "-tls-host-verify":
					if i+1 >= len(fields) { return fmt.Errorf("line %d: missing TLS hostname option value", lineNo+1) }
					i++
				case "-group":
					groupCount++
					if i+1 >= len(fields) { return fmt.Errorf("line %d: missing upstream group", lineNo+1) }
					group = fields[i+1]
					i++
				case "-proxy":
					proxyCount++
					if i+1 >= len(fields) { return fmt.Errorf("line %d: missing upstream proxy", lineNo+1) }
					proxy = fields[i+1]
					i++
				case "-exclude-default-group":
					excludedCount++
					excluded = true
				default:
					return fmt.Errorf("line %d: unsupported per-client DoT option %q", lineNo+1, fields[i])
				}
			}
			// The option scan above has already counted all security-sensitive
			// flags; do not accept unknown SmartDNS upstream options here.

			if group == "china-dot" {
				if groupCount != 1 || proxyCount != 0 || excludedCount != 1 || !excluded {
					return fmt.Errorf("line %d: china-dot upstream must use its fixed group, no proxy, and exclude the default group", lineNo+1)
				}
				if endpointErr := validateSmartDNSUpstreamEndpoint("server-tls", fields[1], fields[2:]); endpointErr != nil {
					return fmt.Errorf("line %d: invalid china-dot encrypted upstream: %w", lineNo+1, endpointErr)
				}
				sharedConfig.WriteString(line + "\n")
				continue
			}
			return fmt.Errorf("line %d: per-client overseas upstreams must use hostname-based DoH over HTTPS/443", lineNo+1)
			if groupCount != 1 || proxyCount != 1 || excludedCount != 1 || !excluded {
				return fmt.Errorf("line %d: every per-client DoT upstream must be pinned to one group/proxy and exclude the default group", lineNo+1)
			}
			host, _, splitErr := net.SplitHostPort(fields[1])
			endpointIP, ipErr := netip.ParseAddr(strings.Trim(host, "[]"))
			if splitErr != nil || ipErr != nil {
				return fmt.Errorf("line %d: per-client DoT endpoint must use a literal IP address", lineNo+1)
			}
			family := "ipv6"
			if endpointIP.Is4() { family = "ipv4" }
			if _, ok := proxies[proxy]; !ok {
				return fmt.Errorf("line %d: upstream references an undeclared proxy", lineNo+1)
			}
			if endpointErr := validateSmartDNSUpstreamEndpoint("server-tls", fields[1], fields[2:]); endpointErr != nil {
				return fmt.Errorf("line %d: invalid encrypted upstream: %w", lineNo+1, endpointErr)
			}
			if mappingRequired {
				var expected *smartDNSPerClientIngressMapping
				for _, pair := range mappingsByCIDR {
					for _, candidate := range pair {
						if candidate.GroupName == group && candidate.Family == family { copy := candidate; expected = &copy; break }
					}
				}
				if expected == nil || expected.ListenerName != proxy {
					return fmt.Errorf("line %d: DoT endpoint family is not pinned to its contract-assigned listener", lineNo+1)
				}
			}
			serverGroups[group] = true
			if serverProxyByGroupFamily[group] == nil { serverProxyByGroupFamily[group] = make(map[string]string) }
			if existingProxy, ok := serverProxyByGroupFamily[group][family]; ok && existingProxy != proxy {
				return fmt.Errorf("line %d: one client group family references multiple proxy listeners", lineNo+1)
			}
			serverProxyByGroupFamily[group][family] = proxy
			upstreamCounts[group]++
			upstreamCountsByGroupFamily[group+"|"+family]++
			sharedConfig.WriteString(line + "\n")
		default:
			sharedConfig.WriteString(line + "\n")
		}
	}
	if activeGroup != "" {
		return fmt.Errorf("unterminated per-client group")
	}
	for address := range ingressAddresses {
		if ingressUDP[address] != 1 || ingressTCP[address] != 1 {
			return fmt.Errorf("ingress address %s must have both UDP and TCP listeners", address)
		}
	}
	if len(ingressUDP) != len(ingressAddresses) || len(ingressTCP) != len(ingressAddresses) {
		return fmt.Errorf("unexpected or duplicate ingress listener address")
	}
	if len(groups) != len(cidrs) || len(proxies) != len(cidrs)*2 {
		return fmt.Errorf("per-client group/proxy count does not match the attested CIDR and address-family set")
	}
	seenCIDRs := make(map[string]bool, len(groups))
	for group, entry := range groups {
		if entry.cidr == "" || upstreamCounts[group] == 0 || !serverGroups[group] {
			return fmt.Errorf("group %s has no matching CIDR or encrypted upstream", group)
		}
		if seenCIDRs[entry.cidr] { return fmt.Errorf("multiple groups map to the same client CIDR") }
		seenCIDRs[entry.cidr] = true
		if mappingRequired {
			pair := mappingsByCIDR[entry.cidr]
			v4, v4ok := pair["ipv4"]; v6, v6ok := pair["ipv6"]
			if !v4ok || !v6ok || group != v4.GroupName || group != v6.GroupName {
				return fmt.Errorf("group %s does not match its contract-bound client family pair", group)
			}
			if serverProxyByGroupFamily[group]["ipv4"] != v4.ListenerName || serverProxyByGroupFamily[group]["ipv6"] != v6.ListenerName ||
				upstreamCountsByGroupFamily[group+"|ipv4"] == 0 || upstreamCountsByGroupFamily[group+"|ipv6"] == 0 {
				return fmt.Errorf("group %s does not contain both contract-bound family upstream routes", group)
			}
			if _, ok := proxies[v4.ListenerName]; !ok { return fmt.Errorf("group %s has no contract-assigned IPv4 SOCKS listener", group) }
			if _, ok := proxies[v6.ListenerName]; !ok { return fmt.Errorf("group %s has no contract-assigned IPv6 SOCKS listener", group) }
		}
	}
	for cidr := range cidrs {
		if !seenCIDRs[cidr] {
			return fmt.Errorf("attested client CIDR %s has no SmartDNS group", cidr)
		}
	}
	for proxy := range proxies {
		used := false
		for _, familyProxies := range serverProxyByGroupFamily {
			for _, upstreamProxy := range familyProxies { if upstreamProxy == proxy { used = true; break } }
			if used { break }
		}
		if !used { return fmt.Errorf("declared per-client proxy is not used by a family-specific upstream") }
	}
	if err := validateSmartDNSConfig([]byte(sharedConfig.String())); err != nil {
		return fmt.Errorf("shared resolver policy validation failed: %w", err)
	}
	return nil
}

// validateSmartDNSHostIngressContract binds the Master-supplied runtime plan to
// the fresh, root-owned host-controller attestation mounted read-only into this
// Agent. The contract's Ready bit is never treated as proof by itself.
func validateSmartDNSHostIngressContract(contract smartDNSPerClientIngressContract, attestation smartDNSHostIngressAttestation) error {
	if contract.Version != smartDNSPerClientIngressContractVersion || !contract.Ready {
		return fmt.Errorf("per-client ingress contract is missing, unsupported, or not ready")
	}
	if err := validateSmartDNSHostIngressAttestation(attestation); err != nil {
		return fmt.Errorf("fresh local host ingress attestation is invalid: %w", err)
	}
	if !attestation.SourceIPPreserved || !attestation.FirewallReady || !attestation.FirewallPersistent || !attestation.UDPReady || !attestation.TCPReady {
		return fmt.Errorf("local host ingress attestation does not prove source-IP preservation, persistent firewall, and UDP/TCP readiness")
	}
	if contract.IPv4Address != attestation.IPv4Address || contract.IPv6Address != attestation.IPv6Address {
		return fmt.Errorf("Master ingress addresses do not match the fresh local host attestation")
	}
	contractCIDRs := make(map[string]struct{}, len(contract.ClientCIDRs))
	for _, raw := range contract.ClientCIDRs {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || prefix.String() != raw || prefix != prefix.Masked() {
			return fmt.Errorf("Master ingress contract contains a non-canonical client CIDR")
		}
		if _, duplicate := contractCIDRs[prefix.String()]; duplicate {
			return fmt.Errorf("Master ingress contract contains a duplicate client CIDR")
		}
		contractCIDRs[prefix.String()] = struct{}{}
	}
	attestedCIDRs := make(map[string]struct{}, len(attestation.ClientCIDRs))
	for _, raw := range attestation.ClientCIDRs {
		attestedCIDRs[raw] = struct{}{}
	}
	if len(contractCIDRs) == 0 || len(contractCIDRs) != len(attestedCIDRs) {
		return fmt.Errorf("Master ingress CIDR set does not exactly match the local host attestation")
	}
	for cidr := range contractCIDRs {
		if _, ok := attestedCIDRs[cidr]; !ok {
			return fmt.Errorf("Master ingress CIDR %s is not present in the local host attestation", cidr)
		}
	}
	return nil
}

// validateSmartDNSHostIngressObservation requires each attested ingress IP to
// exist on an active, non-loopback interface in the Agent network namespace.
// Host-interface names are intentionally not compared: the host's physical
// NIC and the container's routed veth have different namespace-local names.
func validateSmartDNSHostIngressObservation(attestation smartDNSHostIngressAttestation, observation smartDNSIngressObservation) error {
	for _, address := range []string{attestation.IPv4Address, attestation.IPv6Address} {
		if address == "" {
			continue
		}
		if strings.TrimSpace(observation.AddressInterfaces[address]) == "" {
			return fmt.Errorf("attested ingress address %s is absent from active Agent interfaces", address)
		}
	}
	return nil
}

// validateSmartDNSIngressBeforeServiceStartWithState is the s6 SmartDNS
// service guard. A persisted per-client config is not permission to bind after
// reboot: the current root-owned host proof and current Agent interface state
// must still match before SmartDNS is allowed to open the ingress sockets.
func validateSmartDNSIngressBeforeServiceStartWithState(data []byte, attestation smartDNSHostIngressAttestation, observation smartDNSIngressObservation) error {
	if !hasPerClientSmartDNSDirectives(data) {
		return nil
	}
	contract := smartDNSPerClientIngressContract{
		Version: smartDNSPerClientIngressContractVersion, Ready: true,
		IPv4Address: attestation.IPv4Address, IPv6Address: attestation.IPv6Address,
		ClientCIDRs: append([]string(nil), attestation.ClientCIDRs...),
	}
	if err := validateSmartDNSHostIngressContract(contract, attestation); err != nil {
		return fmt.Errorf("persisted per-client SmartDNS config has no current host ingress proof: %w", err)
	}
	if err := validateSmartDNSConfigWithIngress(data, contract); err != nil {
		return fmt.Errorf("persisted per-client SmartDNS config no longer matches the attested ingress: %w", err)
	}
	if err := validateSmartDNSHostIngressObservation(attestation, observation); err != nil {
		return fmt.Errorf("persisted per-client SmartDNS ingress address is not present on an active Agent interface: %w", err)
	}
	return nil
}

// validateSmartDNSIngressBeforeServiceStart is called by the supervised
// SmartDNS run script on start and periodically while the daemon is running.
// Shared-mode configs remain independent of the per-client host attestation.
func validateSmartDNSAgentBindingConfig(data []byte) error {
	if len(data) == 0 || len(data) > 64<<10 {
		return fmt.Errorf("Agent binding configuration is missing or exceeds 64 KiB")
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return fmt.Errorf("Agent binding configuration is invalid: %w", err)
	}
	if strings.TrimSpace(cfg.CentralURL) == "" || strings.TrimSpace(cfg.Token) == "" {
		return fmt.Errorf("Agent is not bound to Master; SmartDNS must remain stopped")
	}
	return nil
}

func validateSmartDNSIngressBeforeServiceStart() error {
	if !smartDNSFeatureSupported() {
		return fmt.Errorf("SmartDNS runtime is not included in this Agent image")
	}
	bindingData, err := readSmartDNSFileNoFollow(filepath.Join(mihomoHome(), "agent.json"), 64<<10)
	if err != nil {
		return fmt.Errorf("read Agent binding before SmartDNS service start: %w", err)
	}
	if err := validateSmartDNSAgentBindingConfig(bindingData); err != nil {
		return err
	}
	data, err := readSmartDNSConfig()
	if err != nil {
		return fmt.Errorf("read persisted SmartDNS config before service start: %w", err)
	}
	if !hasPerClientSmartDNSDirectives(data) {
		return nil
	}
	attestation, err := readSmartDNSHostIngressAttestation()
	if err != nil {
		return fmt.Errorf("read current host ingress attestation before SmartDNS start: %w", err)
	}
	observation, err := collectSmartDNSIngressObservation(defaultSmartDNSIngressObservationDependencies())
	if err != nil {
		return fmt.Errorf("observe current Agent ingress interfaces before SmartDNS start: %w", err)
	}
	return validateSmartDNSIngressBeforeServiceStartWithState(data, attestation, observation)
}

// validateSmartDNSPerClientMihomoBindings binds each SmartDNS SOCKS endpoint
// to the exact loopback-only Mihomo listener and outbound named by the ingress
// contract. Both documents are applied in one durable transaction.
func validateSmartDNSPerClientMihomoBindings(mihomoYAML []byte, contract smartDNSPerClientIngressContract) error {
	if contract.MappingVersion != smartDNSPerClientMappingContractVersion || len(contract.Mappings) == 0 {
		return fmt.Errorf("per-client Mihomo validation requires mapping contract v2")
	}
	if len(mihomoYAML) == 0 || len(mihomoYAML) > 2<<20 {
		return fmt.Errorf("per-client Mihomo YAML is empty or exceeds 2 MiB")
	}
	type listener struct {
		Name   string `yaml:"name"`
		Type   string `yaml:"type"`
		Listen string `yaml:"listen"`
		Port   int    `yaml:"port"`
		UDP    bool   `yaml:"udp"`
		Proxy  string `yaml:"proxy"`
	}
	var document struct {
		Proxies []struct {
			Name string `yaml:"name"`
		} `yaml:"proxies"`
		Listeners []listener `yaml:"listeners"`
	}
	if err := yaml.Unmarshal(mihomoYAML, &document); err != nil {
		return fmt.Errorf("decode Mihomo listener contract: %w", err)
	}
	proxyNames := make(map[string]bool, len(document.Proxies))
	for _, proxy := range document.Proxies {
		if strings.TrimSpace(proxy.Name) != "" {
			proxyNames[proxy.Name] = true
		}
	}
	expected := make(map[string]smartDNSPerClientIngressMapping, len(contract.Mappings))
	expectedPorts := make(map[int]string, len(contract.Mappings))
	for _, mapping := range contract.Mappings {
		if (mapping.Family != "ipv4" && mapping.Family != "ipv6") ||
			mapping.ListenerName != fmt.Sprintf("s5m-smartdns-%s-%d", mapping.Family, mapping.ListenerPort) ||
			mapping.ListenerPort < 1024 || mapping.ListenerPort > 65535 || mapping.ListenerPort == 6053 || mapping.ListenerPort == 6054 ||
			mapping.ListenerAddress != "127.0.0.1" || mapping.ProxyName == "" || mapping.GroupName == "" || !proxyNames[mapping.ProxyName] {
			return fmt.Errorf("ingress contract contains an invalid Mihomo outbound/listener mapping")
		}
		if _, duplicate := expected[mapping.ListenerName]; duplicate || expectedPorts[mapping.ListenerPort] != "" {
			return fmt.Errorf("ingress contract contains duplicate Mihomo listener assignments")
		}
		expected[mapping.ListenerName] = mapping
		expectedPorts[mapping.ListenerPort] = mapping.ListenerName
	}
	if len(expected) == 0 {
		return fmt.Errorf("ingress contract has no per-client Mihomo listener mappings")
	}
	found := make(map[string]bool, len(expected))
	for _, item := range document.Listeners {
		if strings.HasPrefix(item.Name, "s5m-smartdns-") {
			mapping, ok := expected[item.Name]
			if !ok {
				return fmt.Errorf("Mihomo contains an unmanaged reserved SmartDNS listener %q", item.Name)
			}
			if found[item.Name] {
				return fmt.Errorf("Mihomo contains duplicate SmartDNS listener %q", item.Name)
			}
			if item.Type != "socks" || item.Listen != mapping.ListenerAddress ||
				item.Port != mapping.ListenerPort || !item.UDP || item.Proxy != mapping.ProxyName {
				return fmt.Errorf("Mihomo listener %q does not exactly match its ingress contract assignment", item.Name)
			}
			found[item.Name] = true
		}
		if expectedName := expectedPorts[item.Port]; expectedName != "" && item.Name != expectedName {
			return fmt.Errorf("Mihomo listener port %d collides with contract listener %q", item.Port, expectedName)
		}
	}
	if len(found) != len(expected) {
		return fmt.Errorf("Mihomo is missing one or more contract-bound SmartDNS SOCKS listeners")
	}
	return nil
}

func addValidatedIngressAddress(addresses map[string]bool, raw string, wantIPv4 bool) error {
	ip, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || ip.String() != raw || !ip.IsGlobalUnicast() || ip.IsUnspecified() || ip.IsLoopback() || ip.Zone() != "" || ip.Is4In6() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.Is4() != wantIPv4 {
		return fmt.Errorf("address is not a usable unicast address for the configured family")
	}
	if addresses[ip.String()] {
		return fmt.Errorf("duplicate ingress address")
	}
	addresses[ip.String()] = true
	return nil
}


// hasPerClientSmartDNSDirectives identifies configs that must never pass
// through the legacy shared-mode validator/transaction without an ingress
// contract. It is a conservative detector, not a replacement for validation.
func hasPerClientSmartDNSDirectives(data []byte) bool {
	for _, raw := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "proxy-server":
			// Shared mode may declare an isolated Bootstrap SOCKS proxy. Only
			// the Agent-managed per-client listener namespace requires host
			// ingress attestation.
			for i := 1; i+1 < len(fields); i++ {
				if fields[i] == "-name" && strings.HasPrefix(fields[i+1], "s5m-smartdns-") {
					return true
				}
			}
		case "group-begin", "group-match":
			return true
		case "server-tls", "server-https", "server-quic":
			for i := 1; i+1 < len(fields); i++ {
				if fields[i] == "-group" && strings.HasPrefix(fields[i+1], "s5m-smartdns-group-") {
					return true
				}
				if fields[i] == "-proxy" && strings.HasPrefix(fields[i+1], "s5m-smartdns-") {
					return true
				}
			}
		case "bind", "bind-tcp":
			if len(fields) > 1 && strings.HasSuffix(fields[1], ":6055") {
				return true
			}
		}
	}
	return false
}


// waitForSmartDNSIngressListeners confirms that SmartDNS has bound UDP and
// TCP sockets to every exact contract address before the joint transaction is
// committed. It deliberately does not send a query from the Agent's own source
// address: that address is not expected to belong to any client CIDR mapping.
func smartDNSIngressAddressSocketsBound(address string) (bool, error) {
	return smartDNSAddressSocketsBound(address, smartDNSPerClientIngressPort, false)
}

// smartDNSAddressSocketsBound requires both exact UDP and TCP socket inodes to
// be owned by one SmartDNS PID. Socket-table presence alone can be a false
// positive when another local process occupies the port.
func smartDNSAddressSocketsBound(address string, port int, allowLoopback bool) (bool, error) {
	pidsOutput, err := exec.Command("pidof", "smartdns").Output()
	if err != nil {
		return false, nil
	}
	pids := make([]int, 0)
	for _, rawPID := range strings.Fields(string(pidsOutput)) {
		pid, parseErr := strconv.Atoi(rawPID)
		if parseErr == nil && pid > 0 {
			pids = append(pids, pid)
		}
	}
	return smartDNSAddressSocketsBoundWithProcRoot("/proc", address, port, allowLoopback, pids)
}

// smartDNSAddressSocketsBoundWithProcRoot keeps procfs parsing and process
// ownership testable without weakening the production /proc + pidof checks.
func smartDNSAddressSocketsBoundWithProcRoot(procRoot, address string, port int, allowLoopback bool, pids []int) (bool, error) {
	ip, err := netip.ParseAddr(strings.TrimSpace(address))
	if err != nil || ip.IsUnspecified() || ip.Zone() != "" || ip.Is4In6() || ip.IsMulticast() || ip.IsLinkLocalUnicast() ||
		(allowLoopback && !ip.IsLoopback()) || (!allowLoopback && ip.IsLoopback()) || port < 1 || port > 65535 {
		return false, fmt.Errorf("invalid SmartDNS listener address or port")
	}
	ipv6 := ip.Is6()
	udpPath, tcpPath := "udp", "tcp"
	if ipv6 {
		udpPath, tcpPath = "udp6", "tcp6"
	}
	udp, err := os.ReadFile(filepath.Join(procRoot, "net", udpPath))
	if err != nil {
		return false, fmt.Errorf("read UDP socket table: %w", err)
	}
	tcp, err := os.ReadFile(filepath.Join(procRoot, "net", tcpPath))
	if err != nil {
		return false, fmt.Errorf("read TCP socket table: %w", err)
	}
	udpInodes := procSocketTableExactListenerInodes(udp, ipv6, port, ip.String(), false)
	tcpInodes := procSocketTableExactListenerInodes(tcp, ipv6, port, ip.String(), true)
	if len(udpInodes) == 0 || len(tcpInodes) == 0 {
		return false, nil
	}
	for _, pid := range pids {
		if pid <= 0 {
			continue
		}
		owned, ownerErr := procProcessOwnsSocketInodes(procRoot, pid, udpInodes, tcpInodes)
		if ownerErr != nil {
			if os.IsNotExist(ownerErr) {
				continue // process exited during the readiness snapshot
			}
			return false, ownerErr
		}
		if owned {
			return true, nil
		}
	}
	return false, nil
}

// waitForSmartDNSIngressListeners confirms exact UDP and TCP socket binds. It
// deliberately does not send a DNS query from the Agent's own source address,
// which is not expected to belong to any mapped client CIDR.
func waitForSmartDNSIngressListeners(contract smartDNSPerClientIngressContract, timeout time.Duration) error {
	addresses := make([]string, 0, 2)
	if strings.TrimSpace(contract.IPv4Address) != "" { addresses = append(addresses, contract.IPv4Address) }
	if strings.TrimSpace(contract.IPv6Address) != "" { addresses = append(addresses, contract.IPv6Address) }
	if len(addresses) == 0 { return fmt.Errorf("ingress contract contains no listener addresses") }
	deadline := time.Now().Add(timeout)
	for {
		allBound := true
		for _, address := range addresses {
			bound, err := smartDNSIngressAddressSocketsBound(address)
			if err != nil { return err }
			if !bound { allBound = false; break }
		}
		if allBound { return nil }
		if time.Now().After(deadline) { return fmt.Errorf("SmartDNS 6055 UDP/TCP sockets are not bound to all contract addresses") }
		time.Sleep(100 * time.Millisecond)
	}
}
