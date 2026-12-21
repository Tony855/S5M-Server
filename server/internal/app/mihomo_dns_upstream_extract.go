package app

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// MihomoDNSUpstream preserves the DNS protocol and Mihomo routing semantics.
// Evidence paths are intentionally empty here: DNS resolution and signed
// evidence acquisition belong to the later plan-generation stage.
type MihomoDNSUpstream struct {
	Host         string   `json:"host"`
	Port         int      `json:"port"`
	EndpointRole string   `json:"endpoint_role"`
	Protocol     string   `json:"protocol"`
	RoutingIntent string  `json:"routing_intent"`
	ProxyGroup   *string  `json:"proxy_group"`
	SourcePath   string   `json:"source_path"`
	Evidence     []string `json:"evidence"`
}

// ExtractMihomoDNSUpstreams extracts DNS application endpoints separately
// from proxy-node sockets. It fails closed when a route cannot be represented
// exactly by the Plan v2 contract.
func ExtractMihomoDNSUpstreams(document string) ([]MihomoDNSUpstream, error) {
	var root map[string]any
	if err := yaml.Unmarshal([]byte(document), &root); err != nil {
		return nil, fmt.Errorf("parse Mihomo YAML: %w", err)
	}
	if len(root) == 0 {
		return nil, fmt.Errorf("Mihomo config must be a non-empty mapping")
	}
	dns := map[string]any{}
	if raw, exists := root["dns"]; exists && raw != nil {
		var ok bool
		dns, ok = raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("dns must be a mapping")
		}
	}
	if enabled, exists := dns["enable"]; exists {
		value, ok := enabled.(bool)
		if !ok {
			return nil, fmt.Errorf("dns.enable must be a boolean")
		}
		if !value {
			return nil, fmt.Errorf("dns.enable=false uses the host system resolver and has no typed DNS upstream")
		}
	}

	proxyNames, err := mihomoOutboundNames(root)
	if err != nil {
		return nil, err
	}
	respectRules := false
	if raw, exists := dns["respect-rules"]; exists {
		value, ok := raw.(bool)
		if !ok {
			return nil, fmt.Errorf("dns.respect-rules must be a boolean")
		}
		respectRules = value
	}

	out := make([]MihomoDNSUpstream, 0)
	for _, key := range []string{"default-nameserver", "proxy-server-nameserver"} {
		if raw, exists := dns[key]; exists {
			if err := appendMihomoBootstrapDNS(&out, raw, key); err != nil {
				return nil, err
			}
		}
	}
	for _, key := range []string{"nameserver", "fallback"} {
		if raw, exists := dns[key]; exists {
			if err := appendMihomoDNSValues(&out, raw, "dns."+key, "routed-upstream", "", respectRules, proxyNames); err != nil {
				return nil, err
			}
		}
	}
	if raw, exists := dns["direct-nameserver"]; exists {
		if err := appendMihomoDNSValues(&out, raw, "dns.direct-nameserver", "direct-upstream", "direct", false, proxyNames); err != nil {
			return nil, err
		}
	}
	for _, key := range []string{"nameserver-policy", "proxy-server-nameserver-policy"} {
		raw, exists := dns[key]
		if !exists || raw == nil {
			continue
		}
		policies, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("dns.%s must be a mapping", key)
		}
		domains := make([]string, 0, len(policies))
		for domain := range policies {
			domains = append(domains, domain)
		}
		sort.Strings(domains)
		for index, domain := range domains {
			path := fmt.Sprintf("dns.%s[%d]", key, index)
			if err := appendMihomoDNSValues(&out, policies[domain], path, "routed-upstream", "", respectRules, proxyNames); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func mihomoOutboundNames(root map[string]any) (map[string]bool, error) {
	names := make(map[string]bool)
	// Mihomo built-in reject policies are valid fail-closed DNS transport targets.
	names["REJECT"] = true
	names["REJECT-DROP"] = true
	for _, key := range []string{"proxies", "proxy-groups"} {
		raw, exists := root[key]
		if !exists || raw == nil {
			continue
		}
		items, ok := raw.([]any)
		if !ok {
			return nil, fmt.Errorf("%s must be a sequence", key)
		}
		for index, rawItem := range items {
			item, ok := rawItem.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("%s[%d] must be a mapping", key, index)
			}
			name, ok := item["name"].(string)
			if !ok || strings.TrimSpace(name) == "" {
				return nil, fmt.Errorf("%s[%d].name must be a non-empty string", key, index)
			}
			if names[name] {
				return nil, fmt.Errorf("duplicate Mihomo outbound name %q", name)
			}
			names[name] = true
		}
	}
	return names, nil
}

func appendMihomoBootstrapDNS(out *[]MihomoDNSUpstream, raw any, key string) error {
	values, err := mihomoDNSStrings(raw, "dns."+key)
	if err != nil {
		return err
	}
	for index, endpoint := range values {
		host, port, protocol, _, _, err := parseMihomoDNSURL(endpoint, "direct", nil, false)
		if err != nil {
			return fmt.Errorf("dns.%s[%d]: %w", key, index, err)
		}
		address, parseErr := netip.ParseAddr(host)
		validProtocol := protocol == "udp" || protocol == "tcp" || (protocol == "dot" && port == 853)
		if !validProtocol || parseErr != nil || !isPublicUnicastAddress(address) {
			return fmt.Errorf("dns.%s[%d] must be a public literal-IP UDP/TCP or DoT bootstrap endpoint", key, index)
		}
		*out = append(*out, MihomoDNSUpstream{
			Host: host, Port: port, EndpointRole: "bootstrap", Protocol: protocol,
			RoutingIntent: "direct", ProxyGroup: nil,
			SourcePath: fmt.Sprintf("dns.%s[%d]", key, index), Evidence: []string{},
		})
	}
	return nil
}


// isMihomoLocalSmartDNSStub recognizes only the two loopback listeners that
// the Agent config generator owns. Other private/loopback literals remain
// rejected by parseMihomoDNSURL.
func isMihomoLocalSmartDNSStub(endpoint string) bool {
	if strings.Contains(endpoint, "://") {
		return false
	}
	host, port, _, err := candidateHostPort(strings.TrimSpace(endpoint), 53)
	if err != nil || port != 6053 && port != 6054 {
		return false
	}
	address, err := netip.ParseAddr(host)
	return err == nil && address.IsLoopback() && address.Is4() && address.String() == "127.0.0.1"
}

func appendMihomoDNSValues(out *[]MihomoDNSUpstream, raw any, sourcePath, role, forcedIntent string, respectRules bool, outboundNames map[string]bool) error {
	values, err := mihomoDNSStrings(raw, sourcePath)
	if err != nil {
		return err
	}
	for index, endpoint := range values {
		// The Agent intentionally points Mihomo at its own SmartDNS listeners.
		// These loopback stubs are local service hops, not public DNS egress
		// endpoints, so keep them out of the Plan v2 upstream inventory.
		if isMihomoLocalSmartDNSStub(endpoint) {
			continue
		}
		path := sourcePath
		if strings.HasSuffix(sourcePath, "]") {
			// Policy-map paths already carry a stable, sorted entry index.
			// A policy value may itself be a sequence; preserve a second index
			// so each resolver endpoint has a distinct evidence source path.
			if _, isSequence := raw.([]any); isSequence {
				path = fmt.Sprintf("%s[%d]", sourcePath, index)
			}
		} else {
			path = fmt.Sprintf("%s[%d]", sourcePath, index)
		}
		host, port, protocol, intent, group, err := parseMihomoDNSURL(endpoint, forcedIntent, outboundNames, respectRules)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		endpointRole := role
		if intent == "direct" && role == "routed-upstream" {
			endpointRole = "direct-upstream"
		}
		groupValue := (*string)(nil)
		if group != "" {
			copy := group
			groupValue = &copy
		}
		*out = append(*out, MihomoDNSUpstream{
			Host: host, Port: port, EndpointRole: endpointRole, Protocol: protocol,
			RoutingIntent: intent, ProxyGroup: groupValue, SourcePath: path, Evidence: []string{},
		})
	}
	return nil
}

func mihomoDNSStrings(raw any, source string) ([]string, error) {
	switch value := raw.(type) {
	case string:
		if strings.TrimSpace(value) == "" {
			return nil, fmt.Errorf("%s must not be empty", source)
		}
		return []string{value}, nil
	case []any:
		result := make([]string, 0, len(value))
		for index, item := range value {
			endpoint, ok := item.(string)
			if !ok || strings.TrimSpace(endpoint) == "" {
				return nil, fmt.Errorf("%s[%d] must be a non-empty string", source, index)
			}
			result = append(result, endpoint)
		}
		return result, nil
	case nil:
		return nil, nil
	default:
		return nil, fmt.Errorf("%s must be a string or sequence of strings", source)
	}
}

func parseMihomoDNSURL(raw, forcedIntent string, outboundNames map[string]bool, respectRules bool) (string, int, string, string, string, error) {
	if hasASCIIControl(raw) {
		return "", 0, "", "", "", fmt.Errorf("endpoint contains an ASCII control character")
	}
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.EqualFold(raw, "system") || strings.HasPrefix(strings.ToLower(raw), "dhcp://") {
		return "", 0, "", "", "", fmt.Errorf("system/DHCP resolver aliases are not exact DNS endpoints")
	}
	host, port, protocol := "", 53, "udp"
	directive, group, h3 := "", "", false
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil || u.RawQuery != "" {
			return "", 0, "", "", "", fmt.Errorf("invalid DNS endpoint URL or unsupported query parameters")
		}
		switch strings.ToLower(u.Scheme) {
		case "https":
			protocol, port = "doh", 443
		case "tls":
			protocol, port = "dot", 853
		case "quic":
			protocol, port = "doq", 853
		case "udp":
			protocol, port = "udp", 53
		case "tcp":
			protocol, port = "tcp", 53
		default:
			return "", 0, "", "", "", fmt.Errorf("unsupported DNS scheme %q", u.Scheme)
		}
		host = u.Hostname()
		if explicit := u.Port(); explicit != "" {
			port, err = strconv.Atoi(explicit)
			if err != nil || port < 1 || port > 65535 {
				return "", 0, "", "", "", fmt.Errorf("invalid DNS endpoint port")
			}
		}
		if u.Path != "" && protocol != "doh" {
			return "", 0, "", "", "", fmt.Errorf("DNS URL paths are supported only for DoH")
		}
		if u.Fragment != "" {
			for _, token := range strings.Split(u.Fragment, "&") {
				if token == "" {
					return "", 0, "", "", "", fmt.Errorf("empty DNS URL modifier")
				}
				if strings.Contains(token, "=") {
					parts := strings.SplitN(token, "=", 2)
					if !strings.EqualFold(parts[0], "h3") || !strings.EqualFold(parts[1], "true") || h3 {
						return "", 0, "", "", "", fmt.Errorf("unsupported or duplicate DNS URL modifier %q", token)
					}
					h3 = true
					continue
				}
				switch {
				case strings.EqualFold(token, "RULES"):
					if directive != "" {
						return "", 0, "", "", "", fmt.Errorf("multiple DNS routing modifiers")
					}
					directive = "rules"
				case strings.EqualFold(token, "DIRECT"):
					if directive != "" {
						return "", 0, "", "", "", fmt.Errorf("multiple DNS routing modifiers")
					}
					directive = "direct"
				case strings.EqualFold(token, "interface"):
					return "", 0, "", "", "", fmt.Errorf("DNS interface modifier is not represented by Plan v2")
				default:
					if directive != "" {
						return "", 0, "", "", "", fmt.Errorf("multiple DNS routing modifiers")
					}
					directive, group = "proxy", token
				}
			}
		}
	} else {
		var err error
		host, port, _, err = candidateHostPort(raw, 53)
		if err != nil {
			return "", 0, "", "", "", err
		}
		protocol = "udp"
	}
	if h3 {
		if protocol != "doh" {
			return "", 0, "", "", "", fmt.Errorf("h3=true is supported only for HTTPS DoH endpoints")
		}
		protocol = "doh3"
	}
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	} else {
		host = strings.ToLower(host)
	}
	if host == "" {
		return "", 0, "", "", "", fmt.Errorf("DNS endpoint host is required")
	}
	// Reuse the strict exact-host parser for URL authorities too; url.Parse
	// alone accepts wildcard and otherwise invalid DNS host labels.
	validatedHost, validatedPort, _, hostErr := candidateHostPort(net.JoinHostPort(host, strconv.Itoa(port)), port)
	if hostErr != nil {
		return "", 0, "", "", "", fmt.Errorf("invalid exact DNS endpoint host: %w", hostErr)
	}
	host, port = validatedHost, validatedPort
	if address, parseErr := netip.ParseAddr(host); parseErr == nil && !isPublicUnicastAddress(address) {
		return "", 0, "", "", "", fmt.Errorf("DNS endpoint literal IP must be public global-unicast")
	}
	allowedPorts := map[string]map[int]bool{
		"udp": {53: true}, "tcp": {53: true}, "dot": {853: true},
		"doh": {443: true, 8443: true}, "doh3": {443: true, 8443: true},
		"doq": {853: true, 784: true, 8853: true},
	}
	if !allowedPorts[protocol][port] {
		return "", 0, "", "", "", fmt.Errorf("port %d is incompatible with DNS protocol %s", port, protocol)
	}
	intent := forcedIntent
	if intent == "" {
		switch directive {
		case "rules":
			intent = "rules"
		case "direct":
			intent = "direct"
		case "proxy":
			if outboundNames == nil || !outboundNames[group] {
				return "", 0, "", "", "", fmt.Errorf("DNS proxy target %q does not exist in proxies or proxy-groups", group)
			}
			intent = "proxy"
		default:
			if respectRules {
				intent = "rules"
			} else {
				return "", 0, "", "", "", fmt.Errorf("DNS routing is ambiguous; set dns.respect-rules=true or use #RULES, #DIRECT, or an existing proxy/group modifier")
			}
		}
	} else {
		if directive != "" && !(directive == "direct" && forcedIntent == "direct") {
			return "", 0, "", "", "", fmt.Errorf("direct-nameserver/bootstrap entries cannot select a proxy or rule route")
		}
		if forcedIntent == "direct" {
			intent = "direct"
		}
	}
	if intent == "proxy" && group == "" {
		return "", 0, "", "", "", fmt.Errorf("proxy routing requires an explicit existing proxy or proxy-group")
	}
	if intent != "proxy" && group != "" {
		return "", 0, "", "", "", fmt.Errorf("proxy target supplied for non-proxy routing")
	}
	return host, port, protocol, intent, group, nil
}
