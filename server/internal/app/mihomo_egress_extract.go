package app

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// MihomoEgressCandidate is an inventory record, not an authorization to open
// an egress path. DNS upstreams are explicitly marked routed-only.
type MihomoEgressCandidate struct {
	Host            string `json:"host"`
	Port            int    `json:"port"`
	Transport       string `json:"transport"`
	Purpose         string `json:"purpose"`
	Source          string `json:"source"`
	DirectAllowlist  bool   `json:"direct_allowlist"`
}

// ExtractControllerEgressCandidate converts the Agent's configured central_url
// into one exact TLS control-plane candidate. It deliberately rejects HTTP,
// suffixes, credentials, query/fragment data and unsupported ports.
func ExtractControllerEgressCandidate(centralURL string) (MihomoEgressCandidate, error) {
	if hasASCIIControl(centralURL) {
		return MihomoEgressCandidate{}, fmt.Errorf("controller URL contains an ASCII control character")
	}
	raw := strings.TrimSpace(centralURL)
	if raw == "" {
		return MihomoEgressCandidate{}, fmt.Errorf("controller URL is empty or malformed")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return MihomoEgressCandidate{}, fmt.Errorf("controller URL is malformed")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "wss" {
		return MihomoEgressCandidate{}, fmt.Errorf("controller URL must use HTTPS or WSS")
	}
	port := 443
	if explicit := u.Port(); explicit != "" {
		port, err = strconv.Atoi(explicit)
		if err != nil || (port != 443 && port != 8443) {
			return MihomoEgressCandidate{}, fmt.Errorf("controller port must be 443 or 8443")
		}
	}
	host := u.Hostname()
	if host == "" {
		return MihomoEgressCandidate{}, fmt.Errorf("controller hostname is required")
	}
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	} else {
		host = strings.ToLower(host)
		if strings.ContainsAny(host, "*+/ ") || strings.HasSuffix(host, ".") {
			return MihomoEgressCandidate{}, fmt.Errorf("controller must be one exact hostname")
		}
		for _, label := range strings.Split(host, ".") {
			if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return MihomoEgressCandidate{}, fmt.Errorf("controller hostname is invalid")
			}
			for _, r := range label {
				if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
					return MihomoEgressCandidate{}, fmt.Errorf("controller hostname is invalid")
				}
			}
		}
	}
	return MihomoEgressCandidate{Host: host, Port: port, Transport: scheme,
		Purpose: "control-plane", Source: "agent.central_url", DirectAllowlist: true}, nil
}

// ExtractMihomoEgressCandidates inventories concrete proxy, provider and DNS
// endpoint declarations from a fully merged Mihomo YAML document. It does not
// resolve DNS, follow redirects, infer controller URLs, or render firewall
// rules. Only proxy-node endpoints are eligible for later direct allowlisting;
// provider downloads and normal DNS upstreams are not.
func ExtractMihomoEgressCandidates(document string) ([]MihomoEgressCandidate, error) {
	var root map[string]any
	if err := yaml.Unmarshal([]byte(document), &root); err != nil {
		return nil, fmt.Errorf("parse Mihomo YAML: %w", err)
	}
	if len(root) == 0 {
		return nil, fmt.Errorf("Mihomo config must be a non-empty mapping")
	}
	out := make([]MihomoEgressCandidate, 0)
	if raw, ok := root["proxies"]; ok && raw != nil {
		items, ok := raw.([]any)
		if !ok {
			return nil, fmt.Errorf("proxies must be a sequence")
		}
		for i, item := range items {
			proxy, ok := item.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("proxies[%d] must be a mapping", i)
			}
			name, _ := proxy["name"].(string)
			server, ok := proxy["server"].(string)
			if !ok || strings.TrimSpace(name) == "" {
				return nil, fmt.Errorf("proxies[%d] requires name and exact server", i)
			}
			portValue, ok := proxy["port"]
			if !ok {
				return nil, fmt.Errorf("proxy %q requires port", name)
			}
			port, ok := numericPort(portValue)
			if !ok {
				return nil, fmt.Errorf("proxy %q has invalid port", name)
			}
			transport, err := proxyNetworkTransport(proxy["type"])
			if err != nil {
				return nil, fmt.Errorf("proxy %q: %w", name, err)
			}
			if err := appendMihomoCandidate(&out, net.JoinHostPort(server, strconv.Itoa(port)), port,
				"proxy-node", fmt.Sprintf("proxies[%d].server", i), true); err != nil {
				return nil, err
			}
			// The proxy protocol determines the outer socket transport. Do not
			// silently classify UDP-based tunnels as TCP firewall destinations.
			out[len(out)-1].Transport = transport
		}
	}
	if raw, ok := root["proxy-providers"]; ok && raw != nil {
		providers, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("proxy-providers must be a mapping")
		}
		for name, value := range providers {
			provider, ok := value.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("proxy-provider %q must be a mapping", name)
			}
			kind, _ := provider["type"].(string)
			switch strings.ToLower(strings.TrimSpace(kind)) {
			case "file", "inline":
				continue
			case "http":
			default:
				return nil, fmt.Errorf("proxy-provider %q has unsupported type %q", name, kind)
			}
			rawURL, ok := provider["url"].(string)
			if !ok || rawURL == "" {
				return nil, fmt.Errorf("remote proxy-provider %q requires url", name)
			}
			if err := appendMihomoCandidate(&out, rawURL, 0, "proxy-provider",
				"proxy-providers."+name+".url", false); err != nil {
				return nil, err
			}
			providerEndpoint := out[len(out)-1]
			if providerEndpoint.Transport != "https" || (providerEndpoint.Port != 443 && providerEndpoint.Port != 8443) {
				return nil, fmt.Errorf("remote proxy-provider %q URL must use HTTPS on port 443 or 8443", name)
			}
		}
	}
	if raw, ok := root["geox-url"]; ok && raw != nil {
		geox, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("geox-url must be a mapping")
		}
		purposes := map[string]string{
			"geoip": "geoip-mmdb", "geosite": "geosite",
			"mmdb": "geoip-mmdb", "asn": "geoip-asn",
		}
		for name, value := range geox {
			purpose, supported := purposes[strings.ToLower(name)]
			if !supported {
				return nil, fmt.Errorf("geox-url contains unsupported data source %q", name)
			}
			urlValue, ok := value.(string)
			if !ok || strings.TrimSpace(urlValue) == "" {
				return nil, fmt.Errorf("geox-url.%s must be a non-empty HTTPS URL", name)
			}
			if err := appendMihomoCandidate(&out, urlValue, 0, purpose, "geox-url."+name, false); err != nil {
				return nil, err
			}
			endpoint := out[len(out)-1]
			if endpoint.Transport != "https" || (endpoint.Port != 443 && endpoint.Port != 8443) {
				return nil, fmt.Errorf("geox-url.%s must use HTTPS on port 443 or 8443", name)
			}
		}
	}
	if raw, ok := root["rule-providers"]; ok && raw != nil {
		providers, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("rule-providers must be a mapping")
		}
		for name, value := range providers {
			provider, ok := value.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("rule-provider %q must be a mapping", name)
			}
			kind, _ := provider["type"].(string)
			switch strings.ToLower(strings.TrimSpace(kind)) {
			case "file", "inline":
				continue
			case "http":
			default:
				return nil, fmt.Errorf("rule-provider %q has unsupported type %q", name, kind)
			}
			rawURL, ok := provider["url"].(string)
			if !ok || rawURL == "" {
				return nil, fmt.Errorf("remote rule-provider %q requires url", name)
			}
			if err := appendMihomoCandidate(&out, rawURL, 0, "rule-provider", "rule-providers."+name+".url", false); err != nil {
				return nil, err
			}
			endpoint := out[len(out)-1]
			if endpoint.Transport != "https" || (endpoint.Port != 443 && endpoint.Port != 8443) {
				return nil, fmt.Errorf("remote rule-provider %q URL must use HTTPS on port 443 or 8443", name)
			}
		}
	}
	// external-ui-url is fetched by Mihomo's UI upgrade path. Inventory it
	// separately from proxy nodes and keep it routed-only until a pinned,
	// integrity-checked download transaction is available.
	if raw, exists := root["external-ui-url"]; exists {
		urlValue, ok := raw.(string)
		if !ok || strings.TrimSpace(urlValue) == "" {
			return nil, fmt.Errorf("external-ui-url must be a non-empty HTTPS URL")
		}
		if err := appendMihomoCandidate(&out, urlValue, 0, "external-ui", "external-ui-url", false); err != nil {
			return nil, err
		}
		endpoint := out[len(out)-1]
		if endpoint.Transport != "https" || (endpoint.Port != 443 && endpoint.Port != 8443) {
			return nil, fmt.Errorf("external-ui-url must use HTTPS on port 443 or 8443")
		}
	}
	dns := map[string]any{}
	if rawDNS, exists := root["dns"]; exists && rawDNS != nil {
		var ok bool
		dns, ok = rawDNS.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("dns must be a mapping")
		}
	}
	// Mihomo falls back to the host system resolver when its DNS module is
	// disabled. That path is outside this exact endpoint inventory and cannot
	// be treated as a routed/controlled DNS configuration.
	if enabled, exists := dns["enable"]; exists {
		value, ok := enabled.(bool)
		if !ok {
			return nil, fmt.Errorf("dns.enable must be a boolean")
		}
		if !value {
			// Preserve this valid Mihomo mode in the inventory, but make the
			// unresolved system-resolver path explicit. It has no exact remote
			// endpoint and must never become an egress allowlist entry.
			out = append(out, MihomoEgressCandidate{
				Transport: "system", Purpose: "dns-system-resolver",
				Source: "dns.enable=false", DirectAllowlist: false,
			})
		}
	}
	for _, key := range []string{"default-nameserver", "proxy-server-nameserver"} {
		if value, exists := dns[key]; exists {
			if err := collectBootstrapDNSEndpoints(&out, value, "dns."+key); err != nil {
				return nil, err
			}
		}
	}
	for _, key := range []string{"nameserver", "fallback"} {
		if value, exists := dns[key]; exists {
			if err := collectDNSEndpoints(&out, value, "dns."+key); err != nil {
				return nil, err
			}
		}
	}
	if value, exists := dns["direct-nameserver"]; exists {
		if err := collectDirectDNSEndpoints(&out, value, "dns.direct-nameserver"); err != nil {
			return nil, err
		}
	}
	if rawPolicies, exists := dns["nameserver-policy"]; exists && rawPolicies != nil {
		policies, ok := rawPolicies.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("dns.nameserver-policy must be a mapping")
		}
		for domain, value := range policies {
			if err := collectDNSEndpoints(&out, value, "dns.nameserver-policy."+domain); err != nil {
				return nil, err
			}
		}
	}

	// This policy is used only for proxy-node hostname resolution when
	// proxy-server-nameserver is configured. Inventory it independently so
	// endpoint extraction cannot silently omit this DNS path.
	if rawPolicies, exists := dns["proxy-server-nameserver-policy"]; exists && rawPolicies != nil {
		policies, ok := rawPolicies.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("dns.proxy-server-nameserver-policy must be a mapping")
		}
		for domain, value := range policies {
			if err := collectDNSEndpoints(&out, value, "dns.proxy-server-nameserver-policy."+domain); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// proxyNetworkTransport maps supported Mihomo proxy protocols to their
// outer network transport. Unknown protocols fail closed rather than being
// guessed as TCP, because that guess could produce an incomplete firewall plan.
func proxyNetworkTransport(value any) (string, error) {
	kind, ok := value.(string)
	if !ok || strings.TrimSpace(kind) == "" {
		return "", fmt.Errorf("proxy type is required to determine network transport")
	}
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "hysteria", "hysteria2", "tuic", "wireguard":
		return "udp", nil
	case "ss", "shadowsocks", "shadowsocksr", "vmess", "vless", "trojan",
		"snell", "http", "socks", "socks5", "ssh", "anytls":
		return "tcp", nil
	default:
		return "", fmt.Errorf("unsupported proxy type %q; refusing to guess TCP/UDP transport", kind)
	}
}

// isPublicUnicastAddress is intentionally stricter than net.IP.IsGlobalUnicast,
// which also returns true for private and several special-purpose ranges.
func isPublicUnicastAddress(address netip.Addr) bool {
	if !address.IsValid() || !address.IsGlobalUnicast() || address.IsPrivate() ||
		address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsMulticast() ||
		address.IsUnspecified() {
		return false
	}
	reserved := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("100::/64"),
		netip.MustParsePrefix("2001::/23"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("64:ff9b:1::/48"),
	}
	for _, prefix := range reserved {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}

func collectBootstrapDNSEndpoints(out *[]MihomoEgressCandidate, value any, source string) error {
	switch v := value.(type) {
	case string:
		host, port, transport, err := candidateHostPort(v, 853)
		if err != nil {
			return fmt.Errorf("%s: %w", source, err)
		}
		ip, parseErr := netip.ParseAddr(host)
		if transport != "tls" || parseErr != nil || !isPublicUnicastAddress(ip) {
			return fmt.Errorf("%s entries must be public global-unicast literal-IP DoT endpoints", source)
		}
		*out = append(*out, MihomoEgressCandidate{Host: host, Port: port, Transport: transport,
			Purpose: "dns-bootstrap-dot", Source: source, DirectAllowlist: true})
	case []any:
		for i, item := range v {
			if err := collectBootstrapDNSEndpoints(out, item, fmt.Sprintf("%s[%d]", source, i)); err != nil {
				return err
			}
		}
	case nil:
		return nil
	default:
		return fmt.Errorf("%s must be a string or sequence of strings", source)
	}
	return nil
}

// collectDirectDNSEndpoints inventories resolvers used when Mihomo re-resolves
// destinations selected for DIRECT. They are not proxy-routed DNS upstreams.
// Hostname endpoints remain inventory-only so a later signed-evidence step can
// bind them to addresses. OS/DHCP resolver aliases are rejected because they
// do not identify a stable remote endpoint for an exact egress plan.
func collectDirectDNSEndpoints(out *[]MihomoEgressCandidate, value any, source string) error {
	switch v := value.(type) {
	case string:
		host, port, transport, err := candidateHostPort(v, 53)
		if err != nil {
			return fmt.Errorf("%s: %w", source, err)
		}
		// Mihomo interprets a bare DNS server address as UDP/53; explicit
		// tcp://, tls://, quic:// and https:// schemes retain their transport.
		if !strings.Contains(v, "://") {
			transport = "udp"
		}
		if strings.EqualFold(host, "system") || strings.HasPrefix(strings.ToLower(v), "dhcp://") {
			return fmt.Errorf("%s uses an OS/DHCP resolver alias that cannot be represented as an exact egress endpoint", source)
		}
		switch transport {
		case "udp", "tcp", "tls", "quic", "https":
		default:
			return fmt.Errorf("%s uses unsupported DNS transport %q", source, transport)
		}
		*out = append(*out, MihomoEgressCandidate{Host: host, Port: port, Transport: transport,
			Purpose: "dns-direct-upstream", Source: source, DirectAllowlist: false})
	case []any:
		for i, item := range v {
			if err := collectDirectDNSEndpoints(out, item, fmt.Sprintf("%s[%d]", source, i)); err != nil {
				return err
			}
		}
	case nil:
		return nil
	default:
		return fmt.Errorf("%s must be a string or sequence of strings", source)
	}
	return nil
}

func collectDNSEndpoints(out *[]MihomoEgressCandidate, value any, source string) error {
	switch v := value.(type) {
	case string:
		// Ignore local listeners; they are not host egress destinations.
		host, _, _, err := candidateHostPort(v, 53)
		if err != nil {
			return fmt.Errorf("%s: %w", source, err)
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
		if strings.EqualFold(host, "system") || strings.HasPrefix(strings.ToLower(v), "dhcp://") {
			return fmt.Errorf("%s uses an OS/DHCP resolver alias that cannot be represented as an exact routed DNS endpoint", source)
		}
		// Bare Mihomo DNS server addresses use UDP/53 unless a transport
		// scheme (for example tcp:// or tls://) is explicitly supplied.
		if !strings.Contains(v, "://") {
			host, port, _, parseErr := candidateHostPort(v, 53)
			if parseErr != nil {
				return fmt.Errorf("%s: %w", source, parseErr)
			}
			*out = append(*out, MihomoEgressCandidate{Host: host, Port: port, Transport: "udp",
				Purpose: "dns-upstream-routed", Source: source, DirectAllowlist: false})
			return nil
		}
		if err := appendMihomoCandidate(out, v, 53, "dns-upstream-routed", source, false); err != nil {
			return err
		}
	case []any:
		for i, item := range v {
			if err := collectDNSEndpoints(out, item, fmt.Sprintf("%s[%d]", source, i)); err != nil {
				return err
			}
		}
	case nil:
		return nil
	default:
		return fmt.Errorf("%s must be a string or sequence of strings", source)
	}
	return nil
}
