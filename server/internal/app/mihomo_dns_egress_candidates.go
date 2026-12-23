package app

import (
	"net"
	"fmt"
	"net/netip"
	"strings"
)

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
		host, port, transport, err := candidateHostPort(v, 53)
		if err != nil {
			return fmt.Errorf("%s: %w", source, err)
		}
		ip, parseErr := netip.ParseAddr(host)
		if (transport != "udp" && transport != "tcp" && transport != "tls") || parseErr != nil || !isPublicUnicastAddress(ip) {
			return fmt.Errorf("%s entries must use public global-unicast literal-IP UDP/TCP or DoT endpoints", source)
		}
		*out = append(*out, MihomoEgressCandidate{Host: host, Port: port, Transport: transport,
			Purpose: "dns-bootstrap-" + map[string]string{"tls": "dot", "udp": "udp", "tcp": "tcp"}[transport], Source: source, DirectAllowlist: true})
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