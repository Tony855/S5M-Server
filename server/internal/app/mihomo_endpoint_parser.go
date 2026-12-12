package app

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

func hasASCIIControl(value string) bool {
	return strings.IndexFunc(value, func(r rune) bool {
		return r < 0x20 || r == 0x7f
	}) >= 0
}

func candidateHostPort(raw string, defaultPort int) (string, int, string, error) {
	if hasASCIIControl(raw) {
		return "", 0, "", fmt.Errorf("endpoint contains an ASCII control character")
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0, "", fmt.Errorf("endpoint must be one exact host")
	}
	transport := "tcp"
	host := ""
	port := defaultPort
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil {
			return "", 0, "", fmt.Errorf("invalid endpoint URL")
		}
		// Mihomo DNS additional parameters are encoded in the URL fragment
		// (for example #h3=true), not in the HTTP query string. Continue to
		// accept the legacy query spelling conservatively, but reject duplicate
		// or mixed parameter sources so the effective transport is unambiguous.
		query := u.Query()
		fragment, fragmentErr := url.ParseQuery(u.Fragment)
		if fragmentErr != nil {
			return "", 0, "", fmt.Errorf("invalid endpoint URL fragment parameters")
		}
		if len(query) > 0 && len(fragment) > 0 {
			return "", 0, "", fmt.Errorf("endpoint URL cannot mix query and fragment parameters")
		}
		params := query
		if len(fragment) > 0 {
			params = fragment
		}
		h3 := false
		routingModifiers := 0
		for key, values := range params {
			if strings.EqualFold(key, "h3") {
				if len(values) != 1 || !strings.EqualFold(values[0], "true") || h3 {
					return "", 0, "", fmt.Errorf("unsupported or duplicate endpoint URL parameter %q", key)
				}
				h3 = true
				continue
			}
			if strings.EqualFold(key, "interface") {
				return "", 0, "", fmt.Errorf("DNS interface modifier is not represented by the egress inventory")
			}
			if len(values) != 1 || values[0] != "" {
				return "", 0, "", fmt.Errorf("unsupported endpoint URL parameter %q", key)
			}
			routingModifiers++
			if routingModifiers > 1 {
				return "", 0, "", fmt.Errorf("multiple DNS routing modifiers")
			}
		}
		if h3 && !strings.EqualFold(u.Scheme, "https") {
			return "", 0, "", fmt.Errorf("h3=true is supported only for HTTPS DNS endpoints")
		}
		switch strings.ToLower(u.Scheme) {
		case "https":
			transport, port = "https", 443
		case "http":
			transport, port = "http", 80
		case "tls":
			transport, port = "tls", 853
		case "quic":
			transport, port = "quic", 853
		case "udp":
			transport, port = "udp", 53
		case "tcp":
			transport = "tcp"
		case "ws":
			transport, port = "ws", 80
		case "wss":
			transport, port = "wss", 443
		default:
			return "", 0, "", fmt.Errorf("unsupported endpoint scheme %q", u.Scheme)
		}
		if h3 {
			transport = "quic"
		}
		host = u.Hostname()
		if explicit := u.Port(); explicit != "" {
			parsed, err := strconv.Atoi(explicit)
			if err != nil || parsed < 1 || parsed > 65535 {
				return "", 0, "", fmt.Errorf("invalid endpoint port")
			}
			port = parsed
		}
	} else {
		if h, p, err := net.SplitHostPort(raw); err == nil {
			host = h
			parsed, convErr := strconv.Atoi(p)
			if convErr != nil || parsed < 1 || parsed > 65535 {
				return "", 0, "", fmt.Errorf("invalid endpoint port")
			}
			port = parsed
		} else if net.ParseIP(raw) != nil {
			host = raw
		} else if strings.Count(raw, ":") == 1 {
			parts := strings.SplitN(raw, ":", 2)
			host = parts[0]
			parsed, convErr := strconv.Atoi(parts[1])
			if convErr != nil || parsed < 1 || parsed > 65535 {
				return "", 0, "", fmt.Errorf("invalid endpoint port")
			}
			port = parsed
		} else {
			host = raw
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	} else {
		host = strings.ToLower(host)
		if len(host) > 253 || strings.HasSuffix(host, ".") || strings.ContainsAny(host, "_%") {
			return "", 0, "", fmt.Errorf("invalid exact hostname")
		}
		for _, label := range strings.Split(host, ".") {
			if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return "", 0, "", fmt.Errorf("invalid exact hostname")
			}
			for _, r := range label {
				if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
					return "", 0, "", fmt.Errorf("invalid exact hostname")
				}
			}
		}
	}
	if port < 1 || port > 65535 {
		return "", 0, "", fmt.Errorf("invalid endpoint port")
	}
	return host, port, transport, nil
}

func appendMihomoCandidate(out *[]MihomoEgressCandidate, raw string, defaultPort int, purpose, source string, direct bool) error {
	host, port, transport, err := candidateHostPort(raw, defaultPort)
	if err != nil {
		return fmt.Errorf("%s: %w", source, err)
	}
	*out = append(*out, MihomoEgressCandidate{
		Host: host, Port: port, Transport: transport, Purpose: purpose,
		Source: source, DirectAllowlist: direct,
	})
	return nil
}

func numericPort(value any) (int, bool) {
	switch v := value.(type) {
	case int:
		return v, v >= 1 && v <= 65535
	case uint64:
		return int(v), v >= 1 && v <= 65535
	case float64:
		n := int(v)
		return n, v == float64(n) && n >= 1 && n <= 65535
	default:
		return 0, false
	}
}

