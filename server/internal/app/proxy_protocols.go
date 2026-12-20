package app

import "strings"

// isSupportedProxyType is the canonical allowlist for proxy records managed by
// S5M-Server. Mihomo egress extraction intentionally recognizes a wider set of
// upstream Mihomo protocols; that transport-detection list is not an API or
// configuration-generation support declaration.
func isSupportedProxyType(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "socks5", "http", "ss", "vmess", "vless", "trojan":
		return true
	default:
		return false
	}
}
