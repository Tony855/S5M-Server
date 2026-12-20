package app

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

var agentSmartDNSAllowedDirectives = map[string]bool{
	"bind": true, "bind-tcp": true,
	"server": true, "proxy-server": true, "nameserver": true, "server-tls": true, "server-https": true, "server-quic": true,
	"cache-size": true, "cache-persist": true, "cache-file": true,
	"cache-checkpoint-time": true, "prefetch-domain": true, "serve-expired": true,
	"log-level": true, "log-console": true, "log-syslog": true,
	"dualstack-ip-selection": true, "dualstack-ip-selection-threshold": true,
	"dualstack-ip-allow-force-AAAA": true, "rr-ttl": true, "rr-ttl-min": true,
	"rr-ttl-max": true, "force-AAAA-SOA": true, "force-qtype-SOA": true,
	"speed-check-mode": true, "response-mode": true,
}

// Keep the controller-side snapshot guard aligned with the Agent TLS identity
// contract: SNI and certificate verification must be the same valid DNS name.
var agentSmartDNSDomesticDoHUpstreams = map[string]string{
	"https://dns.alidns.com/dns-query|223.5.5.5": "dns.alidns.com",
	"https://dns.alidns.com/dns-query|223.6.6.6": "dns.alidns.com",
	"https://dns.alidns.com/dns-query|2400:3200::1": "dns.alidns.com",
	"https://dns.alidns.com/dns-query|2400:3200:baba::1": "dns.alidns.com",
	"https://doh.pub/dns-query|1.12.12.12": "doh.pub",
	"https://doh.pub/dns-query|120.53.53.53": "doh.pub",
}

func validAgentSmartDNSTLSName(value string) bool {
	if len(value) == 0 || len(value) > 253 {
		return false
	}
	name := strings.TrimSuffix(value, ".")
	if name == "" {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			ch := label[i]
			if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-') {
				return false
			}
		}
	}
	return true
}

func validateAgentSmartDNSTLSOptions(options []string, lineNo int) (string, error) {
	hostName, verifyName := "", ""
	hostNameCount, verifyNameCount, hostIPCount := 0, 0, 0
	for i := 0; i < len(options); i++ {
		switch options[i] {
		case "-host-ip":
			hostIPCount++
			if i+1 >= len(options) || net.ParseIP(strings.Trim(options[i+1], "[]")) == nil {
				return "", fmt.Errorf("invalid -host-ip at line %d", lineNo)
			}
		case "-no-check-certificate", "-k":
			return "", fmt.Errorf("TLS certificate verification bypass is forbidden at line %d", lineNo)
		case "-host-name":
			hostNameCount++
			if i+1 >= len(options) || !validAgentSmartDNSTLSName(options[i+1]) {
				return "", fmt.Errorf("invalid -host-name at line %d", lineNo)
			}
			hostName = strings.TrimSuffix(strings.ToLower(options[i+1]), ".")
		case "-tls-host-verify":
			verifyNameCount++
			if i+1 >= len(options) || !validAgentSmartDNSTLSName(options[i+1]) {
				return "", fmt.Errorf("invalid -tls-host-verify at line %d", lineNo)
			}
			verifyName = strings.TrimSuffix(strings.ToLower(options[i+1]), ".")
		}
	}
	if hostNameCount != 1 || verifyNameCount != 1 {
		return "", fmt.Errorf("encrypted upstream must contain exactly one -host-name and one -tls-host-verify at line %d", lineNo)
	}
	if hostName != verifyName {
		return "", fmt.Errorf("TLS SNI and certificate verification names must match at line %d", lineNo)
	}
	if hostIPCount > 1 {
		return "", fmt.Errorf("duplicate -host-ip at line %d", lineNo)
	}
	return hostName, nil
}

func validateAgentSmartDNSPort(value string, lineNo int) error {
	port, err := strconv.Atoi(value)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid encrypted upstream port at line %d", lineNo)
	}
	return nil
}

func hasAgentSmartDNSOption(fields []string, option, value string) bool {
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == option && fields[i+1] == value {
			return true
		}
	}
	return false
}

func containsAgentSmartDNSFlag(fields []string, flag string) bool {
	for _, field := range fields {
		if field == flag {
			return true
		}
	}
	return false
}

// validateAgentSmartDNSConfigSnapshot is a conservative controller-side guard.
// The Agent performs full SmartDNS parser/runtime validation before applying a
// config; this independent check prevents an untrusted Agent response from
// replacing the controller's last-known-good snapshot with arbitrary directives.
func validateAgentSmartDNSConfigSnapshot(config string) error {
	if len(config) == 0 || len(config) > 8<<10 {
		return fmt.Errorf("SmartDNS snapshot must be between 1 byte and 8 KiB")
	}
	if !utf8.ValidString(config) {
		return fmt.Errorf("SmartDNS snapshot is not valid UTF-8")
	}
	normalized := strings.ReplaceAll(config, "\r\n", "\n")
	for _, r := range normalized {
		if (r < 0x20 && r != '\n' && r != '\t') || r == 0x7f {
			return fmt.Errorf("SmartDNS snapshot contains control characters")
		}
	}

	hasEncryptedUpstream := false
	hasPrimaryUDP, hasPrimaryTCP := false, false
	hasIPv6UDP, hasIPv6TCP := false, false
	hasDomesticUDP, hasDomesticTCP := false, false
	domesticDoHUpstreams := 0
	hostnameDoH := false
	hostnameDoHNeedsBootstrap := false
	bootstrapResolver := false
	bootstrapProxy := false
	bootstrapCloudflareMapping := false
	bootstrapGoogleMapping := false
	for lineNo, line := range strings.Split(normalized, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || strings.Contains(line, "$") || strings.ContainsRune(line, rune(96)) {
			return fmt.Errorf("invalid SmartDNS snapshot syntax at line %d", lineNo+1)
		}
		directive := fields[0]
		if !agentSmartDNSAllowedDirectives[directive] {
			return fmt.Errorf("disallowed SmartDNS directive %q at line %d", directive, lineNo+1)
		}
		switch directive {
		case "cache-persist":
			if len(fields) != 2 || fields[1] != "yes" {
				return fmt.Errorf("unsafe cache-persist value at line %d", lineNo+1)
			}
		case "cache-file":
			if len(fields) != 2 || fields[1] != "/data/smartdns.cache" {
				return fmt.Errorf("unsafe cache-file path at line %d", lineNo+1)
			}
		case "cache-checkpoint-time":
			if len(fields) != 2 || fields[1] != "3600" {
				return fmt.Errorf("unsafe cache-checkpoint-time value at line %d", lineNo+1)
			}
		case "dualstack-ip-selection":
			if len(fields) != 2 || fields[1] != "no" {
				return fmt.Errorf("unsafe dualstack-ip-selection value at line %d", lineNo+1)
			}
		case "dualstack-ip-selection-threshold":
			if len(fields) != 2 || fields[1] != "10" {
				return fmt.Errorf("unsafe dualstack-ip-selection-threshold value at line %d", lineNo+1)
			}
		case "dualstack-ip-allow-force-AAAA":
			if len(fields) != 2 || fields[1] != "yes" {
				return fmt.Errorf("unsafe dualstack-ip-allow-force-AAAA value at line %d", lineNo+1)
			}
		case "bind", "bind-tcp":
			primary4 := len(fields) == 2 && fields[1] == "127.0.0.1:6053"
			primary6 := len(fields) == 2 && fields[1] == "[::1]:6053"
			domestic := len(fields) == 4 && fields[1] == "127.0.0.1:6054" && fields[2] == "-group" && fields[3] == "china-dot"
			if !primary4 && !primary6 && !domestic {
				return fmt.Errorf("unsafe SmartDNS listener at line %d", lineNo+1)
			}
			if directive == "bind" {
				hasPrimaryUDP = hasPrimaryUDP || primary4
				hasIPv6UDP = hasIPv6UDP || primary6
				hasDomesticUDP = hasDomesticUDP || domestic
			} else {
				hasPrimaryTCP = hasPrimaryTCP || primary4
				hasIPv6TCP = hasIPv6TCP || primary6
				hasDomesticTCP = hasDomesticTCP || domestic
			}
		case "proxy-server":
			if len(fields) != 4 || fields[1] != "socks5://127.0.0.1:7890" || fields[2] != "-name" || fields[3] != "mihomo-bootstrap" || bootstrapProxy {
				return fmt.Errorf("only the local Mihomo SOCKS bootstrap proxy is permitted at line %d", lineNo+1)
			}
			bootstrapProxy = true
		case "server":
			if len(fields) != 7 || fields[1] != "223.5.5.5" || fields[2] != "-group" || fields[3] != "bootstrap-dns" || fields[4] != "-exclude-default-group" || fields[5] != "-proxy" || fields[6] != "mihomo-bootstrap" || bootstrapResolver {
				return fmt.Errorf("only one isolated 223.5.5.5 bootstrap-dns resolver via Mihomo SOCKS is permitted at line %d", lineNo+1)
			}
			bootstrapResolver = true
		case "nameserver":
			if len(fields) != 2 {
				return fmt.Errorf("invalid SmartDNS bootstrap nameserver mapping at line %d", lineNo+1)
			}
			switch fields[1] {
			case "/cloudflare-dns.com/bootstrap-dns":
				if bootstrapCloudflareMapping { return fmt.Errorf("duplicate Cloudflare bootstrap mapping at line %d", lineNo+1) }
				bootstrapCloudflareMapping = true
			case "/dns.google/bootstrap-dns":
				if bootstrapGoogleMapping { return fmt.Errorf("duplicate Google bootstrap mapping at line %d", lineNo+1) }
				bootstrapGoogleMapping = true
			default:
				return fmt.Errorf("unapproved SmartDNS nameserver mapping at line %d", lineNo+1)
			}
		case "server-tls":
			return fmt.Errorf("DoT/853 upstreams are no longer accepted; use hostname DoH over HTTPS/443 at line %d", lineNo+1)
		case "server-quic":
			if len(fields) < 3 {
				return fmt.Errorf("encrypted upstream missing TLS host options at line %d", lineNo+1)
			}
			host, port, err := net.SplitHostPort(fields[1])
			if err != nil || net.ParseIP(strings.Trim(host, "[]")) == nil {
				return fmt.Errorf("encrypted upstream must use an IP:port at line %d", lineNo+1)
			}
			if err := validateAgentSmartDNSPort(port, lineNo+1); err != nil {
				return err
			}
			if _, err := validateAgentSmartDNSTLSOptions(fields[2:], lineNo+1); err != nil {
				return err
			}
			if (directive == "server-tls" || directive == "server-quic") && hasAgentSmartDNSOption(fields[2:], "-group", "china-dot") {
				return fmt.Errorf("china-dot no longer permits DoT/853 at line %d", lineNo+1)
			}
			hasEncryptedUpstream = true
		case "server-https":
			if len(fields) < 3 {
				return fmt.Errorf("DoH upstream missing TLS host options at line %d", lineNo+1)
			}
			u, err := url.Parse(fields[1])
			if err != nil || u.Scheme != "https" || u.Opaque != "" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
				return fmt.Errorf("DoH upstream must use a credential-free HTTPS URL without query or fragment at line %d", lineNo+1)
			}
			urlHost := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
			if net.ParseIP(urlHost) == nil && !validAgentSmartDNSTLSName(urlHost) {
				return fmt.Errorf("DoH upstream hostname is invalid at line %d", lineNo+1)
			}
			if port := u.Port(); port != "" {
				if err := validateAgentSmartDNSPort(port, lineNo+1); err != nil {
					return err
				}
			}
			hostName, err := validateAgentSmartDNSTLSOptions(fields[2:], lineNo+1)
			if err != nil {
				return err
			}
			if net.ParseIP(urlHost) == nil {
				if hostName != urlHost {
					return fmt.Errorf("hostname DoH TLS identity must match URL host at line %d", lineNo+1)
				}
				hostnameDoH = true
				if !containsAgentSmartDNSFlag(fields[2:], "-host-ip") {
					hostnameDoHNeedsBootstrap = true
				}
			}
			if hasAgentSmartDNSOption(fields[2:], "-group", "china-dot") {
				hostIP := ""
				for i := 0; i+1 < len(fields[2:]); i++ { if fields[i+2] == "-host-ip" { hostIP = strings.Trim(fields[i+3], "[]"); break } }
				expectedName, allowed := agentSmartDNSDomesticDoHUpstreams[fields[1]+"|"+hostIP]
				if !allowed || expectedName != urlHost || hostName != expectedName || !containsAgentSmartDNSFlag(fields[2:], "-exclude-default-group") || containsAgentSmartDNSFlag(fields[2:], "-proxy") {
					return fmt.Errorf("china-dot upstream is outside the fixed hostname DoH/443 allowlist at line %d", lineNo+1)
				}
				domesticDoHUpstreams++
			}
			hasEncryptedUpstream = true
		}
	}
	if !hasPrimaryUDP || !hasPrimaryTCP || !hasEncryptedUpstream {
		return fmt.Errorf("SmartDNS snapshot must contain loopback UDP/TCP listeners and an encrypted upstream")
	}
	if hostnameDoHNeedsBootstrap && (!bootstrapResolver || !bootstrapProxy || !bootstrapCloudflareMapping || !bootstrapGoogleMapping) {
		return fmt.Errorf("hostname DoH upstream requires isolated 223.5.5.5 bootstrap DNS and both scoped nameserver mappings")
	}
	if (bootstrapResolver || bootstrapProxy || bootstrapCloudflareMapping || bootstrapGoogleMapping) && !hostnameDoH {
		return fmt.Errorf("bootstrap nameserver mappings require hostname DoH upstreams")
	}
	if hasIPv6UDP != hasIPv6TCP {
		return fmt.Errorf("IPv6 loopback listener must contain both UDP and TCP binds")
	}
	if hasDomesticUDP != hasDomesticTCP {
		return fmt.Errorf("domestic loopback listener must contain both UDP and TCP binds")
	}
	if hasDomesticUDP && domesticDoHUpstreams == 0 {
		return fmt.Errorf("domestic listener requires an allowlisted china-dot hostname DoH/443 upstream")
	}
	return nil
}
