package main

import "strings"

// These parsers remain temporarily because smartdns_runtime.go still contains
// legacy deployment validation. They are not a runtime or configuration feature;
// remove them together with the remaining SmartDNS runtime validator.
func parseSmartDNSFamilyDoHRoute(rule string) (family, target string, ok bool) {
	for _, item := range []struct{ family, prefix string }{
		{"ipv4", "AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/0)),"},
		{"ipv6", "AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0)),"},
	} {
		trimmed := strings.TrimSpace(rule)
		if strings.HasPrefix(trimmed, item.prefix) {
			target = strings.TrimSpace(strings.TrimPrefix(trimmed, item.prefix))
			return item.family, target, target != "" && !strings.Contains(target, ",")
		}
	}
	return "", "", false
}

func isSmartDNSFamilyDoHRouteCandidate(rule string) bool {
	upper := strings.ToUpper(strings.TrimSpace(rule))
	return strings.HasPrefix(upper, "AND,") &&
		strings.Contains(upper, "PROCESS-NAME,SMARTDNS") &&
		strings.Contains(upper, "NETWORK,TCP") &&
		strings.Contains(upper, "DST-PORT,443")
}
