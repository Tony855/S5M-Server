package app

import (
	"strings"
)

const baseTemplate = `mode: rule
mixed-port: 8080
allow-lan: false
log-level: info
find-process-mode: strict
ipv6: true
external-controller: 127.0.0.1:8088
secret: "__S5M_MIHOMO_SECRET__"
profile:
    store-selected: true
    store-fake-ip: true
dns:
    enable: true
    ipv6: true
    listen: 127.0.0.1:5353
    enhanced-mode: fake-ip
    fake-ip-range: 198.18.0.1/16
    fake-ip-range6: fd42:6b7c:8d9e::1/64
    fake-ip-filter-mode: blacklist
    fake-ip-filter:
        - '*.lan'
        - '*.local'
        - 'v2net.cc'
        - '*.v2net.cc'
        - '+.v2net.cc'
        - 'bind.v2net.cc'
        - 'geosite:private'
    default-nameserver:
        - tls://223.5.5.5
        - tls://223.6.6.6
    proxy-server-nameserver:
        - tls://223.5.5.5
        - tls://223.6.6.6
    # Mihomo DoH/DoT requests must obey the generated proxy rules.
    respect-rules: true
    nameserver:
        - https://dns.cloudflare.com/dns-query
        - https://dns.google/dns-query
    nameserver-policy:
        "bind.v2net.cc":
            - tls://223.5.5.5
            - tls://223.6.6.6
    fallback:
        - https://dns.cloudflare.com/dns-query
        - https://dns.google/dns-query
    fallback-filter:
        geoip: true
        geoip-code: CN
tun:
    enable: true
    stack: system
    inet6-address:
        - "fd42:6b7c:8d9e:1::1/126"
    auto-route: true
    auto-detect-interface: true
    dns-hijack:
        - 'any:53'
        - 'tcp://any:53'
proxies:__PROXIES__
proxy-groups:__PROXY_GROUPS__
rules:__RULES__`

type proxyOut struct {
	Name   string         `yaml:"name"`
	Type   string         `yaml:"type"`
	Server string         `yaml:"server"`
	Port   int            `yaml:"port"`
	Extra  map[string]any `yaml:",inline"`
}


func indent(s, prefix string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		lines[i] = prefix + l
	}
	return strings.Join(lines, "\n") + "\n"
}


// buildConfigForMachineWithSmartDNSOverride evaluates a requested node SmartDNS
// state without committing that desired state before the Agent acknowledges it.

// The WebSocket publisher may request the pre-rendered Mihomo document only
// after it has a fresh ingress contract; all other callers remain fail-closed.

// getOrCreateMihomoSecret creates a cryptographically random API secret once per controller/Agent.

// syncAuthorizedNodeConfigs refreshes cached YAML for machines with dedicated tokens.
// It does not publish or reload the controller's own Mihomo configuration.





// marshalProxiesWithSharedAnchor emits a YAML merge anchor only when every
// generated proxy has identical protocol, server and protocol-specific options.
// Name and port are intentionally excluded: aliases override those per node.
// Mixed endpoints/protocols fall back to ordinary YAML serialization.






// mergeManagedProxySections keeps the Agent's per-node YAML settings but refreshes
// proxies/rules from the authoritative proxy database before node Apply.
// mergeManagedRuleValues keeps operator rules ahead of the generated terminal MATCH.
// System bypasses (v2net.cc/controller) and generated safety rules remain first.
// Operator-provided MATCH rules are ignored so they cannot shadow the final policy.




// pruneDanglingProxyReferences removes references to nodes that are no longer
// present in the generated database inventory. Unknown group members are
// removed, empty static groups become REJECT-only, and rule targets fail closed.




// syncConfigDirectory persists directory-entry changes made by rename/remove.
// writeConfigFileAtomic writes and fsyncs a sibling temporary file before
// atomically replacing the destination and syncing its containing directory.
