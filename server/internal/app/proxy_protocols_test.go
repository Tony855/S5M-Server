package app

import (
	"fmt"
	"strings"
	"testing"
)

func TestManagedProxyProtocolSupportMatrix(t *testing.T) {
	supported := []string{"socks5", "http", "ss", "vmess", "vless", "trojan"}
	unsupported := []string{
		"", "unknown", "socks", "vmess+ws",
		"shadowsocks", "shadowsocksr", "snell", "ssh", "anytls",
		"hysteria", "hysteria2", "tuic", "wireguard",
	}

	for _, protocol := range supported {
		t.Run("supported/"+protocol, func(t *testing.T) {
			if !isSupportedProxyType(protocol) {
				t.Fatalf("%q must be in the managed proxy protocol allowlist", protocol)
			}
			proxy := Proxy{
				Name: "node-" + protocol, Type: protocol, Server: "proxy.example.test",
				Port: 443, MachineCode: "node-a", Enabled: true,
			}
			if message := (&App{}).validateProxy(&proxy); message != "" {
				t.Fatalf("validateProxy rejected supported protocol %q: %s", protocol, message)
			}
			generated, err := buildConfigFromProxiesWithMode(
				[]Proxy{proxy}, "node-a", "test-secret", "rule", "",
			)
			if err != nil {
				t.Fatalf("config generator rejected supported protocol %q: %v", protocol, err)
			}
			if !strings.Contains(generated, "type: "+protocol) {
				t.Fatalf("generated YAML omitted protocol %q: %s", protocol, generated)
			}
		})
	}

	for _, protocol := range unsupported {
		t.Run("unsupported/"+strings.ReplaceAll(protocol, "/", "_"), func(t *testing.T) {
			if isSupportedProxyType(protocol) {
				t.Fatalf("%q must not be in the managed proxy protocol allowlist", protocol)
			}
			proxy := Proxy{
				Name: "unsupported-node", Type: protocol, Server: "proxy.example.test",
				Port: 443, MachineCode: "node-a", Enabled: true,
			}
			if message := (&App{}).validateProxy(&proxy); !strings.Contains(message, "代理类型无效") {
				t.Fatalf("validateProxy(%q) = %q, want unsupported-protocol error", protocol, message)
			}
			_, err := buildConfigFromProxiesWithMode(
				[]Proxy{proxy}, "node-a", "test-secret", "rule", "",
			)
			if err == nil {
				t.Fatalf("config generator accepted unsupported protocol %q", protocol)
			}
		})
	}
}

func TestUnsupportedMihomoProtocolsRemainOutsideManagedProxyAPI(t *testing.T) {
	for _, protocol := range []string{"hysteria", "hysteria2", "tuic", "wireguard", "anytls", "ssh", "snell", "shadowsocksr"} {
		t.Run(protocol, func(t *testing.T) {
			proxy, err := parseProxyLine(fmt.Sprintf("%s://user:pass@proxy.example.test:443", protocol))
			if err != nil {
				return // A protocol-specific parser may reject the URI earlier.
			}
			if message := (&App{}).validateProxy(proxy); !strings.Contains(message, "代理类型无效") {
				t.Fatalf("import validation must reject unmanaged protocol %q, got %q", protocol, message)
			}
		})
	}
}
