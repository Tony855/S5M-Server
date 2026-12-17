package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestMigrateNoSmartDNSConfigPreservesUserConfiguration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	original := []byte(`secret: keep-this-secret
external-controller: 127.0.0.1:8088
proxies:
  - name: node-one
    type: socks5
    server: 192.0.2.10
    port: 1080
dns:
  enable: true
  ipv6: true
  listen: 127.0.0.1:5353
  default-nameserver: [tls://223.5.5.5]
  nameserver:
    - 127.0.0.1:6053
  nameserver-policy:
    "geosite:cn": 127.0.0.1:6054
    "+.internal.example": 192.0.2.53
    "+.mixed.example": [127.0.0.1:6054, 192.0.2.54]
  fallback:
    - https://dns.cloudflare.com/dns-query
rules:
  - DOMAIN-SUFFIX,v2net.cc,DIRECT
  - MATCH,DIRECT
`)
	if err := os.WriteFile(path, original, 0600); err != nil { t.Fatal(err) }
	if err := migrateNoSmartDNSConfig(path); err != nil { t.Fatal(err) }
	got, err := os.ReadFile(path); if err != nil { t.Fatal(err) }
	text := string(got)
	for _, want := range []string{"keep-this-secret", "node-one", "192.0.2.10", "v2net.cc,DIRECT", "MATCH,DIRECT", "+.internal.example", "192.0.2.53", "192.0.2.54", "223.5.5.5", "proxy-server-nameserver", "respect-rules: true", "tls://223.5.5.5"} {
		if !strings.Contains(text, want) { t.Fatalf("migration lost %q: %s", want, text) }
	}
	for _, stale := range []string{"127.0.0.1:6053", "127.0.0.1:6054"} {
		if strings.Contains(text, stale) { t.Fatalf("stale SmartDNS reference remains: %s", stale) }
	}
	backup, err := os.ReadFile(path+".pre-no-smartdns"); if err != nil { t.Fatal(err) }
	if string(backup) != string(original) { t.Fatal("one-time backup does not match original config") }
	backupInfo, err := os.Stat(path+".pre-no-smartdns"); if err != nil { t.Fatal(err) }
	if backupInfo.Mode().Perm() != 0600 { t.Fatalf("one-time backup must be private, got mode %o", backupInfo.Mode().Perm()) }
	var parsed map[string]any
	if err := yaml.Unmarshal(got, &parsed); err != nil { t.Fatalf("migrated YAML invalid: %v", err) }
	if parsed["secret"] != "keep-this-secret" { t.Fatal("API secret changed") }
	dns, ok := parsed["dns"].(map[string]any)
	if !ok || dns["respect-rules"] != true { t.Fatalf("no-SmartDNS migration must route DNS through Mihomo rules: %#v", parsed["dns"]) }
	if proxyNS, ok := dns["proxy-server-nameserver"].([]any); !ok || len(proxyNS) == 0 { t.Fatalf("respect-rules requires proxy-server-nameserver bootstrap: %#v", dns["proxy-server-nameserver"]) }
	if err := migrateNoSmartDNSConfig(path); err != nil { t.Fatal(err) }
	backup2, err := os.ReadFile(path+".pre-no-smartdns"); if err != nil { t.Fatal(err) }
	if string(backup2) != string(original) { t.Fatal("second migration overwrote original backup") }
}

func TestMigrateNoSmartDNSConfigRemovesTransportQualifiedListeners(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	original := []byte(`dns:
  enable: true
  nameserver:
    - udp://127.0.0.1:6053
    - tcp://[::1]:6054
    - https://localhost:6053/dns-query
    - 9.9.9.9
`)
	if err := os.WriteFile(path, original, 0600); err != nil { t.Fatal(err) }
	if err := migrateNoSmartDNSConfig(path); err != nil { t.Fatal(err) }
	got, err := os.ReadFile(path); if err != nil { t.Fatal(err) }
	text := string(got)
	for _, stale := range []string{"6053", "6054", "localhost"} {
		if strings.Contains(text, stale) { t.Fatalf("transport-qualified stale resolver remains (%s): %s", stale, text) }
	}
	if !strings.Contains(text, "9.9.9.9") { t.Fatalf("migration removed valid resolver: %s", text) }
}

func TestMigrateNoSmartDNSConfigRejectsMalformedConfigWithoutMutation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	original := []byte("dns: [broken\n")
	if err := os.WriteFile(path, original, 0600); err != nil { t.Fatal(err) }
	if err := migrateNoSmartDNSConfig(path); err == nil { t.Fatal("expected malformed YAML error") }
	got, err := os.ReadFile(path); if err != nil { t.Fatal(err) }
	if string(got) != string(original) { t.Fatal("malformed config was modified") }
}

func TestNormalizeNoSmartDNSYAMLForControllerPush(t *testing.T) {
	previous := agentSupportsSmartDNS
	agentSupportsSmartDNS = "false"
	defer func() { agentSupportsSmartDNS = previous }()
	input := []byte(`dns:
  enable: true
  listen: 127.0.0.1:5353
  nameserver: [127.0.0.1:6053, 9.9.9.9]
  nameserver-policy:
    "geosite:cn": [127.0.0.1:6054, 223.5.5.5]
    "+.corp.example": 192.0.2.80
rules:
  - DOMAIN-SUFFIX,v2net.cc,DIRECT
  - MATCH,DIRECT
`)
	got, err := normalizeNoSmartDNSYAML(input)
	if err != nil { t.Fatal(err) }
	for _, stale := range []string{"127.0.0.1:6053", "127.0.0.1:6054"} {
		if strings.Contains(string(got), stale) { t.Fatalf("controller config still contains %s: %s", stale, got) }
	}
	for _, keep := range []string{"9.9.9.9", "223.5.5.5", "192.0.2.80", "v2net.cc,DIRECT", "MATCH,DIRECT", "respect-rules: true", "proxy-server-nameserver", "tls://223.5.5.5"} {
		if !strings.Contains(string(got), keep) { t.Fatalf("controller config lost %s: %s", keep, got) }
	}
}

func TestNoSmartDNSBuildReportsControlUnsupported(t *testing.T) {
	previous := agentSupportsSmartDNS
	agentSupportsSmartDNS = "false"
	defer func() { agentSupportsSmartDNS = previous }()
	status := map[string]any{}
	collectSmartDNSStatus(status)
	if status["smartdns_available"] != false { t.Fatalf("SmartDNS should be unavailable: %#v", status) }
	if status["smartdns_control_supported"] != false { t.Fatalf("SmartDNS controls should be unsupported: %#v", status) }
	if status["smartdns_enabled"] != false { t.Fatalf("SmartDNS should report disabled: %#v", status) }
}


func TestMigrateNoSmartDNSConfigSecuresPlainBootstrapResolvers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	original := []byte("dns:\n  default-nameserver: [223.5.5.5, 223.6.6.6]\n  nameserver: [9.9.9.9]\n")
	if err := os.WriteFile(path, original, 0600); err != nil { t.Fatal(err) }
	if err := migrateNoSmartDNSConfig(path); err != nil { t.Fatal(err) }
	got, err := os.ReadFile(path); if err != nil { t.Fatal(err) }
	for _, want := range []string{"tls://223.5.5.5", "tls://223.6.6.6", "respect-rules: true", "proxy-server-nameserver"} {
		if !strings.Contains(string(got), want) { t.Fatalf("secure DNS migration missing %q: %s", want, got) }
	}
}

func TestNoSmartDNSImageDefaultConfigFailsClosedForTransparentProxy(t *testing.T) {
	data, err := os.ReadFile("default-config-no-smartdns.yaml")
	if err != nil { t.Fatalf("read no-SmartDNS default config: %v", err) }
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil { t.Fatalf("parse default config: %v", err) }
	rules, ok := root["rules"].([]any)
	if !ok || len(rules) == 0 { t.Fatalf("default rules missing: %#v", root["rules"]) }
	if root["allow-lan"] != false { t.Fatalf("default config must not expose unauthenticated LAN proxy, allow-lan=%#v", root["allow-lan"]) }
	dns, ok := root["dns"].(map[string]any)
	if !ok || dns["respect-rules"] != true { t.Fatalf("no-SmartDNS default must route DNS upstreams through Mihomo rules: %#v", root["dns"]) }
	for _, key := range []string{"default-nameserver", "proxy-server-nameserver"} {
		resolvers, ok := dns[key].([]any)
		if !ok || len(resolvers) == 0 { t.Fatalf("%s must provide independent bootstrap resolvers: %#v", key, dns[key]) }
		for _, resolver := range resolvers {
			if value, ok := resolver.(string); !ok || !strings.HasPrefix(value, "tls://") { t.Fatalf("%s must use encrypted bootstrap DNS, got %#v", key, resolver) }
		}
	}
	for _, key := range []string{"nameserver", "fallback"} {
		resolvers, ok := dns[key].([]any)
		if !ok || len(resolvers) == 0 { t.Fatalf("%s resolver list missing: %#v", key, dns[key]) }
		for _, resolver := range resolvers {
			if value, ok := resolver.(string); !ok || !(strings.HasPrefix(value, "https://") || strings.HasPrefix(value, "tls://")) { t.Fatalf("%s must use encrypted DNS, got %#v", key, resolver) }
		}
	}

	for _, configPath := range []string{"default-config.yaml", "default-config-routeros.yaml"} {
		configData, err := os.ReadFile(configPath)
		if err != nil { t.Fatalf("read %s: %v", configPath, err) }
		var configRoot map[string]any
		if err := yaml.Unmarshal(configData, &configRoot); err != nil { t.Fatalf("parse %s: %v", configPath, err) }
		configDNS, ok := configRoot["dns"].(map[string]any)
		if !ok || configDNS["respect-rules"] != true { t.Fatalf("%s must route DNS through Mihomo rules: %#v", configPath, configRoot["dns"]) }
		for _, key := range []string{"default-nameserver", "proxy-server-nameserver"} {
			resolvers, ok := configDNS[key].([]any)
			if !ok || len(resolvers) == 0 { t.Fatalf("%s %s missing: %#v", configPath, key, configDNS[key]) }
			for _, resolver := range resolvers {
				if value, ok := resolver.(string); !ok || !strings.HasPrefix(value, "tls://") { t.Fatalf("%s %s must use DoT: %#v", configPath, key, resolver) }
			}
		}
	}
	if rules[len(rules)-1] != "MATCH,REJECT" {
		t.Fatalf("unmatched traffic must fail closed until a valid proxy policy is received, got %#v", rules)
	}
	for _, raw := range rules {
		if raw == "MATCH,DIRECT" { t.Fatal("default transparent-proxy policy must not leak unmatched traffic direct") }
	}
	tun, ok := root["tun"].(map[string]any)
	if !ok || tun["enable"] != false { t.Fatalf("first-boot default must keep TUN disabled until Master policy arrives: %#v", root["tun"]) }
}

func TestMigrateNoSmartDNSConfigRemovesSmartDNSOnlyRouting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	original := []byte(`dns:
  enable: true
  nameserver: [127.0.0.1:6053, 109.178.19.70]
  nameserver-policy:
    "geosite:cn": 127.0.0.1:6054
proxy-groups:
  - name: PROXY
    type: select
    proxies: [node-a]
  - name: SMARTDNS-PROXY
    type: fallback
    proxies: [node-a]
    url: https://www.gstatic.com/generate_204
    interval: 30
rules:
  - DOMAIN-SUFFIX,v2net.cc,DIRECT
  - PROCESS-NAME,smartdns,SMARTDNS-PROXY
  - MATCH,PROXY
`)
	if err := os.WriteFile(path, original, 0600); err != nil { t.Fatal(err) }
	if err := migrateNoSmartDNSConfig(path); err != nil { t.Fatal(err) }
	got, err := os.ReadFile(path); if err != nil { t.Fatal(err) }
	text := string(got)
	for _, stale := range []string{"127.0.0.1:6053", "127.0.0.1:6054", "PROCESS-NAME,smartdns", "SMARTDNS-PROXY", "type: fallback", "generate_204"} {
		if strings.Contains(text, stale) { t.Fatalf("no-SmartDNS config retained SmartDNS-only setting %q:\n%s", stale, text) }
	}
	for _, keep := range []string{"109.178.19.70", "name: PROXY", "MATCH,PROXY", "DOMAIN-SUFFIX,v2net.cc,DIRECT", "respect-rules: true"} {
		if !strings.Contains(text, keep) { t.Fatalf("migration removed required normal Mihomo config %q:\n%s", keep, text) }
	}
}

func TestMigrateNoSmartDNSConfigKeepsReservedGroupWhenStillReferenced(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	original := []byte(`proxy-groups:
  - name: SMARTDNS-PROXY
    type: select
    proxies: [node-a]
rules:
  - MATCH,SMARTDNS-PROXY
`)
	if err := os.WriteFile(path, original, 0600); err != nil { t.Fatal(err) }
	if err := migrateNoSmartDNSConfig(path); err != nil { t.Fatal(err) }
	got, err := os.ReadFile(path); if err != nil { t.Fatal(err) }
	if !strings.Contains(string(got), "name: SMARTDNS-PROXY") { t.Fatalf("group still referenced by an operator rule was removed: %s", got) }
}

func TestMigrateNoSmartDNSConfigRemovesRoutingWithoutDNSSection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	original := []byte(`proxy-groups:
  - name: SMARTDNS-PROXY
    type: fallback
    proxies: [node-a]
rules:
  - PROCESS-NAME,smartdns,SMARTDNS-PROXY
  - MATCH,PROXY
`)
	if err := os.WriteFile(path, original, 0600); err != nil { t.Fatal(err) }
	if err := migrateNoSmartDNSConfig(path); err != nil { t.Fatal(err) }
	got, err := os.ReadFile(path); if err != nil { t.Fatal(err) }
	if strings.Contains(string(got), "SMARTDNS-PROXY") || strings.Contains(string(got), "PROCESS-NAME,smartdns") {
		t.Fatalf("routing remnants survived config without DNS section: %s", got)
	}
}

func TestMigrateNoSmartDNSConfigRejectsSymlinkedBackupWithoutMutation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	backupPath := path + ".pre-no-smartdns"
	targetPath := filepath.Join(dir, "external-target")
	original := []byte("dns:\n  enable: true\n  nameserver: [127.0.0.1:6053]\n")
	target := []byte("do-not-overwrite")
	if err := os.WriteFile(path, original, 0600); err != nil { t.Fatal(err) }
	if err := os.WriteFile(targetPath, target, 0600); err != nil { t.Fatal(err) }
	if err := os.Symlink(targetPath, backupPath); err != nil { t.Fatal(err) }

	if err := migrateNoSmartDNSConfig(path); err == nil {
		t.Fatal("expected symlinked one-time backup to be rejected")
	}
	got, err := os.ReadFile(path)
	if err != nil { t.Fatal(err) }
	if string(got) != string(original) {
		t.Fatalf("config must remain unchanged when backup path is unsafe: %q", got)
	}
	gotTarget, err := os.ReadFile(targetPath)
	if err != nil { t.Fatal(err) }
	if string(gotTarget) != string(target) {
		t.Fatalf("external symlink target was unexpectedly modified: %q", gotTarget)
	}
}

func TestCreateNoSmartDNSBackupDoesNotReplaceExistingBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml.pre-no-smartdns")
	existing := []byte("dns: {}\n")
	if err := os.WriteFile(path, existing, 0600); err != nil { t.Fatal(err) }
	if err := createNoSmartDNSBackup(path, []byte("dns: {nameserver: [9.9.9.9]}\n")); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil { t.Fatal(err) }
	if string(got) != string(existing) {
		t.Fatalf("one-time backup must never be overwritten: %q", got)
	}
}

func TestNoSmartDNSMigrationEnforcesEncryptedLiteralIPBootstrap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	original := []byte(`dns:
  default-nameserver:
    - udp://8.8.8.8
    - tcp://9.9.9.9:53
    - dns.google
    - tls://dns.cloudflare.com
  proxy-server-nameserver:
    - http://1.1.1.1/dns-query
    - 1.0.0.1
    - tls://[2606:4700:4700::1111]:853
`)
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := migrateNoSmartDNSConfig(path); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var root yaml.Node
	if err := yaml.Unmarshal(got, &root); err != nil {
		t.Fatalf("parse migrated config: %v", err)
	}
	dns := noSmartDNSMapValue(root.Content[0], "dns")
	for _, key := range []string{"default-nameserver", "proxy-server-nameserver"} {
		resolvers := noSmartDNSMapValue(dns, key)
		if resolvers == nil || resolvers.Kind != yaml.SequenceNode || len(resolvers.Content) == 0 {
			t.Fatalf("%s must retain safe bootstrap resolvers: %#v", key, resolvers)
		}
		for _, resolver := range resolvers.Content {
			if resolver.Kind != yaml.ScalarNode {
				t.Fatalf("%s contains non-scalar resolver: %#v", key, resolver)
			}
			normalized, ok := normalizeNoSmartDNSBootstrapResolver(resolver.Value)
			if !ok || normalized != resolver.Value {
				t.Fatalf("%s contains insecure or hostname bootstrap resolver %q", key, resolver.Value)
			}
		}
	}
	text := string(got)
	for _, unsafe := range []string{"udp://8.8.8.8", "tcp://9.9.9.9", "dns.google", "tls://dns.cloudflare.com", "http://1.1.1.1"} {
		if strings.Contains(text, unsafe) {
			t.Fatalf("insecure or hostname bootstrap resolver survived migration (%s): %s", unsafe, text)
		}
	}
	if !strings.Contains(text, "tls://1.0.0.1") || !strings.Contains(text, "tls://[2606:4700:4700::1111]:853") {
		t.Fatalf("valid literal-IP DoT bootstrap resolvers were not preserved/normalized: %s", text)
	}
}

func TestMigrateNoSmartDNSConfigRejectsAmbiguousYAMLWithoutMutation(t *testing.T) {
	cases := []struct {
		name   string
		config string
	}{
		{
			name: "duplicate top-level dns key",
			config: `dns:
  nameserver: [127.0.0.1:6053]
dns:
  nameserver: [9.9.9.9]
`,
		},
		{
			name: "duplicate nested nameserver key",
			config: `dns:
  nameserver: [127.0.0.1:6053]
  nameserver: [9.9.9.9]
`,
		},
		{
			name: "DNS alias",
			config: `dns:
  nameserver: &bootstrap [127.0.0.1:6053]
  fallback: *bootstrap
`,
		},
		{
			name: "DNS merge key",
			config: `dns:
  defaults: &defaults
    nameserver: [127.0.0.1:6053]
  <<: *defaults
`,
		},
		{
			name: "rules alias",
			config: `base-rules: &routes
  - PROCESS-NAME,smartdns,SMARTDNS-PROXY
rules: *routes
`,
		},
		{
			name: "proxy-groups alias",
			config: `base-groups: &groups
  - name: SMARTDNS-PROXY
    type: select
    proxies: [node-a]
proxy-groups: *groups
`,
		},
		{
			name: "top-level merge key",
			config: `base: &base
  dns:
    nameserver: [127.0.0.1:6053]
<<: *base
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			original := []byte(tc.config)
			if err := os.WriteFile(path, original, 0600); err != nil {
				t.Fatal(err)
			}
			if err := migrateNoSmartDNSConfig(path); err == nil {
				t.Fatal("expected ambiguous YAML to be rejected")
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != string(original) {
				t.Fatalf("ambiguous config was modified: %q", got)
			}
			if _, err := os.Lstat(path + ".pre-no-smartdns"); !os.IsNotExist(err) {
				t.Fatalf("migration must not create a backup for rejected ambiguous YAML; stat err=%v", err)
			}
		})
	}
}

func TestMigrateNoSmartDNSConfigAllowsAliasesOutsidePolicySections(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	original := []byte(`proxy-default: &proxy-default
  type: socks5
  server: 192.0.2.10
  port: 1080
proxies:
  - name: node-one
    <<: *proxy-default
dns:
  nameserver: [127.0.0.1:6053]
`)
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := migrateNoSmartDNSConfig(path); err != nil {
		t.Fatalf("migration should preserve non-policy YAML aliases: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := yaml.Unmarshal(got, &parsed); err != nil {
		t.Fatalf("migrated YAML with proxy alias is invalid: %v", err)
	}
	proxies, ok := parsed["proxies"].([]any)
	if !ok || len(proxies) != 1 {
		t.Fatalf("proxy entry was lost: %#v", parsed["proxies"])
	}
	proxy, ok := proxies[0].(map[string]any)
	if !ok || proxy["type"] != "socks5" || proxy["server"] != "192.0.2.10" {
		t.Fatalf("proxy merge values were not preserved: %#v", proxies[0])
	}
}

func TestNoSmartDNSMigrationEntryPointSkipsSmartDNSImage(t *testing.T) {
	previous := agentSupportsSmartDNS
	agentSupportsSmartDNS = "true"
	defer func() { agentSupportsSmartDNS = previous }()

	path := filepath.Join(t.TempDir(), "config.yaml")
	original := []byte(`dns:
  enable: true
  nameserver: [127.0.0.1:6053]
  nameserver-policy:
    "geosite:cn": 127.0.0.1:6054
proxy-groups:
  - name: SMARTDNS-PROXY
    type: select
    proxies: [node-a]
rules:
  - PROCESS-NAME,smartdns,SMARTDNS-PROXY
  - MATCH,PROXY
`)
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := migrateNoSmartDNSConfigForImage(path); err != nil {
		t.Fatalf("SmartDNS image must skip no-SmartDNS migration: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(original) {
		t.Fatalf("SmartDNS image startup must preserve the exact Mihomo config; got:\n%s", got)
	}
	if _, err := os.Stat(path + ".pre-no-smartdns"); !os.IsNotExist(err) {
		t.Fatalf("SmartDNS image must not create a no-SmartDNS backup, stat err=%v", err)
	}
}

func TestNoSmartDNSMigrationEntryPointRunsForNoSmartDNSImage(t *testing.T) {
	previous := agentSupportsSmartDNS
	agentSupportsSmartDNS = "false"
	defer func() { agentSupportsSmartDNS = previous }()

	path := filepath.Join(t.TempDir(), "config.yaml")
	original := []byte("dns:\n  enable: true\n  nameserver: [127.0.0.1:6053]\n")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := migrateNoSmartDNSConfigForImage(path); err != nil {
		t.Fatalf("no-SmartDNS image migration failed: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), "127.0.0.1:6053") {
		t.Fatalf("no-SmartDNS image retained a retired SmartDNS resolver: %s", got)
	}
	if _, err := os.Stat(path + ".pre-no-smartdns"); err != nil {
		t.Fatalf("no-SmartDNS image must retain the original config backup: %v", err)
	}
}
