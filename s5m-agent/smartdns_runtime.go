package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

func smartDNSConfigPathFromEnv() string {
	if path := strings.TrimSpace(os.Getenv("SMARTDNS_CONFIG_PATH")); path != "" {
		return filepath.Clean(path)
	}
	return filepath.Join(mihomoHome(), "smartdns.conf")
}

func smartDNSDisabledPathFromEnv(configPath string) string {
	if path := strings.TrimSpace(os.Getenv("SMARTDNS_DISABLED_PATH")); path != "" {
		return filepath.Clean(path)
	}
	return filepath.Join(filepath.Dir(configPath), "smartdns.disabled")
}

var smartDNSConfigPath = smartDNSConfigPathFromEnv()
var smartDNSDisabledPath = smartDNSDisabledPathFromEnv(smartDNSConfigPath)

var smartDNSServiceStart = func() error {
	return exec.Command("/command/s6-svc", "-u", "/run/service/smartdns").Run()
}
// A disabled SmartDNS service can remain supervised by s6 while its run script
// waits for the persistent disabled marker to disappear. In that state -u
// does not rerun the script, so first-enable must explicitly restart it.
var smartDNSServiceRestart = func() error {
	return exec.Command("/command/s6-svc", "-r", "/run/service/smartdns").Run()
}
var smartDNSServiceStop = func() error {
	return exec.Command("/command/s6-svc", "-d", "/run/service/smartdns").Run()
}

// probeMihomoDNSFallback verifies that Mihomo's own local DNS listener
// can resolve both address families without relying on the SmartDNS daemon.
func probeMihomoDNSFallback(mihomoConfig []byte) bool {
	return probeMihomoDNSFallbackWithDig(mihomoConfig, func(args ...string) ([]byte, error) {
		return exec.Command("dig", args...).CombinedOutput()
	})
}

func probeMihomoDNSFallbackWithDig(mihomoConfig []byte, runDig func(...string) ([]byte, error)) bool {
	if runDig == nil { return false }
	var config struct {
		DNS struct {
			Listen string `yaml:"listen"`
			IPv6   bool   `yaml:"ipv6"`
		} `yaml:"dns"`
	}
	if err := yaml.Unmarshal(mihomoConfig, &config); err != nil { return false }
	host, port, err := net.SplitHostPort(strings.TrimSpace(config.DNS.Listen))
	if err != nil || strings.TrimSpace(port) == "" { return false }
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil || (!ip.IsLoopback() && !ip.IsUnspecified()) { return false }
	probeHost := host
	if ip.IsUnspecified() {
		if ip.To4() != nil { probeHost = "127.0.0.1" } else { probeHost = "::1" }
	}
	queries := []struct{ domain, qtype string; family int }{
		{domain: "example.com", qtype: "A", family: 4},
		{domain: "www.baidu.com", qtype: "A", family: 4},
	}
	if config.DNS.IPv6 {
		queries = append(queries, struct{ domain, qtype string; family int }{domain: "cloudflare.com", qtype: "AAAA", family: 6})
	}
	for _, query := range queries {
		for _, tcp := range []bool{false, true} {
			args := []string{"+time=3", "+tries=1"}
			if query.family == 6 {
				// AAAA is a protocol-health probe: NOERROR/NODATA is valid
				// when the queried name has no IPv6 record.
				args = append(args, "+noall", "+comments", "+answer")
			} else {
				args = append(args, "+short")
			}
			if tcp { args = append(args, "+tcp") }
			args = append(args, "@"+probeHost, "-p", port, query.domain, query.qtype)
			output, err := runDig(args...)
			if err != nil { return false }
			if query.family == 6 && !strings.Contains(string(output), "status: NOERROR") {
				return false
			}
			found := false
			for _, field := range strings.Fields(string(output)) {
				address := net.ParseIP(strings.TrimSpace(field))
				if address == nil { continue }
				if query.family == 4 && address.To4() != nil { found = true; break }
				if query.family == 6 && address.To4() == nil && address.To16() != nil { found = true; break }
			}
			if query.family == 4 && !found { return false }
			// For AAAA, NOERROR is sufficient even if there is no AAAA answer.
		}
	}
	return true
}

func containsSmartDNSResolverNode(node *yaml.Node, want string) bool {
	if node == nil { return false }
	if node.Kind == yaml.ScalarNode { return strings.TrimSpace(node.Value) == want }
	for _, child := range node.Content {
		if containsSmartDNSResolverNode(child, want) { return true }
	}
	return false
}

func validateAgentSmartDNSDNSMode(mihomoYAML []byte, enabled bool) error {
	var doc yaml.Node
	if err := yaml.Unmarshal(mihomoYAML, &doc); err != nil { return fmt.Errorf("解析 Mihomo DNS 配置失败: %w", err) }
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode { return fmt.Errorf("Mihomo 配置必须是 YAML 对象") }
	var dns *yaml.Node
	root := doc.Content[0]
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "dns" { dns = root.Content[i+1]; break }
	}
	if dns == nil || dns.Kind != yaml.MappingNode { return fmt.Errorf("Mihomo 配置缺少 dns 对象") }
	if !enabled {
		for i := 0; i+1 < len(dns.Content); i += 2 {
			if containsSmartDNSResolverNode(dns.Content[i+1], "127.0.0.1:6053") ||
				containsSmartDNSResolverNode(dns.Content[i+1], "127.0.0.1:6054") ||
				containsSmartDNSResolverNode(dns.Content[i+1], "[::1]:6053") ||
				containsSmartDNSResolverNode(dns.Content[i+1], "[::1]:6054") {
				return fmt.Errorf("禁用 SmartDNS 的 Mihomo 配置仍引用本地 SmartDNS 监听地址")
			}
		}
		return nil
	}
	hasPrimary, hasDomestic := false, false
	for i := 0; i+1 < len(dns.Content); i += 2 {
		switch dns.Content[i].Value {
		case "nameserver":
			hasPrimary = containsSmartDNSResolverNode(dns.Content[i+1], "127.0.0.1:6053") ||
				containsSmartDNSResolverNode(dns.Content[i+1], "[::1]:6053")
		case "nameserver-policy":
			policy := dns.Content[i+1]
			if policy != nil && policy.Kind == yaml.MappingNode {
				for j := 0; j+1 < len(policy.Content); j += 2 {
					if strings.TrimSpace(policy.Content[j].Value) == "geosite:cn" {
						hasDomestic = containsSmartDNSResolverNode(policy.Content[j+1], "127.0.0.1:6054")
					}
				}
			}
		}
	}
	if !hasPrimary { return fmt.Errorf("启用 SmartDNS 的 Mihomo 配置必须将默认 nameserver 指向 127.0.0.1:6053") }
	if !hasDomestic { return fmt.Errorf("启用 SmartDNS 的 Mihomo 配置必须将 geosite:cn nameserver-policy 指向 127.0.0.1:6054") }
	return nil
}



var errSmartDNSUpstreamRouteNotReady = errors.New("SmartDNS 尚无可用的 fail-closed 代理出口路由")

func validateSmartDNSUpstreamRoute(data []byte) error {
	if len(data) == 0 || len(data) > 2<<20 { return fmt.Errorf("Mihomo 配置为空或超过 2 MiB") }
	var config map[string]any
	if err := yaml.Unmarshal(data, &config); err != nil {
		return fmt.Errorf("解析 Mihomo SmartDNS 出口配置失败: %w", err)
	}
	proxyNames := map[string]bool{}
	if values, ok := config["proxies"].([]any); ok {
		for _, raw := range values {
			if item, ok := raw.(map[string]any); ok {
				if name, ok := item["name"].(string); ok && strings.TrimSpace(name) != "" { proxyNames[name] = true }
			}
		}
	}
	groups := map[string][]string{}
	if values, ok := config["proxy-groups"].([]any); ok {
		for _, raw := range values {
			item, ok := raw.(map[string]any); if !ok { continue }
			name, ok := item["name"].(string); if !ok || strings.TrimSpace(name) == "" { continue }
			members := []string{}
			if list, ok := item["proxies"].([]any); ok {
				for _, value := range list { if member, ok := value.(string); ok { members = append(members, member) } }
			}
			groups[name] = members
		}
	}
	rules := []string{}
	if values, ok := config["rules"].([]any); ok {
		for _, raw := range values { if rule, ok := raw.(string); ok { rules = append(rules, rule) } }
	}
	// Every possible group member must resolve to a real proxy. A single
	// DIRECT/REJECT/unknown member makes the group unsafe for DNS egress.
	var safeProxyRoute func(string, map[string]bool) bool
	safeProxyRoute = func(target string, visiting map[string]bool) bool {
		target = strings.TrimSpace(target)
		if target == "" || strings.EqualFold(target, "DIRECT") || strings.EqualFold(target, "REJECT") ||
			strings.EqualFold(target, "REJECT-DROP") { return false }
		if proxyNames[target] { return true }
		members, ok := groups[target]
		if !ok || len(members) == 0 || visiting[target] { return false }
		visiting[target] = true
		defer delete(visiting, target)
		for _, member := range members {
			if !safeProxyRoute(member, visiting) { return false }
		}
		return true
	}
	for _, rule := range rules {
		parts := strings.Split(rule, ",")
		if len(parts) >= 3 && strings.EqualFold(strings.TrimSpace(parts[0]), "PROCESS-NAME") &&
			strings.EqualFold(strings.TrimSpace(parts[1]), "smartdns") {
			// The base validator records explicit operator routing intent. The
			// production deployment validator below rejects this exception.
			if strings.EqualFold(strings.TrimSpace(parts[2]), "DIRECT") { return nil }
			if safeProxyRoute(parts[2], map[string]bool{}) { return nil }
			return errSmartDNSUpstreamRouteNotReady
		}
	}
	// Return-to-destination routing may omit a process rule. It is acceptable
	// only when the terminal MATCH policy still resolves exclusively to proxies.
	for i := len(rules)-1; i >= 0; i-- {
		parts := strings.Split(rules[i], ",")
		if len(parts) >= 2 && strings.EqualFold(strings.TrimSpace(parts[0]), "MATCH") {
			if safeProxyRoute(parts[1], map[string]bool{}) { return nil }
			// Return-to-China mode intentionally sends overseas DNS upstreams
			// direct, but China-bound upstreams must still use a real proxy.
			if strings.EqualFold(strings.TrimSpace(parts[1]), "DIRECT") {
				for _, route := range rules {
					destination := strings.Split(route, ",")
					if len(destination) >= 3 &&
						strings.EqualFold(strings.TrimSpace(destination[0]), "GEOIP") &&
						strings.EqualFold(strings.TrimSpace(destination[1]), "CN") &&
						safeProxyRoute(destination[2], map[string]bool{}) {
						return nil
					}
				}
			}
			return errSmartDNSUpstreamRouteNotReady
		}
	}
	return errSmartDNSUpstreamRouteNotReady
}


 // validateSmartDNSUpstreamRouteForDeployment rejects the CI-only DIRECT exceptions
 // accepted by the service-start validator. Production deployment must never claim
 // DNS readiness when SmartDNS can bypass its configured proxy route.
 func validateSmartDNSUpstreamRouteForDeployment(data []byte) error {
  if err := validateSmartDNSUpstreamRoute(data); err != nil {
   return err
  }
  var config map[string]any
  if err := yaml.Unmarshal(data, &config); err != nil {
   return fmt.Errorf("解析 Mihomo SmartDNS 部署路由失败: %w", err)
  }
  values, _ := config["rules"].([]any)
  hasSmartDNSProcessRule := false
  firstMatchIndex := -1
  smartDNSProcessIndex := -1
  smartDNSProcessCount := 0
  familyRouteIndexes := make(map[string]int, 2)
  for index, raw := range values {
   rule, ok := raw.(string)
   if !ok { continue }
   family, _, familyOK := parseSmartDNSFamilyDoHRoute(rule)
   if familyOK {
    if _, exists := familyRouteIndexes[family]; exists {
     return fmt.Errorf("%w: duplicate SmartDNS %s DoH family route", errSmartDNSUpstreamRouteNotReady, family)
    }
    familyRouteIndexes[family] = index
   } else if isSmartDNSFamilyDoHRouteCandidate(rule) {
    return fmt.Errorf("%w: malformed SmartDNS DoH family route", errSmartDNSUpstreamRouteNotReady)
   }
   parts := strings.Split(rule, ",")
   if len(parts) >= 2 && strings.EqualFold(strings.TrimSpace(parts[0]), "MATCH") && firstMatchIndex < 0 {
    firstMatchIndex = index
   }
   if len(parts) >= 3 && strings.EqualFold(strings.TrimSpace(parts[0]), "PROCESS-NAME") &&
    strings.EqualFold(strings.TrimSpace(parts[1]), "smartdns") {
    smartDNSProcessCount++
    if smartDNSProcessIndex < 0 { smartDNSProcessIndex = index }
   }
  }
  if len(familyRouteIndexes) > 0 {
   if smartDNSProcessCount != 1 {
    return fmt.Errorf("%w: SmartDNS family routes require exactly one process-level fail-closed fallback", errSmartDNSUpstreamRouteNotReady)
   }
   if _, ok := familyRouteIndexes["ipv4"]; !ok {
    return fmt.Errorf("%w: missing SmartDNS IPv4 DoH family route", errSmartDNSUpstreamRouteNotReady)
   }
   if _, ok := familyRouteIndexes["ipv6"]; !ok {
    return fmt.Errorf("%w: missing SmartDNS IPv6 DoH family route", errSmartDNSUpstreamRouteNotReady)
   }
   for family, index := range familyRouteIndexes {
    if smartDNSProcessIndex >= 0 && index >= smartDNSProcessIndex {
     return fmt.Errorf("%w: SmartDNS %s DoH family route must precede process fallback", errSmartDNSUpstreamRouteNotReady, family)
    }
    if firstMatchIndex >= 0 && index >= firstMatchIndex {
     return fmt.Errorf("%w: SmartDNS %s DoH family route must precede terminal MATCH", errSmartDNSUpstreamRouteNotReady, family)
    }
   }
  }
  if smartDNSProcessIndex >= 0 && firstMatchIndex >= 0 && smartDNSProcessIndex > firstMatchIndex {
   return fmt.Errorf("%w: SmartDNS process route appears after terminal MATCH and is unreachable", errSmartDNSUpstreamRouteNotReady)
  }
  for _, raw := range values {
   rule, ok := raw.(string)
   if !ok { continue }
   parts := strings.Split(rule, ",")
   if len(parts) < 3 { continue }
   kind := strings.TrimSpace(parts[0])
   match := strings.TrimSpace(parts[1])
   target := strings.TrimSpace(parts[2])
   if strings.EqualFold(kind, "PROCESS-NAME") && strings.EqualFold(match, "smartdns") {
    hasSmartDNSProcessRule = true
    if strings.EqualFold(target, "DIRECT") {
     return fmt.Errorf("%w: production deployment forbids PROCESS-NAME,smartdns,DIRECT", errSmartDNSUpstreamRouteNotReady)
    }
   }
  }
  if !hasSmartDNSProcessRule {
   for i := len(values)-1; i >= 0; i-- {
    rule, ok := values[i].(string)
    if !ok { continue }
    parts := strings.Split(rule, ",")
    if len(parts) >= 2 && strings.EqualFold(strings.TrimSpace(parts[0]), "MATCH") &&
     strings.EqualFold(strings.TrimSpace(parts[1]), "DIRECT") {
     return fmt.Errorf("%w: production deployment forbids terminal MATCH,DIRECT without a SmartDNS proxy rule", errSmartDNSUpstreamRouteNotReady)
    }
   }
  }
  return nil
 }
 
// validateSmartDNSUpstreamRouteForServiceStart uses the production deployment
// policy. A CI fixture must provide an explicit proxy route just like production;
// it must not rely on PROCESS-NAME,smartdns,DIRECT.
func validateSmartDNSUpstreamRouteForServiceStart(data []byte) error {
	return validateSmartDNSUpstreamRouteForDeployment(data)
}

func validateSmartDNSUpstreamRouteBeforeServiceStart() error {
	data, err := os.ReadFile(mihomoConfigPath())
	if err != nil { return fmt.Errorf("读取 Mihomo 配置失败: %w", err) }
	return validateSmartDNSUpstreamRouteForServiceStart(data)
}

func smartDNSRuntimeEnabled() bool {
	_, err := os.Lstat(smartDNSDisabledPath)
	if err == nil { return false }
	return os.IsNotExist(err)
}

func persistSmartDNSDisabled(disabled bool) error {
	if disabled {
		if err := os.MkdirAll(filepath.Dir(smartDNSDisabledPath), 0700); err != nil { return fmt.Errorf("创建 SmartDNS 状态目录失败: %w", err) }
		return atomicWriteFile(smartDNSDisabledPath, []byte("disabled\n"), 0600)
	}
	if err := os.Remove(smartDNSDisabledPath); err != nil && !os.IsNotExist(err) { return fmt.Errorf("清除 SmartDNS 禁用标记失败: %w", err) }
	dir, err := os.Open(filepath.Dir(smartDNSDisabledPath))
	if err != nil { return err }
	defer dir.Close()
	return dir.Sync()
}

const smartDNSPreflightOutputLimit = 8 << 10
const smartDNSRestartCooldown = 30 * time.Second

var errSmartDNSRestartCooldown = errors.New("SmartDNS restart is cooling down")

type smartDNSRestartGate struct {
	mu          sync.Mutex
	lastAttempt time.Time
}

func (g *smartDNSRestartGate) TryAcquire(now time.Time, cooldown time.Duration) (bool, time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.lastAttempt.IsZero() {
		remaining := cooldown - now.Sub(g.lastAttempt)
		if remaining > 0 {
			return false, remaining
		}
	}
	g.lastAttempt = now
	return true, 0
}

var smartDNSRestartLimiter smartDNSRestartGate

func restartSmartDNSService() error {
	allowed, _ := smartDNSRestartLimiter.TryAcquire(time.Now(), smartDNSRestartCooldown)
	if !allowed {
		return errSmartDNSRestartCooldown
	}
	return exec.Command("/command/s6-svc", "-r", "/run/service/smartdns").Run()
}

type boundedDiagnosticBuffer struct {
	mu        sync.Mutex
	buffer    bytes.Buffer
	truncated bool
}

func (b *boundedDiagnosticBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	remaining := smartDNSPreflightOutputLimit - b.buffer.Len()
	if remaining > 0 {
		if len(p) > remaining {
			_, _ = b.buffer.Write(p[:remaining])
			b.truncated = true
		} else {
			_, _ = b.buffer.Write(p)
		}
	} else if len(p) > 0 {
		b.truncated = true
	}
	// Report the full write as consumed: the child process must not fail just
	// because diagnostic output is capped.
	return len(p), nil
}

func (b *boundedDiagnosticBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.String()
}

func (b *boundedDiagnosticBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}

var smartDNSConfigMu sync.Mutex

func readSmartDNSConfig() ([]byte, error) {
	smartDNSConfigMu.Lock()
	defer smartDNSConfigMu.Unlock()
	return readSmartDNSConfigForRuntimeAt(smartDNSConfigPath, readSmartDNSHostIngressAttestation)
}

// readSmartDNSConfigForRuntimeAt validates shared-mode configurations with the
// strict shared policy. Per-client configurations additionally require a fresh,
// host-owned read-only attestation plus an independent Agent interface observation
// before their 6055 binds can be read back to the Master. Reading does not provision
// listeners or weaken the contract-bound validation required by publication.
func readSmartDNSConfigForRuntimeAt(path string, readAttestation func() (smartDNSHostIngressAttestation, error)) ([]byte, error) {
	return readSmartDNSConfigForRuntimeAtWithObservation(path, readAttestation, func() (smartDNSIngressObservation, error) {
		return collectSmartDNSIngressObservation(defaultSmartDNSIngressObservationDependencies())
	})
}

// readSmartDNSConfigForRuntimeAtWithObservation returns per-client configuration
// only when the current host proof is complete and the exact ingress addresses
// are visible on active Agent interfaces. A present/readable attestation file is
// not sufficient: every host readiness claim is checked against the contract.
func readSmartDNSConfigForRuntimeAtWithObservation(
	path string,
	readAttestation func() (smartDNSHostIngressAttestation, error),
	observe func() (smartDNSIngressObservation, error),
) ([]byte, error) {
	data, err := readSmartDNSFileNoFollow(path, 8<<10)
	if err != nil {
		return nil, fmt.Errorf("读取 SmartDNS 配置失败: %w", err)
	}
	if !hasPerClientSmartDNSDirectives(data) {
		if err := validateSmartDNSConfig(data); err != nil {
			return nil, fmt.Errorf("当前 SmartDNS 配置不符合安全策略: %w", err)
		}
		return data, nil
	}
	if readAttestation == nil {
		return nil, fmt.Errorf("读取 per-client SmartDNS 配置需要有效的宿主机 ingress 证明")
	}
	attestation, err := readAttestation()
	if err != nil {
		return nil, fmt.Errorf("读取 per-client SmartDNS ingress 证明失败: %w", err)
	}
	if observe == nil {
		return nil, fmt.Errorf("读取 per-client SmartDNS 配置需要 Agent 网卡状态观察器")
	}
	observation, err := observe()
	if err != nil {
		return nil, fmt.Errorf("观察 per-client SmartDNS ingress 网卡状态失败: %w", err)
	}
	if err := validateSmartDNSPerClientRuntimeConfig(data, attestation, observation); err != nil {
		return nil, fmt.Errorf("当前 per-client SmartDNS 配置缺少完整 ingress 证明: %w", err)
	}
	return data, nil
}

// smartDNSPerClientContractFromAttestation derives the internal validation
// contract only after the complete host-owned proof (including every readiness
// field, freshness, address and exact CIDR set) has passed validation. The
// contract Ready bit is never accepted as an attestation on its own.
func smartDNSPerClientContractFromAttestation(attestation smartDNSHostIngressAttestation) (smartDNSPerClientIngressContract, error) {
	contract := smartDNSPerClientIngressContract{
		Version: smartDNSPerClientIngressContractVersion,
		Ready: true,
		IPv4Address: attestation.IPv4Address,
		IPv6Address: attestation.IPv6Address,
		ClientCIDRs: append([]string(nil), attestation.ClientCIDRs...),
	}
	if err := validateSmartDNSHostIngressContract(contract, attestation); err != nil {
		return smartDNSPerClientIngressContract{}, err
	}
	return contract, nil
}

// validateSmartDNSPerClientRuntimeConfig joins the host controller's fresh
// physical/firewall proof with the Agent's independently observed interface
// state before any per-client config is reported or probed as usable.
func validateSmartDNSPerClientRuntimeConfig(
	data []byte,
	attestation smartDNSHostIngressAttestation,
	observation smartDNSIngressObservation,
) error {
	if !hasPerClientSmartDNSDirectives(data) {
		return fmt.Errorf("configuration does not contain per-client SmartDNS directives")
	}
	contract, err := smartDNSPerClientContractFromAttestation(attestation)
	if err != nil {
		return fmt.Errorf("fresh local host ingress proof is incomplete: %w", err)
	}
	if err := validateSmartDNSHostIngressObservation(attestation, observation); err != nil {
		return fmt.Errorf("attested ingress address is not present on an active Agent interface: %w", err)
	}
	if err := validateSmartDNSConfigWithIngress(data, contract); err != nil {
		return fmt.Errorf("per-client SmartDNS config does not match the verified ingress contract: %w", err)
	}
	return nil
}

// readSmartDNSConfigAt opens the file without following symlinks, then validates
// the opened descriptor rather than trusting a path-level Lstat that can race
// with replacement of the file.
func readSmartDNSConfigAt(path string) ([]byte, error) {
	data, err := readSmartDNSFileNoFollow(path, 8<<10)
	if err != nil {
		return nil, fmt.Errorf("读取 SmartDNS 配置失败: %w", err)
	}
	if err := validateSmartDNSConfig(data); err != nil {
		return nil, fmt.Errorf("当前 SmartDNS 配置不符合安全策略: %w", err)
	}
	return data, nil
}

// readSmartDNSFileNoFollow reads a bounded regular file without following a
// symlink. It is also used for rollback snapshots, which must preserve bytes
// even when an older configuration no longer passes the current policy.
func readSmartDNSFileNoFollow(path string, maxBytes int64) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("SmartDNS 配置路径不是普通文件")
	}
	if info.Size() <= 0 || info.Size() > maxBytes {
		return nil, fmt.Errorf("SmartDNS 配置文件为空或超过 %d 字节", maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("SmartDNS 配置文件为空或超过 %d 字节", maxBytes)
	}
	return data, nil
}

// Indirect directory sync so failure handling can be exercised deterministically.
var smartDNSDirectorySync = syncSmartDNSDirectory

var smartDNSDirectiveAllowlist = map[string]bool{
	"bind": true, "bind-tcp": true,
	"server": true, "proxy-server": true, "nameserver": true, "server-tcp": true, "server-tls": true,
	"server-https": true, "server-quic": true,
	"cache-size": true, "cache-persist": true, "cache-file": true, "cache-checkpoint-time": true, "prefetch-domain": true, "serve-expired": true,
	"log-level": true, "log-console": true, "log-syslog": true,
	"dualstack-ip-selection": true, "dualstack-ip-selection-threshold": true, "dualstack-ip-allow-force-AAAA": true, "rr-ttl": true, "rr-ttl-min": true,
	"rr-ttl-max": true, "force-AAAA-SOA": true, "force-qtype-SOA": true,
	"speed-check-mode": true, "response-mode": true,
}

var smartDNSControlChars = regexp.MustCompile("[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f\\x7f]")

func validateSmartDNSUpstreamEndpoint(directive, endpoint string, options []string) error {
	var host string
	switch directive {
	case "server-tls", "server-quic":
		var port string
		var err error
		host, port, err = net.SplitHostPort(endpoint)
		if err != nil || net.ParseIP(strings.Trim(host, "[]")) == nil {
			return fmt.Errorf("加密上游必须使用字面 IP:端口格式")
		}
		if err := validateSmartDNSPort(port); err != nil {
			return err
		}
	case "server-https":
		u, err := url.Parse(endpoint)
		if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil ||
			u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("DoH 上游必须使用不含凭据、查询参数或片段的 https://host/path 格式")
		}
		host = strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		if net.ParseIP(strings.Trim(host, "[]")) == nil && !validSmartDNSTLSName(host) {
			return fmt.Errorf("DoH 上游主机名无效")
		}
		if port := u.Port(); port != "" {
			if err := validateSmartDNSPort(port); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("不支持的加密上游类型")
	}
	if directive != "server-https" && net.ParseIP(strings.Trim(host, "[]")) == nil {
		return fmt.Errorf("DoT/DoQ 上游地址必须使用字面 IP")
	}
	hostName, verifyName := "", ""
	hostNameCount, verifyNameCount, hostIPCount := 0, 0, 0
	for i := 0; i < len(options); i++ {
		switch options[i] {
		case "-host-ip":
			hostIPCount++
			if i+1 >= len(options) || net.ParseIP(strings.Trim(options[i+1], "[]")) == nil {
				return fmt.Errorf("-host-ip 必须是有效的字面 IP 地址")
			}
		case "-no-check-certificate", "-k":
			return fmt.Errorf("禁止关闭上游 TLS 证书校验（%s）", options[i])
		case "-host-name":
			hostNameCount++
			if i+1 >= len(options) || !validSmartDNSTLSName(options[i+1]) {
				return fmt.Errorf("-host-name 必须是有效 DNS 主机名，不能缺失或被解析为其他选项")
			}
			hostName = strings.TrimSuffix(strings.ToLower(options[i+1]), ".")
		case "-tls-host-verify":
			verifyNameCount++
			if i+1 >= len(options) || !validSmartDNSTLSName(options[i+1]) {
				return fmt.Errorf("-tls-host-verify 必须是有效证书主机名，不能缺失或被解析为其他选项")
			}
			verifyName = strings.TrimSuffix(strings.ToLower(options[i+1]), ".")
		}
	}
	if hostNameCount != 1 {
		return fmt.Errorf("加密上游必须且只能配置一次 -host-name")
	}
	if verifyNameCount != 1 {
		return fmt.Errorf("加密上游必须且只能配置一次 -tls-host-verify 以验证证书主机名")
	}
	if hostName != verifyName {
		return fmt.Errorf("-host-name 与 -tls-host-verify 必须匹配，防止 TLS SNI 与证书校验名称不一致")
	}
	if hostIPCount > 1 {
		return fmt.Errorf("-host-ip 只能配置一次")
	}
	if directive == "server-https" && net.ParseIP(strings.Trim(host, "[]")) == nil && hostName != host {
		return fmt.Errorf("域名 DoH 的 -host-name 与 -tls-host-verify 必须同时匹配 URL 主机名")
	}
	return nil
}

func validateSmartDNSPort(value string) error {
	port, err := strconv.Atoi(value)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("加密 DNS 上游端口必须是 1-65535 的数字")
	}
	return nil
}

var smartDNSTLSNamePattern = regexp.MustCompile("(?i)^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\\.?$")

func validSmartDNSTLSName(value string) bool {
	return len(value) <= 253 && smartDNSTLSNamePattern.MatchString(value)
}



// validateSmartDNSConfig accepts only resolver-related directives. It deliberately
// rejects include/plugin/exec-style directives so a remote config cannot load
// arbitrary files or start unrelated processes inside the Agent container.
func validateSmartDNSConfig(data []byte) error {
	if len(data) == 0 || len(data) > 8<<10 {
		return fmt.Errorf("SmartDNS 配置不能为空且不得超过 8 KiB")
	}
	if smartDNSControlChars.Match(data) {
		return fmt.Errorf("SmartDNS 配置包含非法控制字符")
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	usable := 0
	bindUDP, bindTCP := false, false
	ipv6BindUDP, ipv6BindTCP := false, false
	domesticBindUDP, domesticBindTCP := false, false
	encryptedUpstream := false
	hostnameDoH := false
	hostnameDoHNeedsBootstrap := false
	bootstrapResolver := false
	bootstrapProxy := false
	bootstrapCloudflareMapping := false
	bootstrapGoogleMapping := false
	domesticDoHUpstreams := 0
	for lineNo, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return fmt.Errorf("第 %d 行配置格式无效", lineNo+1)
		}
		directive := fields[0]
		if directive == "cache-persist" && (len(fields) != 2 || fields[1] != "yes") {
			return fmt.Errorf("第 %d 行 cache-persist 仅允许 yes", lineNo+1)
		}
		if directive == "cache-file" && (len(fields) != 2 || fields[1] != "/data/smartdns.cache") {
			return fmt.Errorf("第 %d 行 cache-file 仅允许 /data/smartdns.cache", lineNo+1)
		}
		if directive == "cache-checkpoint-time" && (len(fields) != 2 || fields[1] != "3600") {
			return fmt.Errorf("第 %d 行 cache-checkpoint-time 仅允许 3600 秒", lineNo+1)
		}
		if directive == "dualstack-ip-selection" && (len(fields) != 2 || fields[1] != "no") {
			return fmt.Errorf("第 %d 行 dualstack-ip-selection 仅允许 no，避免按 Agent 主机 IPv6 可达性过滤客户端 AAAA", lineNo+1)
		}
		if directive == "dualstack-ip-selection-threshold" && (len(fields) != 2 || fields[1] != "10") {
			return fmt.Errorf("第 %d 行 dualstack-ip-selection-threshold 仅允许 10", lineNo+1)
		}
		if directive == "dualstack-ip-allow-force-AAAA" && (len(fields) != 2 || fields[1] != "yes") {
			return fmt.Errorf("第 %d 行 dualstack-ip-allow-force-AAAA 仅允许 yes", lineNo+1)
		}
		if !smartDNSDirectiveAllowlist[directive] {
			return fmt.Errorf("第 %d 行不允许配置指令 %q", lineNo+1, directive)
		}
		if strings.Contains(line, "$") || strings.ContainsRune(line, rune(96)) {
			return fmt.Errorf("第 %d 行包含不允许的特殊内容", lineNo+1)
		}
		if directive == "bind" || directive == "bind-tcp" {
			validPrimary := len(fields) == 2 && fields[1] == "127.0.0.1:6053"
			validIPv6Loopback := len(fields) == 2 && fields[1] == "[::1]:6053"
			validDomestic := len(fields) == 4 && fields[1] == "127.0.0.1:6054" && fields[2] == "-group" && fields[3] == "china-dot"
			if !validPrimary && !validIPv6Loopback && !validDomestic {
				return fmt.Errorf("第 %d 行监听地址仅允许 IPv4/IPv6 loopback 6053 或绑定 china-dot 组的 IPv4 loopback 6054", lineNo+1)
			}
			if directive == "bind" {
				if validPrimary { bindUDP = true } else if validIPv6Loopback { ipv6BindUDP = true } else { domesticBindUDP = true }
			} else {
				if validPrimary { bindTCP = true } else if validIPv6Loopback { ipv6BindTCP = true } else { domesticBindTCP = true }
			}
		}
		if directive == "proxy-server" {
			if len(fields) != 4 || fields[1] != "socks5://127.0.0.1:7891" || fields[2] != "-name" || fields[3] != "mihomo-bootstrap" || bootstrapProxy {
				return fmt.Errorf("第 %d 行仅允许配置本地 Mihomo SOCKS bootstrap 代理", lineNo+1)
			}
			bootstrapProxy = true
		}
		if directive == "server" {
			// The bootstrap resolver must use the local Mihomo SOCKS listener.
			// Raw port-53 packets would be captured by TUN dns-hijack and recurse.
			if len(fields) != 7 || fields[1] != "223.5.5.5" || fields[2] != "-group" || fields[3] != "bootstrap-dns" || fields[4] != "-exclude-default-group" || fields[5] != "-proxy" || fields[6] != "mihomo-bootstrap" || bootstrapResolver {
				return fmt.Errorf("第 %d 行仅允许配置经 Mihomo SOCKS 代理的 223.5.5.5 bootstrap-dns 上游", lineNo+1)
			}
			bootstrapResolver = true
		}
		if directive == "nameserver" {
			if len(fields) != 2 {
				return fmt.Errorf("第 %d 行 nameserver 仅允许精确的 DoH bootstrap 域名映射", lineNo+1)
			}
			switch fields[1] {
			case "/cloudflare-dns.com/bootstrap-dns":
				if bootstrapCloudflareMapping { return fmt.Errorf("第 %d 行 Cloudflare bootstrap 映射重复", lineNo+1) }
				bootstrapCloudflareMapping = true
			case "/dns.google/bootstrap-dns":
				if bootstrapGoogleMapping { return fmt.Errorf("第 %d 行 Google bootstrap 映射重复", lineNo+1) }
				bootstrapGoogleMapping = true
			default:
				return fmt.Errorf("第 %d 行不允许额外的 SmartDNS nameserver 映射", lineNo+1)
			}
		}
		if directive == "server-tcp" {
			return fmt.Errorf("第 %d 行必须使用 hostname DoH/HTTPS/443 上游，禁止明文 DNS、DoT 和 DoQ", lineNo+1)
		}
		if directive == "server-tls" {
			return fmt.Errorf("第 %d 行不再允许 DoT/853 上游，必须使用 hostname DoH/443", lineNo+1)
		}
		if directive == "server-quic" {
			return fmt.Errorf("第 %d 行不再允许 DoQ/853 上游，必须使用 hostname DoH/443", lineNo+1)
		}
		if directive == "server-https" {
			if len(fields) < 3 {
				return fmt.Errorf("第 %d 行加密上游缺少地址或 TLS 主机名", lineNo+1)
			}
			if endpointErr := validateSmartDNSUpstreamEndpoint(directive, fields[1], fields[2:]); endpointErr != nil {
				return fmt.Errorf("第 %d 行加密上游无效: %w", lineNo+1, endpointErr)
			}
			if directive == "server-https" {
				if u, err := url.Parse(fields[1]); err == nil && net.ParseIP(u.Hostname()) == nil {
					hostnameDoH = true
					if !strings.Contains(" "+strings.Join(fields[2:], " ")+" ", " -host-ip ") {
						hostnameDoHNeedsBootstrap = true
					}
				}
			}
			encryptedUpstream = true
			if (directive == "server-tls" || directive == "server-quic") && strings.Contains(" "+strings.Join(fields[2:], " ")+" ", " -group china-dot ") {
				return fmt.Errorf("第 %d 行 china-dot 已停用 DoT/853，必须使用固定白名单 hostname DoH/443", lineNo+1)
			}
			if directive == "server-https" && strings.Contains(" "+strings.Join(fields[2:], " ")+" ", " -group china-dot ") {
				endpoint, parseErr := url.Parse(fields[1])
				hostIP, hostName, verifyName := "", "", ""
				for i := 2; i+1 < len(fields); i++ {
					switch fields[i] {
					case "-host-ip": hostIP = fields[i+1]
					case "-host-name": hostName = fields[i+1]
					case "-tls-host-verify": verifyName = fields[i+1]
					}
				}
				allowed := map[string]string{
					"https://dns.alidns.com/dns-query|223.5.5.5": "dns.alidns.com",
					"https://dns.alidns.com/dns-query|223.6.6.6": "dns.alidns.com",
					"https://dns.alidns.com/dns-query|2400:3200::1": "dns.alidns.com",
					"https://dns.alidns.com/dns-query|2400:3200:baba::1": "dns.alidns.com",
					"https://doh.pub/dns-query|1.12.12.12": "doh.pub",
					"https://doh.pub/dns-query|120.53.53.53": "doh.pub",
				}
				if parseErr != nil || endpoint.Scheme != "https" || endpoint.Hostname() != hostName || allowed[fields[1]+"|"+hostIP] != hostName || hostName != verifyName || !strings.Contains(" "+strings.Join(fields[2:], " ")+" ", " -exclude-default-group ") || strings.Contains(" "+strings.Join(fields[2:], " ")+" ", " -proxy ") {
					return fmt.Errorf("第 %d 行 china-dot 上游不在阿里云/腾讯 hostname DoH/443 固定白名单中", lineNo+1)
				}
				domesticDoHUpstreams++
			}
		}
		if strings.HasPrefix(directive, "server") && len(fields) < 2 {
			return fmt.Errorf("第 %d 行上游 DNS 地址不能为空", lineNo+1)
		}
		usable++
	}
	if usable == 0 {
		return fmt.Errorf("SmartDNS 配置没有有效指令")
	}
	if !bindUDP || !bindTCP {
		return fmt.Errorf("必须同时配置 bind 127.0.0.1:6053 和 bind-tcp 127.0.0.1:6053")
	}
	if ipv6BindUDP != ipv6BindTCP {
		return fmt.Errorf("IPv6 loopback 监听必须同时配置 bind 和 bind-tcp [::1]:6053")
	}
	if !encryptedUpstream {
		return fmt.Errorf("SmartDNS 至少需要一个 hostname DoH/HTTPS/443 上游")
	}
	if hostnameDoHNeedsBootstrap && (!bootstrapResolver || !bootstrapProxy || !bootstrapCloudflareMapping || !bootstrapGoogleMapping) {
		return fmt.Errorf("域名形式的 DoH 上游必须配置隔离的 223.5.5.5 bootstrap-dns 及 Cloudflare/Google nameserver 映射")
	}
	if (bootstrapResolver || bootstrapProxy || bootstrapCloudflareMapping || bootstrapGoogleMapping) && !hostnameDoH {
		return fmt.Errorf("DoH bootstrap nameserver 映射不能脱离域名形式的 DoH 上游")
	}
	if domesticBindUDP != domesticBindTCP {
		return fmt.Errorf("国内 DoH 监听必须同时配置 UDP/TCP 127.0.0.1:6054")
	}
	if domesticBindUDP && domesticDoHUpstreams == 0 {
		return fmt.Errorf("启用 127.0.0.1:6054 时必须配置固定白名单 china-dot DoH 上游")
	}
	return nil
}

func smartDNSBinaryInfoAvailable(info os.FileInfo) bool {
	return info != nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0
}

func smartDNSBinaryAvailable() bool {
	info, err := os.Stat("/usr/sbin/smartdns")
	return err == nil && smartDNSBinaryInfoAvailable(info)
}

// appendSmartDNSStatusError preserves the first actionable diagnostic while
// allowing status collection to report independent failures when no earlier
// failure has already been recorded.
func appendSmartDNSStatusError(status map[string]any, message string) {
	if strings.TrimSpace(message) == "" {
		return
	}
	previous, _ := status["smartdns_last_error"].(string)
	if strings.TrimSpace(previous) == "" {
		status["smartdns_last_error"] = message
	}
}

type smartDNSStatusDependencies struct {
	enabled    func() bool
	binaryInfo func() (os.FileInfo, error)
	readConfig func(string) ([]byte, error)
	version    func() ([]byte, error)
	process    func() ([]byte, error)
	probe      func() bool
	probeWithError func() error
	restart    func() error
	waitHealthy func(time.Duration) bool
	waitHealthyWithError func(time.Duration) error
	ingressAttestation func() (smartDNSHostIngressAttestation, error)
	ingressObservation func() (smartDNSIngressObservation, error)
	ingressSocketBound func(string) (bool, error)
	perClientProbe func([]byte, smartDNSHostIngressAttestation) bool
	perClientDoHHealthSnapshot func([]byte) []smartDNSPerClientDoHHealth
	sharedDoHHealthSnapshot func(string) smartDNSSharedDoHSnapshot
	waitPerClientHealthy func([]byte, smartDNSHostIngressAttestation, time.Duration) bool
	waitPerClientHealthyWithError func([]byte, smartDNSHostIngressAttestation, time.Duration) error
}

func defaultSmartDNSStatusDependencies() smartDNSStatusDependencies {
	return smartDNSStatusDependencies{
		enabled: smartDNSRuntimeEnabled,
		binaryInfo: func() (os.FileInfo, error) { return os.Stat("/usr/sbin/smartdns") },
		readConfig: os.ReadFile,
		version: func() ([]byte, error) {
			return exec.Command("/usr/sbin/smartdns", "-v").CombinedOutput()
		},
		process: func() ([]byte, error) {
			return exec.Command("pidof", "smartdns").CombinedOutput()
		},
		probe: probeSmartDNSDNS,
		probeWithError: probeSmartDNSDNSWithError,
		restart: restartSmartDNSService,
		waitHealthy: waitForSmartDNSHealthy,
		waitHealthyWithError: waitForSmartDNSHealthyWithError,
		ingressAttestation: readSmartDNSHostIngressAttestation,
		ingressObservation: func() (smartDNSIngressObservation, error) { return collectSmartDNSIngressObservation(defaultSmartDNSIngressObservationDependencies()) },
		ingressSocketBound: smartDNSIngressAddressSocketsBound,
		perClientProbe: nil,
		perClientDoHHealthSnapshot: smartDNSPerClientDoHHealthSnapshot,
		sharedDoHHealthSnapshot: smartDNSSharedDoHHealthSnapshot,
		waitPerClientHealthy: waitForSmartDNSPerClientHealthy,
		waitPerClientHealthyWithError: waitForSmartDNSPerClientHealthyWithError,
	}
}

func collectSmartDNSStatus(status map[string]any) {
	collectSmartDNSStatusWithDependencies(status, defaultSmartDNSStatusDependencies())
}

// collectSmartDNSStatusWithDependencies keeps host interactions injectable so
// every status and failure path can be tested without a live SmartDNS daemon.
func collectSmartDNSStatusWithDependencies(status map[string]any, deps smartDNSStatusDependencies) {
	var hostIngressAttestation smartDNSHostIngressAttestation
	hostIngressAttestationAvailable := false
	// Never infer host firewall or source-IP preservation from the Agent
	// namespace alone. Only a fresh, root-owned host-controller attestation can
	// populate those fields; socket inspection independently confirms SmartDNS.
	status["dns_ingress_contract_version"] = 0
	status["dns_ingress_ready"] = false
	status["dns_ingress_reason"] = "host_ingress_attestation_unavailable"
	status["dns_ingress_source_ip_preserved"] = false
	status["dns_ingress_firewall_ready"] = false
	status["dns_ingress_firewall_persistent"] = false
	status["dns_ingress_udp_ready"] = false
	status["dns_ingress_tcp_ready"] = false
	status["dns_ingress_smartdns_listener_ready"] = false
	status["dns_ingress_ipv4_ready"] = false
	status["dns_ingress_ipv6_ready"] = false
	status["dns_ingress_smartdns_ipv4_bound"] = false
	status["dns_ingress_smartdns_ipv6_bound"] = false
	status["dns_ingress_interface"] = ""
	status["dns_ingress_ipv4_address"] = ""
	status["dns_ingress_ipv6_address"] = ""
	status["dns_ingress_smartdns_ipv4_bind_address"] = ""
	status["dns_ingress_smartdns_ipv6_bind_address"] = ""
	status["dns_ingress_client_cidrs"] = []string{}
	status["dns_ingress_observation_supported"] = true
	status["dns_ingress_observation_error"] = ""
	status["dns_ingress_observed_interfaces"] = []string{}
	status["dns_ingress_observed_ipv4_addresses"] = []string{}
	status["dns_ingress_observed_ipv6_addresses"] = []string{}
	status["dns_ingress_observed_udp_6055"] = false
	status["dns_ingress_observed_tcp_6055"] = false
	observationFn := deps.ingressObservation
	if observationFn == nil { observationFn = func() (smartDNSIngressObservation, error) { return collectSmartDNSIngressObservation(defaultSmartDNSIngressObservationDependencies()) } }
	observation, observationErr := observationFn()
	if observationErr != nil {
		status["dns_ingress_observation_error"] = safeSmartDNSDiagnostic(observationErr.Error())
	} else {
		status["dns_ingress_observed_interfaces"] = observation.Interfaces
		status["dns_ingress_observed_ipv4_addresses"] = observation.IPv4
		status["dns_ingress_observed_ipv6_addresses"] = observation.IPv6
		status["dns_ingress_observed_udp_6055"] = observation.UDP
		status["dns_ingress_observed_tcp_6055"] = observation.TCP
	}
	if deps.ingressAttestation != nil {
		attestation, attestationErr := deps.ingressAttestation()
		if attestationErr != nil {
			status["dns_ingress_reason"] = safeSmartDNSDiagnostic(attestationErr.Error())
		} else {
			hostIngressAttestation = attestation
			hostIngressAttestationAvailable = true
			status["dns_ingress_contract_version"] = attestation.Version
			status["dns_ingress_interface"] = attestation.Interface
			status["dns_ingress_ipv4_address"] = attestation.IPv4Address
			status["dns_ingress_ipv6_address"] = attestation.IPv6Address
			status["dns_ingress_client_cidrs"] = attestation.ClientCIDRs
			status["dns_ingress_source_ip_preserved"] = attestation.SourceIPPreserved
			status["dns_ingress_firewall_ready"] = attestation.FirewallReady
			status["dns_ingress_firewall_persistent"] = attestation.FirewallPersistent
			status["dns_ingress_udp_ready"] = attestation.UDPReady
			status["dns_ingress_tcp_ready"] = attestation.TCPReady
			ipv4Observed := attestation.IPv4Address == "" || observation.AddressInterfaces[attestation.IPv4Address] != ""
			ipv6Observed := attestation.IPv6Address == "" || observation.AddressInterfaces[attestation.IPv6Address] != ""
			interfaceObserved := observationErr == nil && ipv4Observed && ipv6Observed
			ipv4Bound, ipv6Bound := false, false
			socketBound := deps.ingressSocketBound
			if socketBound == nil { socketBound = smartDNSIngressAddressSocketsBound }
			if attestation.IPv4Address != "" { ipv4Bound, _ = socketBound(attestation.IPv4Address) }
			if attestation.IPv6Address != "" { ipv6Bound, _ = socketBound(attestation.IPv6Address) }
			status["dns_ingress_ipv4_ready"] = attestation.IPv4Address == "" || (interfaceObserved && ipv4Observed)
			status["dns_ingress_ipv6_ready"] = attestation.IPv6Address == "" || (interfaceObserved && ipv6Observed)
			status["dns_ingress_smartdns_ipv4_bound"] = ipv4Bound
			status["dns_ingress_smartdns_ipv6_bound"] = ipv6Bound
			if ipv4Bound { status["dns_ingress_smartdns_ipv4_bind_address"] = attestation.IPv4Address }
			if ipv6Bound { status["dns_ingress_smartdns_ipv6_bind_address"] = attestation.IPv6Address }
			listenerReady := (attestation.IPv4Address == "" || ipv4Bound) && (attestation.IPv6Address == "" || ipv6Bound)
			status["dns_ingress_smartdns_listener_ready"] = listenerReady
			runtimeReady := attestation.SourceIPPreserved && attestation.FirewallReady && attestation.FirewallPersistent &&
				attestation.UDPReady && attestation.TCPReady && interfaceObserved &&
				(attestation.IPv4Address == "" || ipv4Observed) && (attestation.IPv6Address == "" || ipv6Observed) && listenerReady
			status["dns_ingress_ready"] = runtimeReady
			if runtimeReady { status["dns_ingress_reason"] = "" } else { status["dns_ingress_reason"] = "host_or_smartdns_ingress_not_ready" }
		}
	} else {
		status["dns_ingress_reason"] = "host_ingress_attestation_reader_unavailable"
	}

	status["smartdns_image_included"] = smartDNSFeatureSupported()
	status["smartdns_available"] = false
	status["smartdns_control_supported"] = false
	status["smartdns_domestic_listener"] = false
	status["smartdns_enabled"] = false
	status["smartdns_running"] = false
	status["smartdns_dns_healthy"] = false
	status["smartdns_version"] = ""
	status["smartdns_config_sha256"] = ""
	status["smartdns_last_error"] = ""

	if !smartDNSFeatureSupported() {
		appendSmartDNSStatusError(status, "当前 Agent 镜像不包含 SmartDNS，控制功能不可用")
		return
	}
	info, statErr := deps.binaryInfo()
	if statErr != nil || !smartDNSBinaryInfoAvailable(info) {
		appendSmartDNSStatusError(status, "SmartDNS 二进制不存在、不可执行或文件类型无效")
		return
	}
	status["smartdns_available"] = true
	status["smartdns_control_supported"] = true
	enabled := true
	if deps.enabled != nil { enabled = deps.enabled() }
	status["smartdns_enabled"] = enabled

	configHealthy := false
	perClientConfig := false
	var smartDNSConfigData []byte
	if data, err := deps.readConfig(smartDNSConfigPath); err == nil {
		smartDNSConfigData = data
		// Keep the telemetry hash identical to the exact-byte WebSocket sync hash.
		sum := sha256.Sum256(data)
		status["smartdns_config_sha256"] = hex.EncodeToString(sum[:])
		domesticListener := smartDNSConfigHasDomesticListener(data)
		status["smartdns_domestic_listener"] = domesticListener
		// The domestic policy listener is optional for legacy nodes. Report its
		// capability separately; do not mark a previously healthy 6053-only
		// SmartDNS deployment unhealthy or change its existing DNS behavior.
		configErr := validateSmartDNSConfig(data)
		if configErr != nil && hasPerClientSmartDNSDirectives(data) && hostIngressAttestationAvailable {
			if observationErr != nil {
				configErr = fmt.Errorf("Agent ingress observation is unavailable: %w", observationErr)
			} else {
				configErr = validateSmartDNSPerClientRuntimeConfig(data, hostIngressAttestation, observation)
			}
			perClientConfig = configErr == nil
		}
		if configErr != nil {
			message := "SmartDNS 配置未通过加密上游策略校验: "
			if hasPerClientSmartDNSDirectives(data) && hostIngressAttestationAvailable {
				message = "SmartDNS 配置未通过当前运行模式校验: "
			}
			appendSmartDNSStatusError(status, message+safeSmartDNSDiagnostic(configErr.Error()))
		} else {
			configHealthy = true
		}
	} else {
		appendSmartDNSStatusError(status, "读取 SmartDNS 配置失败: "+safeSmartDNSDiagnostic(err.Error()))
	}

	if output, err := deps.version(); err == nil {
		version := strings.TrimSpace(string(output))
		if version == "" {
			appendSmartDNSStatusError(status, "SmartDNS 版本命令返回空结果")
		} else {
			if len(version) > 128 {
				version = version[:128]
			}
			status["smartdns_version"] = version
		}
	} else {
		appendSmartDNSStatusError(status, "读取 SmartDNS 版本失败: "+safeSmartDNSDiagnostic(strings.TrimSpace(string(output)+" "+err.Error())))
	}

	processOutput, processErr := deps.process()
	processHealthy := processErr == nil && len(bytes.TrimSpace(processOutput)) > 0
	if processHealthy {
		status["smartdns_running"] = true
	}
	// A running process with an unreadable or policy-invalid configuration is
	// not a usable resolver. Do not restart it into the same invalid config.
	if !configHealthy {
		return
	}
	// An explicit disable is durable across container restarts. Do not let
	// periodic health collection auto-start a service the operator disabled.
	if !enabled {
		if processHealthy {
			appendSmartDNSStatusError(status, "SmartDNS 已禁用，但检测到进程仍在运行")
		}
		return
	}
	dnsHealthy := false
	var perClientDoHHealth []smartDNSPerClientDoHHealth
	var sharedDoHSnapshot smartDNSSharedDoHSnapshot
	if processHealthy {
		if perClientConfig {
			snapshot := deps.perClientDoHHealthSnapshot
			if snapshot == nil { snapshot = smartDNSPerClientDoHHealthSnapshot }
			perClientDoHHealth = snapshot(smartDNSConfigData)
			// Historical *_dot_* status keys are retained for Agent/Master wire compatibility; results are DoH/443 probes.
			status["smartdns_per_client_dot_health"] = perClientDoHHealth
			status["smartdns_per_client_dot_degraded"] = smartDNSPerClientDoHHealthDegraded(perClientDoHHealth)
			perClientProbe := deps.perClientProbe
			if perClientProbe != nil {
				dnsHealthy = perClientProbe(smartDNSConfigData, hostIngressAttestation)
			} else {
				dnsHealthy = smartDNSPerClientRuntimeHealthyWithDoHHealth(smartDNSConfigData, hostIngressAttestation, perClientDoHHealth)
			}
		} else {
			snapshot := deps.sharedDoHHealthSnapshot
			if snapshot == nil { snapshot = smartDNSSharedDoHHealthSnapshot }
			sharedDoHSnapshot = snapshot(smartDNSConfigPath)
			if sharedDoHSnapshot.Pending {
				status["smartdns_shared_dot_probe_pending"] = true
			}
			if sharedDoHSnapshot.Available {
				// Historical *_dot_* status keys are retained for Agent/Master wire compatibility; results are DoH/443 probes.
				status["smartdns_shared_dot_health"] = sharedDoHSnapshot.Upstreams
				status["smartdns_shared_dot_group_health"] = sharedDoHSnapshot.Groups
				status["smartdns_shared_dot_family_health"] = sharedDoHSnapshot.Families
				status["smartdns_shared_dot_ready"] = sharedDoHSnapshot.ready()
				status["smartdns_shared_dot_degraded"] = sharedDoHSnapshot.degraded()
			}
			if sharedDoHSnapshot.Error != "" {
				status["smartdns_shared_dot_diagnostic_error"] = sharedDoHSnapshot.Error
			}
			if deps.probeWithError != nil {
				if probeErr := deps.probeWithError(); probeErr == nil {
					dnsHealthy = true
				} else {
					appendSmartDNSStatusError(status, safeSmartDNSDiagnostic(probeErr.Error()))
				}
			} else if deps.probe != nil {
				dnsHealthy = deps.probe()
			}
		}
	}
	if dnsHealthy {
		status["smartdns_dns_healthy"] = true
		if sharedDoHSnapshot.degraded() {
			status["smartdns_dns_degraded"] = true
			appendSmartDNSStatusError(status, "SmartDNS 本地 DNS 可用，但存在 DoH 上游端点故障；保留健康地址族并等待故障路径恢复")
		}
		return
	}
	// An upstream TLS/DNS failure is not a SmartDNS daemon failure. Keep the
	// supervised process in place and let the next fresh per-family probe
	// observe recovery; restarting the shared daemon would interrupt healthy
	// sibling families and clients without repairing an upstream outage.
	if perClientConfig && len(perClientDoHHealth) > 0 {
		status["smartdns_dns_degraded"] = true
		var diagnostics []string
		for _, item := range perClientDoHHealth {
			if item.Healthy { continue }
			diagnostics = append(diagnostics, safeSmartDNSDiagnostic(fmt.Sprintf("target=%s listener=%s protocol=%s record_type=%s family=%s group=%s: %s", item.Endpoint, item.Listener, item.Protocol, item.RecordType, item.Family, item.ClientGroup, item.Error)))
		}
		if len(diagnostics) == 0 {
			appendSmartDNSStatusError(status, "per-client DoH health is degraded without endpoint details")
		} else {
			appendSmartDNSStatusError(status, strings.Join(diagnostics, "; "))
		}
		return
	}
	if sharedDoHSnapshot.degraded() || sharedDoHSnapshot.Pending {
		status["smartdns_dns_degraded"] = true
		appendSmartDNSStatusError(status, "SmartDNS 进程仍在运行，但 DoH 上游检测失败或正在刷新；不重启整个 DNS 服务，等待独立探测结果")
		return
	}

	// s6 supervises SmartDNS when it exits, but a live yet unresponsive
	// resolver is not automatically restarted. Ask s6 to restart it once,
	// then require a real UDP+TCP DNS probe before reporting it healthy.
	if deps.restart == nil || (perClientConfig && deps.waitPerClientHealthy == nil && deps.waitPerClientHealthyWithError == nil) || (!perClientConfig && deps.waitHealthy == nil && deps.waitHealthyWithError == nil) {
		if !processHealthy {
			appendSmartDNSStatusError(status, "SmartDNS 进程未运行或进程检测失败")
		} else {
			appendSmartDNSStatusError(status, "SmartDNS A/AAAA UDP/TCP DNS 查询探测失败")
		}
		return
	}
	if err := deps.restart(); err != nil {
		if errors.Is(err, errSmartDNSRestartCooldown) {
			appendSmartDNSStatusError(status, "SmartDNS 仍未通过 DNS 健康检查；重启处于 30 秒冷却期，主控应继续使用备用 DNS")
			return
		}
		appendSmartDNSStatusError(status, "SmartDNS 异常，s6 重启失败: "+safeSmartDNSDiagnostic(err.Error()))
		return
	}
	var healthErr error
	if perClientConfig {
		if deps.waitPerClientHealthyWithError != nil {
			healthErr = deps.waitPerClientHealthyWithError(smartDNSConfigData, hostIngressAttestation, 5*time.Second)
		} else {
			waitPerClient := deps.waitPerClientHealthy
			if waitPerClient == nil { waitPerClient = waitForSmartDNSPerClientHealthy }
			if !waitPerClient(smartDNSConfigData, hostIngressAttestation, 5*time.Second) {
				healthErr = fmt.Errorf("per-client SmartDNS health check failed without a detailed diagnostic")
			}
		}
	} else if deps.waitHealthyWithError != nil {
		healthErr = deps.waitHealthyWithError(5*time.Second)
	} else if !deps.waitHealthy(5*time.Second) {
		healthErr = fmt.Errorf("SmartDNS health check failed without a detailed diagnostic")
	}
	if healthErr == nil {
		status["smartdns_running"] = true
		status["smartdns_dns_healthy"] = true
		status["smartdns_recovery"] = "restarted"
		return
	}
	appendSmartDNSStatusError(status, "SmartDNS 已尝试由 s6 重启，但健康检查失败: "+safeSmartDNSDiagnostic(healthErr.Error())+"；主控应切换备用 DNS")
}

func smartDNSConfigAlreadyApplied(path string, candidate []byte) (bool, error) {
	current, err := readSmartDNSFileNoFollow(path, 8<<10)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return bytes.Equal(current, candidate), nil
}

// recoverUnhealthySmartDNSReplay restarts an identical-but-unhealthy config
// after its Mihomo route has been applied by the caller. Disabled SmartDNS is
// handled before this helper; the normal service-start gate still enforces
// fail-closed proxy egress before the daemon can serve queries.
func recoverUnhealthySmartDNSReplay(restart func() error, waitHealthy func(time.Duration) error) error {
	if restart == nil || waitHealthy == nil {
		return fmt.Errorf("SmartDNS replay recovery dependencies are unavailable")
	}
	if err := restart(); err != nil {
		return fmt.Errorf("重启 SmartDNS 服务失败: %w", err)
	}
	if err := waitHealthy(5 * time.Second); err != nil {
		return fmt.Errorf("SmartDNS 重启后健康检查失败: %w", err)
	}
	return nil
}

func smartDNSReplayIsHealthy(path string, candidate []byte, probe func() bool) (bool, error) {
	applied, err := smartDNSConfigAlreadyApplied(path, candidate)
	if err != nil || !applied {
		return false, err
	}
	if probe == nil || !probe() {
		return false, nil
	}
	return true, nil
}

func rewriteSmartDNSCandidateBindEndpoints(data []byte) string {
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	portsByEndpoint := make(map[string]int)
	nextPort := 16053
	for i, line := range lines {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 || (fields[0] != "bind" && fields[0] != "bind-tcp") {
			continue
		}
		// Rewrite every listener, including directives with options such as
		// "-group china-dot". Keeping those options is essential: leaving an
		// option-bearing bind on its live port makes the parser preflight collide
		// with the running SmartDNS daemon.
		original := fields[1]
		port, exists := portsByEndpoint[original]
		if !exists {
			port = nextPort
			nextPort++
			portsByEndpoint[original] = port
		}
		rewritten := []string{fields[0], "127.0.0.1:" + strconv.Itoa(port)}
		rewritten = append(rewritten, fields[2:]...)
		lines[i] = strings.Join(rewritten, " ")
	}
	return strings.Join(lines, "\n")
}

func writeSmartDNSConfig(data []byte) (string, error) {
	smartDNSConfigMu.Lock()
	defer smartDNSConfigMu.Unlock()
	return writeSmartDNSConfigLocked(data)
}

// writeSmartDNSConfigLocked performs the existing SmartDNS apply path while
// the caller holds smartDNSConfigMu. It deliberately preserves the legacy
// apply/rollback semantics; a coordinated Mihomo+SmartDNS transaction must
// use transaction-owned backups and must not call this cleanup-owning path.
func writeSmartDNSConfigLocked(data []byte) (string, error) {
	return writeSmartDNSConfigLockedWithBackupCleanup(data, true)
}

// writeSmartDNSConfigLockedWithBackupCleanup applies SmartDNS while the caller
// holds smartDNSConfigMu. A coordinated transaction passes false so its
// rollback copy remains available until the joint Mihomo+SmartDNS health check
// has succeeded. The legacy wrapper retains its original cleanup behavior.
func writeSmartDNSConfigLockedWithBackupCleanup(data []byte, cleanupBackup bool) (string, error) {
	return writeSmartDNSConfigLockedWithValidator(data, cleanupBackup, validateSmartDNSConfig)
}

// The validator is supplied by the caller while the existing file-apply,
// parser preflight, restart, and rollback mechanics remain shared.
func writeSmartDNSConfigLockedWithValidator(data []byte, cleanupBackup bool, validator func([]byte) error) (string, error) {
	return writeSmartDNSConfigLockedWithValidatorAndReplayProbe(data, cleanupBackup, validator, probeSmartDNSDNS)
}

// A per-client config has no shared default resolver on 127.0.0.1:6053. Its
// replay probe must revalidate the current host ingress contract and the
// per-client DNS path instead of using the shared-mode loopback probe.
func writeSmartDNSConfigLockedWithValidatorAndReplayProbe(data []byte, cleanupBackup bool, validator func([]byte) error, replayProbe func() bool) (string, error) {
	if validator == nil {
		return "", fmt.Errorf("SmartDNS validator is unavailable")
	}
	if err := validator(data); err != nil {
		return "", err
	}
	if !smartDNSBinaryAvailable() {
		return "", fmt.Errorf("当前 Agent 镜像未安装 SmartDNS")
	}
	if err := os.MkdirAll("/data", 0700); err != nil {
		return "", fmt.Errorf("创建 SmartDNS 数据目录失败")
	}

	// Commands are redelivered until the controller durably stores their ACK.
	// Treat an identical already-applied config as success without restarting
	// SmartDNS again, making configure_smartdns safe under ACK loss/replay.
	replayHealthy, readErr := smartDNSReplayIsHealthy(smartDNSConfigPath, data, replayProbe)
	if readErr != nil {
		return "", fmt.Errorf("读取现有 SmartDNS 配置失败，拒绝重复应用: %w", readErr)
	}
	if replayHealthy {
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:]), nil
	}
	alreadyApplied, readErr := smartDNSConfigAlreadyApplied(smartDNSConfigPath, data)
	if readErr != nil {
		return "", fmt.Errorf("读取现有 SmartDNS 配置失败，拒绝重复应用: %w", readErr)
	}
	if alreadyApplied && !smartDNSRuntimeEnabled() {
		// A disabled node may safely stage a parser-validated config without
		// starting the daemon. This also makes command replay idempotent.
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:]), nil
	}
	if alreadyApplied {
		// The Mihomo half of a joint transaction is applied before this
		// function. If the identical SmartDNS config is already on disk but
		// its daemon was stopped by the fail-closed egress gate, replay must
		// restart it against the newly committed proxy route instead of
		// failing before the service has a chance to recover.
		if err := recoverUnhealthySmartDNSReplay(
			func() error { return exec.Command("/command/s6-svc", "-r", "/run/service/smartdns").Run() },
			waitForSmartDNSHealthyWithError,
		); err != nil {
			return "", fmt.Errorf("SmartDNS 配置已是目标版本，但服务重启/UDP/TCP 健康检查失败: %w", err)
		}
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:]), nil
	}

	// Validate the candidate with the actual SmartDNS parser on temporary
	// loopback ports before replacing the live configuration. Distinct original
	// bind addresses must remain distinct: collapsing dual-stack 6055 listeners
	// onto one temporary port makes an otherwise valid config fail preflight.
	candidate := rewriteSmartDNSCandidateBindEndpoints(data)
	tmp, err := os.CreateTemp("/data", ".smartdns-check-*.conf")
	if err != nil {
		return "", fmt.Errorf("创建 SmartDNS 校验文件失败")
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if _, err := tmp.WriteString(candidate); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/sbin/smartdns", "-f", "-x", "-p", "-", "-c", tmpPath)
	// Capture both streams so configuration parser errors are actionable rather
	// than being reduced to the generic "exit status 1" from cmd.Wait().
	var stdout, stderr boundedDiagnosticBuffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	output := make(chan error, 1)
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("SmartDNS 配置预检启动失败: %w", err)
	}
	go func() { output <- cmd.Wait() }()
	select {
	case err := <-output:
		if err != nil {
			diagnostic := strings.TrimSpace(stdout.String() + "\n" + stderr.String() + "\n" + err.Error())
			if stdout.Truncated() || stderr.Truncated() {
				diagnostic += "（预检输出已截断）"
			}
			return "", fmt.Errorf("SmartDNS 配置预检失败: %s", safeSmartDNSDiagnostic(diagnostic))
		}
		return "", fmt.Errorf("SmartDNS 配置预检进程意外退出")
	case <-time.After(350 * time.Millisecond):
		_ = cmd.Process.Kill()
		waitErr := <-output
		// A parser failure can race the 350 ms startup window. Do not treat
		// an already-exited nonzero process as a successful long-running check.
		// ExitCode -1 means the process was terminated by our kill signal.
		if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() != -1 {
			if waitErr != nil {
				diagnostic := strings.TrimSpace(stdout.String() + "\n" + stderr.String() + "\n" + waitErr.Error())
				if stdout.Truncated() || stderr.Truncated() {
					diagnostic += "（预检输出已截断）"
				}
				return "", fmt.Errorf("SmartDNS 配置预检失败: %s", safeSmartDNSDiagnostic(diagnostic))
			}
			return "", fmt.Errorf("SmartDNS 配置预检进程意外退出")
		}
	case <-ctx.Done():
		_ = cmd.Process.Kill()
		<-output
		return "", fmt.Errorf("SmartDNS 配置预检超时")
	}

	livePath := smartDNSConfigPath
	backupPath := livePath + ".previous"
	oldData, hadOldConfig, err := backupSmartDNSConfig(livePath, backupPath)
	if err != nil {
		return "", fmt.Errorf("备份旧 SmartDNS 配置失败: %w", err)
	}
	liveTmp, err := os.CreateTemp(filepath.Dir(livePath), ".smartdns-live-*.conf")
	if err != nil {
		return "", err
	}
	liveTmpPath := liveTmp.Name()
	defer os.Remove(liveTmpPath)
	if err := liveTmp.Chmod(0600); err != nil {
		_ = liveTmp.Close()
		return "", err
	}
	if _, err := liveTmp.Write(data); err != nil {
		_ = liveTmp.Close()
		return "", err
	}
	if err := liveTmp.Sync(); err != nil {
		_ = liveTmp.Close()
		return "", err
	}
	if err := liveTmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(liveTmpPath, livePath); err != nil {
		return "", err
	}
	if err := smartDNSDirectorySync(filepath.Dir(livePath)); err != nil {
		restoreErr := restoreSmartDNSConfig(livePath, oldData, hadOldConfig)
		// A directory fsync can fail after rename has already taken effect.
		// Verify the actual file contents before deciding whether recovery is
		// possible; then restart and probe the restored service.
		if restoreErr != nil && !smartDNSConfigMatches(livePath, oldData, hadOldConfig) {
			return "", fmt.Errorf("提交配置目录失败，且旧配置恢复失败: %v (原始错误: %w)", restoreErr, err)
		}
		if restartErr := exec.Command("/command/s6-svc", "-r", "/run/service/smartdns").Run(); restartErr != nil {
			return "", fmt.Errorf("提交配置目录失败；配置已恢复，但重启旧服务失败: %w", restartErr)
		}
		if healthErr := waitForSmartDNSHealthyWithError(5 * time.Second); healthErr != nil {
			return "", fmt.Errorf("提交配置目录失败；旧配置已恢复但健康检查仍失败: %w (原始目录同步错误: %w)", healthErr, err)
		}
		return "", fmt.Errorf("提交配置目录失败，已恢复旧配置且 UDP/TCP DNS 验证通过: %w", err)
	}
	if !smartDNSRuntimeEnabled() {
		// Keep the validated configuration staged while disabled. Do not restart
		// s6 or accidentally start SmartDNS just because its config was edited.
		if cleanupBackup {
			if err := os.Remove(backupPath); err != nil && !os.IsNotExist(err) {
				return "", fmt.Errorf("SmartDNS 已禁用且配置已暂存，但清理事务备份失败: %w", err)
			}
			if err := smartDNSDirectorySync(filepath.Dir(livePath)); err != nil {
				return "", fmt.Errorf("SmartDNS 已禁用且配置已暂存，但同步备份目录失败: %w", err)
			}
		}
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:]), nil
	}

	oldPID, _ := exec.Command("pidof", "smartdns").Output()
	oldPID = bytes.TrimSpace(oldPID)
	if err := exec.Command("/command/s6-svc", "-r", "/run/service/smartdns").Run(); err != nil {
		restored, restoreErr := restoreSmartDNSConfigVerified(livePath, oldData, hadOldConfig)
		if !restored {
			return "", fmt.Errorf("重启 SmartDNS 失败且恢复旧配置失败: %w", restoreErr)
		}
		restartErr := exec.Command("/command/s6-svc", "-r", "/run/service/smartdns").Run()
		if restartErr != nil {
			return "", fmt.Errorf("重启 SmartDNS 失败；旧配置文件已恢复，但再次启动服务失败: %w", restartErr)
		}
		if healthErr := waitForSmartDNSHealthyWithError(5 * time.Second); healthErr != nil {
			if restoreErr != nil {
				return "", fmt.Errorf("重启新配置失败；旧配置已恢复但健康检查失败（目录同步警告: %v）: %w", restoreErr, healthErr)
			}
			return "", fmt.Errorf("重启新配置失败；旧配置已恢复但健康检查失败: %w", healthErr)
		}
		if restoreErr != nil {
			return "", fmt.Errorf("重启新配置失败；旧配置已恢复且 UDP/TCP DNS 验证通过，但目录同步失败: %w", restoreErr)
		}
		return "", fmt.Errorf("重启新配置失败，已恢复旧配置且 UDP/TCP DNS 验证通过")
	}
	deadline := time.Now().Add(5 * time.Second)
	lastProbeErr := fmt.Errorf("SmartDNS process has not restarted")
	for time.Now().Before(deadline) {
		newPID, pidErr := exec.Command("pidof", "smartdns").Output()
		if pidErr != nil {
			lastProbeErr = fmt.Errorf("check=smartdns-process target=smartdns protocol=process: %w", pidErr)
		} else if len(bytes.TrimSpace(newPID)) == 0 || bytes.Equal(bytes.TrimSpace(newPID), oldPID) {
			lastProbeErr = fmt.Errorf("check=smartdns-process target=smartdns protocol=process: process PID has not changed after restart")
		} else if probeErr := probeSmartDNSDNSWithError(); probeErr != nil {
			lastProbeErr = probeErr
		} else {
			sum := sha256.Sum256(data)
			if cleanupBackup {
				if err := os.Remove(backupPath); err != nil && !os.IsNotExist(err) {
					fmt.Printf("SmartDNS: 无法清理旧配置备份: %v\n", err)
				} else {
					_ = smartDNSDirectorySync(filepath.Dir(livePath))
				}
			}
			return hex.EncodeToString(sum[:]), nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	restored, restoreErr := restoreSmartDNSConfigVerified(livePath, oldData, hadOldConfig)
	if !restored {
		return "", fmt.Errorf("SmartDNS 重载后未恢复运行，且回滚失败: %w", restoreErr)
	}
	if restartErr := exec.Command("/command/s6-svc", "-r", "/run/service/smartdns").Run(); restartErr != nil {
		return "", fmt.Errorf("SmartDNS 重载后 DNS 健康检查失败；旧配置内容已恢复，但再次启动服务失败: %w", restartErr)
	}
	if healthErr := waitForSmartDNSHealthyWithError(5 * time.Second); healthErr != nil {
		if restoreErr != nil {
			return "", fmt.Errorf("新配置 DNS 验证失败；旧配置已恢复但健康检查失败（目录同步警告: %v）: %w", restoreErr, healthErr)
		}
		return "", fmt.Errorf("新配置 DNS 验证失败；旧配置已恢复但健康检查失败: %w", healthErr)
	}
	if restoreErr != nil {
		return "", fmt.Errorf("新配置 DNS 验证失败；旧配置已恢复且 UDP/TCP DNS 已恢复，但目录同步失败: %w", restoreErr)
	}
	return "", fmt.Errorf("新配置 DNS 验证失败；旧配置已恢复且 DNS 健康检查通过；候选配置失败原因: %w", lastProbeErr)
}

// restoreSmartDNSConfig restores the previous file atomically. If there was no
// previous config, it removes the newly installed file instead of leaving a
// configuration that the caller has already reported as failed.
// backupSmartDNSConfig snapshots the live configuration and durably writes
// its rollback copy before callers are allowed to replace the live file.
func backupSmartDNSConfig(livePath, backupPath string) ([]byte, bool, error) {
	oldData, err := readSmartDNSFileNoFollow(livePath, 8<<10)
	if os.IsNotExist(err) {
		// A backup from an earlier installation must never be mistaken for
		// the rollback point of this first-time configuration. Remove it and
		// durably record that no previous live config exists.
		if removeErr := os.Remove(backupPath); removeErr == nil {
			if syncErr := smartDNSDirectorySync(filepath.Dir(backupPath)); syncErr != nil {
				return nil, false, fmt.Errorf("同步 SmartDNS 备份目录失败: %w", syncErr)
			}
		} else if !os.IsNotExist(removeErr) {
			return nil, false, fmt.Errorf("清理过期 SmartDNS 备份失败: %w", removeErr)
		}
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if err := writeTransactionBackupPreservingPrior(backupPath, oldData, func(path string, data []byte, mode os.FileMode) error {
		return writeSmartDNSFileAtomically(path, data, mode)
	}); err != nil {
		return nil, false, err
	}
	return oldData, true, nil
}

func smartDNSConfigMatches(path string, expected []byte, shouldExist bool) bool {
	actual, err := readSmartDNSFileNoFollow(path, 8<<10)
	if !shouldExist {
		return os.IsNotExist(err)
	}
	return err == nil && bytes.Equal(actual, expected)
}

// restoreSmartDNSConfigVerified distinguishes a failed rollback from a
// directory-fsync error that happened after the rename already restored the
// expected bytes. Callers must still report the durability warning, but should
// restart and health-check the restored service whenever the file is correct.
func restoreSmartDNSConfigVerified(livePath string, oldData []byte, hadOld bool) (bool, error) {
	err := restoreSmartDNSConfig(livePath, oldData, hadOld)
	if err == nil {
		return true, nil
	}
	if smartDNSConfigMatches(livePath, oldData, hadOld) {
		return true, err
	}
	return false, err
}

func restoreSmartDNSConfig(livePath string, oldData []byte, hadOld bool) error {
	if !hadOld {
		if err := os.Remove(livePath); err != nil && !os.IsNotExist(err) {
			return err
		}
		return smartDNSDirectorySync(filepath.Dir(livePath))
	}
	return writeSmartDNSFileAtomically(livePath, oldData, 0600)
}

func writeSmartDNSFileAtomically(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".smartdns-restore-*.conf")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	return smartDNSDirectorySync(filepath.Dir(path))
}

func syncSmartDNSDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func smartDNSLocalListenerSocketsBound(address string, port int) bool {
	bound, err := smartDNSAddressSocketsBound(address, port, true)
	return err == nil && bound
}

// Per-client SmartDNS intentionally has no default upstream on 6053, so a
// localhost DNS query there is expected to fail closed. Health instead checks
// the dedicated domestic 6054 resolver plus every exact 6055 ingress socket.
func smartDNSPerClientRuntimeHealthy(data []byte, attestation smartDNSHostIngressAttestation) bool {
	return smartDNSPerClientRuntimeHealthError(data, attestation, smartDNSPerClientDoHHealthSnapshot(data)) == nil
}

func smartDNSPerClientRuntimeHealthyWithDoHHealth(data []byte, attestation smartDNSHostIngressAttestation, dohHealth []smartDNSPerClientDoHHealth) bool {
	return smartDNSPerClientRuntimeHealthError(data, attestation, dohHealth) == nil
}

func smartDNSPerClientRuntimeHealthError(data []byte, attestation smartDNSHostIngressAttestation, dohHealth []smartDNSPerClientDoHHealth) error {
	observation, err := collectSmartDNSIngressObservation(defaultSmartDNSIngressObservationDependencies())
	if err != nil {
		return fmt.Errorf("check=per-client-ingress target=Agent network namespace protocol=interface-observation: %w", err)
	}
	if err := validateSmartDNSPerClientRuntimeConfig(data, attestation, observation); err != nil {
		return fmt.Errorf("check=per-client-ingress target=Agent network namespace protocol=config-validation: %w", err)
	}
	if !smartDNSConfigHasDomesticListener(data) {
		return fmt.Errorf("check=smartdns-domestic-listener target=127.0.0.1:6054 protocol=UDP/TCP: configured china-dot listener pair is missing")
	}
	for _, address := range []string{"127.0.0.1", "::1"} {
		bound, err := smartDNSAddressSocketsBound(address, 6053, true)
		if err != nil { return fmt.Errorf("check=smartdns-listener target=%s:6053 protocol=UDP/TCP socket-inspection: %w", address, err) }
		if !bound { return fmt.Errorf("check=smartdns-listener target=%s:6053 protocol=UDP/TCP: listener is not bound", address) }
	}
	for _, query := range []struct { qtype uint16; name string }{{1, "A"}, {28, "AAAA"}} {
		if err := probeSmartDNSDNSAtTypeError("127.0.0.1:6054", query.qtype); err != nil {
			return fmt.Errorf("check=smartdns-domestic target=127.0.0.1:6054 protocol=UDP record_type=%s: %w", query.name, err)
		}
		if err := probeSmartDNSDNSTCPAtTypeError("127.0.0.1:6054", query.qtype); err != nil {
			return fmt.Errorf("check=smartdns-domestic target=127.0.0.1:6054 protocol=TCP record_type=%s: %w", query.name, err)
		}
	}
	for _, address := range []string{attestation.IPv4Address, attestation.IPv6Address} {
		if address == "" { continue }
		bound, err := smartDNSIngressAddressSocketsBound(address)
		if err != nil { return fmt.Errorf("check=per-client-ingress-listener target=%s:6055 protocol=UDP/TCP socket-inspection: %w", address, err) }
		if !bound { return fmt.Errorf("check=per-client-ingress-listener target=%s:6055 protocol=UDP/TCP: exact listener is not bound", address) }
	}
	if smartDNSPerClientDoHHealthReady(data, dohHealth) { return nil }
	var failures []error
	for _, item := range dohHealth {
		if item.Healthy { continue }
		detail := item.Error
		if detail == "" { detail = "probe did not report a result" }
		failures = append(failures, fmt.Errorf("check=per-client-doh target=%s listener=%s protocol=%s record_type=%s family=%s group=%s: %s",
			item.Endpoint, item.Listener, item.Protocol, item.RecordType, item.Family, item.ClientGroup, detail))
	}
	if len(failures) == 0 {
		return fmt.Errorf("check=per-client-doh target=configured upstreams protocol=SOCKS5+TLS/HTTPS record_type=A: no healthy client upstream")
	}
	return fmt.Errorf("per-client DoH health failed: %w", errors.Join(failures...))
}

func waitForSmartDNSPerClientHealthy(data []byte, attestation smartDNSHostIngressAttestation, timeout time.Duration) bool {
	return waitForSmartDNSPerClientHealthyWithError(data, attestation, timeout) == nil
}

func waitForSmartDNSPerClientHealthyWithError(data []byte, attestation smartDNSHostIngressAttestation, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	lastErr := fmt.Errorf("SmartDNS process is not running")
	for {
		if err := exec.Command("pidof", "smartdns").Run(); err != nil {
			lastErr = fmt.Errorf("check=smartdns-process target=smartdns protocol=process: %w", err)
		} else if err := smartDNSPerClientRuntimeHealthError(data, attestation, smartDNSPerClientDoHHealthSnapshot(data)); err == nil {
			return nil
		} else {
			lastErr = err
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("per-client SmartDNS health check did not pass within %s: %w", timeout, lastErr)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func waitForSmartDNSProcess(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if exec.Command("pidof", "smartdns").Run() == nil { return true }
		if !time.Now().Before(deadline) { return false }
		time.Sleep(100 * time.Millisecond)
	}
}

func waitForSmartDNSHealthy(timeout time.Duration) bool {
	return waitForSmartDNSHealthyWithError(timeout) == nil
}

// waitForSmartDNSHealthyWithError retains the failing dataplane in its
// diagnostic so the controller can distinguish a process-start delay from a
// broken primary or domestic DNS listener.
func waitForSmartDNSHealthyWithError(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	lastErr := fmt.Errorf("SmartDNS 进程尚未运行")
	for {
		if exec.Command("pidof", "smartdns").Run() == nil {
			if err := probeSmartDNSDNSWithError(); err == nil {
				return nil
			} else {
				lastErr = err
			}
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("SmartDNS 健康检查在 %s 内未通过：%w", timeout, lastErr)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func probeSmartDNSDNSWithError() error {
	data, err := readSmartDNSFileNoFollow(smartDNSConfigPath, 8<<10)
	if err != nil {
		return fmt.Errorf("读取 SmartDNS 配置失败：%w", err)
	}
	if err := validateSmartDNSConfig(data); err != nil {
		return fmt.Errorf("SmartDNS 配置校验失败：%w", err)
	}
	if err := probeSmartDNSDNSWithConfigError(data); err != nil {
		return err
	}
	return nil
}

func probeSmartDNSDNSWithConfigError(data []byte) error {
	return probeSmartDNSDNSWithConfigAndTypeErrorProbes(data, probeSmartDNSDNSAtTypeError, probeSmartDNSDNSTCPAtTypeError)
}

func probeSmartDNSDNSWithConfigAndTypeErrorProbes(data []byte, udpProbe, tcpProbe func(string, uint16) error) error {
	if udpProbe == nil || tcpProbe == nil {
		return fmt.Errorf("SmartDNS UDP/TCP 探测器不可用")
	}
	endpoints := []string{"127.0.0.1:6053"}
	if smartDNSConfigHasDomesticListener(data) {
		endpoints = append(endpoints, "127.0.0.1:6054")
	}
	for _, endpoint := range endpoints {
		for _, query := range []struct { qtype uint16; name string }{{1, "A"}, {28, "AAAA"}} {
			if err := udpProbe(endpoint, query.qtype); err != nil {
				return fmt.Errorf("SmartDNS target=%s protocol=UDP record_type=%s: %w", endpoint, query.name, err)
			}
			if err := tcpProbe(endpoint, query.qtype); err != nil {
				return fmt.Errorf("SmartDNS target=%s protocol=TCP record_type=%s: %w", endpoint, query.name, err)
			}
		}
	}
	return nil
}

func probeSmartDNSDNSWithConfigAndTypeProbesError(data []byte, udpProbe, tcpProbe func(string, uint16) bool) error {
	if udpProbe == nil || tcpProbe == nil {
		return fmt.Errorf("SmartDNS UDP/TCP 探测器不可用")
	}
	endpoints := []string{"127.0.0.1:6053"}
	if smartDNSConfigHasDomesticListener(data) {
		endpoints = append(endpoints, "127.0.0.1:6054")
	}
	for _, endpoint := range endpoints {
		for _, query := range []struct { qtype uint16; name string }{{1, "A"}, {28, "AAAA"}} {
			if !udpProbe(endpoint, query.qtype) {
				return fmt.Errorf("%s UDP %s 探测失败", endpoint, query.name)
			}
			if !tcpProbe(endpoint, query.qtype) {
				return fmt.Errorf("%s TCP %s 探测失败", endpoint, query.name)
			}
		}
	}
	return nil
}

var (
	smartDNSURLUserInfoPattern = regexp.MustCompile(`(?i)(https?://)[^/@\s]+@`)
	smartDNSBearerPattern      = regexp.MustCompile(`(?i)(bearer\s+)[^\s,;]+`)
	smartDNSCredentialPattern  = regexp.MustCompile(`(?i)\b(password|passwd|token|secret|api[_-]?key)=([^\s&;]+)`)
)

func safeSmartDNSDiagnostic(message string) string {
	message = strings.Join(strings.Fields(message), " ")
	message = smartDNSURLUserInfoPattern.ReplaceAllString(message, "${1}[REDACTED]@")
	message = smartDNSBearerPattern.ReplaceAllString(message, "${1}[REDACTED]")
	message = smartDNSCredentialPattern.ReplaceAllString(message, "${1}=[REDACTED]")
	if len(message) > 500 {
		message = message[:500]
		// Byte-based truncation can split a multi-byte diagnostic character.
		// Trim to the last valid UTF-8 boundary before appending the ellipsis.
		for !utf8.ValidString(message) {
			message = message[:len(message)-1]
		}
		message += "…"
	}
	return message
}

func smartDNSConfigHasDomesticListener(data []byte) bool {
	udp, tcp := false, false
	for _, raw := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		fields := strings.Fields(strings.TrimSpace(raw))
		if len(fields) == 4 && fields[1] == "127.0.0.1:6054" && fields[2] == "-group" && fields[3] == "china-dot" {
			switch fields[0] {
			case "bind":
				udp = true
			case "bind-tcp":
				tcp = true
			}
		}
	}
	return udp && tcp
}

func probeSmartDNSDNSWithConfig(data []byte) bool {
	return probeSmartDNSDNSWithConfigAndProbes(data, probeSmartDNSDNSAt, probeSmartDNSDNSTCPAt)
}

func probeSmartDNSDNSWithConfigAndProbes(data []byte, udpProbe, tcpProbe func(string) bool) bool {
	if udpProbe == nil || tcpProbe == nil ||
		!udpProbe("127.0.0.1:6053") ||
		!tcpProbe("127.0.0.1:6053") {
		return false
	}
	// The domestic-only policy listener is a separate dataplane. If configured,
	// it must pass its own UDP and TCP probes before the controller can mark the
	// combined SmartDNS service healthy.
	if smartDNSConfigHasDomesticListener(data) {
		return udpProbe("127.0.0.1:6054") && tcpProbe("127.0.0.1:6054")
	}
	return true
}

func probeSmartDNSDNS() bool {
	data, err := readSmartDNSFileNoFollow(smartDNSConfigPath, 8<<10)
	if err != nil || validateSmartDNSConfig(data) != nil {
		return false
	}
	return probeSmartDNSDNSWithConfig(data)
}

func probeSmartDNSDNSAt(address string) bool {
	// A and AAAA are separate dataplanes in SmartDNS. A successful IPv4
	// lookup must not mask a broken IPv6/AAAA path.
	return probeSmartDNSDNSAtType(address, 1) && probeSmartDNSDNSAtType(address, 28)
}

func probeSmartDNSDNSAtType(address string, qtype uint16) bool {
	return probeSmartDNSDNSAtTypeError(address, qtype) == nil
}

func probeSmartDNSDNSAtTypeError(address string, qtype uint16) error {
	conn, err := net.DialTimeout("udp", address, 800*time.Millisecond)
	if err != nil { return fmt.Errorf("UDP dial %s: %w", address, err) }
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(800*time.Millisecond)); err != nil { return fmt.Errorf("set UDP deadline: %w", err) }
	query := make([]byte, 12)
	binary.BigEndian.PutUint16(query[0:2], 0x534d)
	binary.BigEndian.PutUint16(query[2:4], 0x0100)
	binary.BigEndian.PutUint16(query[4:6], 1)
	for _, label := range []string{"example", "com"} { query = append(query, byte(len(label))); query = append(query, label...) }
	query = append(query, 0, byte(qtype>>8), byte(qtype), 0, 1)
	if _, err := conn.Write(query); err != nil { return fmt.Errorf("write DNS query: %w", err) }
	response := make([]byte, 1500)
	n, err := conn.Read(response)
	if err != nil { return fmt.Errorf("read DNS response: %w", err) }
	if n < 12 { return fmt.Errorf("DNS response too short: received %d bytes", n) }
	if err := smartDNSResponseValidationError(response[:n], binary.BigEndian.Uint16(query[:2]), qtype); err != nil { return err }
	return nil
}

// smartDNSResponseHasAnswer validates the DNS envelope and requires an actual
// IN answer RR of the requested type. A CNAME-only response must not make an
// AAAA health probe pass when the target has no AAAA record.
func smartDNSResponseValidationError(message []byte, transactionID, qtype uint16) error {
	if len(message) < 12 { return fmt.Errorf("DNS response too short: %d bytes", len(message)) }
	if got := binary.BigEndian.Uint16(message[:2]); got != transactionID { return fmt.Errorf("DNS transaction ID mismatch: got=%04x want=%04x", got, transactionID) }
	flags := binary.BigEndian.Uint16(message[2:4])
	if flags&0x8000 == 0 { return fmt.Errorf("DNS response QR bit is not set") }
	if flags&0x0200 != 0 { return fmt.Errorf("DNS response is truncated (TC=1)") }
	if flags&0x7800 != 0 { return fmt.Errorf("DNS response opcode is invalid: %d", (flags>>11)&0xf) }
	if rcode := flags&0x000f; rcode != 0 { return fmt.Errorf("DNS response RCODE=%d", rcode) }
	if !smartDNSResponseHasAnswer(message, transactionID, qtype) { return fmt.Errorf("DNS response has no valid IN answer for requested QTYPE=%d", qtype) }
	return nil
}

func smartDNSResponseHasAnswer(message []byte, transactionID, qtype uint16) bool {
	if len(message) < 12 ||
		binary.BigEndian.Uint16(message[0:2]) != transactionID {
		return false
	}
	flags := binary.BigEndian.Uint16(message[2:4])
	questionCount := binary.BigEndian.Uint16(message[4:6])
	answerCount := binary.BigEndian.Uint16(message[6:8])
	authorityCount := binary.BigEndian.Uint16(message[8:10])
	additionalCount := binary.BigEndian.Uint16(message[10:12])
	if flags&0x8000 == 0 || flags&0x0200 != 0 ||
		flags&0x7800 != 0 || flags&0x000f != 0 ||
		questionCount != 1 || answerCount == 0 {
		return false
	}

	offset, ok := skipSmartDNSName(message, 12)
	if !ok || offset+4 > len(message) ||
		binary.BigEndian.Uint16(message[offset:offset+2]) != qtype ||
		binary.BigEndian.Uint16(message[offset+2:offset+4]) != 1 {
		return false
	}
	offset += 4

	foundRequestedAnswer := false
	for i := 0; i < int(answerCount); i++ {
		offset, ok = skipSmartDNSName(message, offset)
		if !ok || offset+10 > len(message) {
			return false
		}
		rrType := binary.BigEndian.Uint16(message[offset : offset+2])
		rrClass := binary.BigEndian.Uint16(message[offset+2 : offset+4])
		rdataLength := int(binary.BigEndian.Uint16(message[offset+8 : offset+10]))
		offset += 10
		if offset+rdataLength > len(message) {
			return false
		}
		validLength := qtype != 1 && qtype != 28 ||
			(qtype == 1 && rdataLength == net.IPv4len) ||
			(qtype == 28 && rdataLength == net.IPv6len)
		if rrType == qtype && rrClass == 1 && validLength {
			foundRequestedAnswer = true
		}
		offset += rdataLength
	}
	// Validate the remaining declared RR sections too. A matching answer must
	// not mask a truncated Authority or Additional record (including EDNS OPT).
	var sectionOK bool
	offset, sectionOK = skipSmartDNSResourceRecords(message, offset, authorityCount)
	if !sectionOK {
		return false
	}
	offset, sectionOK = skipSmartDNSResourceRecords(message, offset, additionalCount)
	if !sectionOK {
		return false
	}
	// Every byte in the DNS frame must belong to a declared section. Padding
	// is valid only inside a length-delimited EDNS OPT record, not as stray tail.
	if offset != len(message) {
		return false
	}
	return foundRequestedAnswer
}

// skipSmartDNSResourceRecords validates the generic RR envelope for a DNS
// section. RDATA is opaque here; its declared length must still fit the packet.
func skipSmartDNSResourceRecords(message []byte, offset int, count uint16) (int, bool) {
	for i := 0; i < int(count); i++ {
		var ok bool
		offset, ok = skipSmartDNSName(message, offset)
		if !ok || offset+10 > len(message) {
			return 0, false
		}
		rdataLength := int(binary.BigEndian.Uint16(message[offset+8 : offset+10]))
		offset += 10
		if offset+rdataLength > len(message) {
			return 0, false
		}
		offset += rdataLength
	}
	return offset, true
}

// skipSmartDNSName advances over a DNS name, including compressed names.
func skipSmartDNSName(message []byte, offset int) (int, bool) {
	position := offset
	next := -1
	jumps := 0
	for {
		if position >= len(message) {
			return 0, false
		}
		length := int(message[position])
		if length&0xc0 == 0xc0 {
			if position+1 >= len(message) {
				return 0, false
			}
			pointer := (length&0x3f)<<8 | int(message[position+1])
			// RFC 1035 compression pointers refer to a prior occurrence in
			// the message. Reject forward/self references rather than relying
			// only on the jump limit to contain malformed pointer chains.
			if pointer >= position || pointer >= len(message) {
				return 0, false
			}
			if next < 0 {
				next = position + 2
			}
			position = pointer
			jumps++
			if jumps > 128 {
				return 0, false
			}
			continue
		}
		if length&0xc0 != 0 || length > 63 {
			return 0, false
		}
		position++
		if length == 0 {
			if next >= 0 {
				return next, true
			}
			return position, true
		}
		if position+length > len(message) {
			return 0, false
		}
		position += length
	}
}

// probeSmartDNSDNSTCPAt verifies a complete DNS-over-TCP response, including
// the two-byte message length and matching transaction ID.
func probeSmartDNSDNSTCPAt(address string) bool {
	return probeSmartDNSDNSTCPAtType(address, 1) && probeSmartDNSDNSTCPAtType(address, 28)
}

// probeSmartDNSDNSTCPAtType verifies a complete DNS-over-TCP response for the
// requested RR type, including framing and transaction ID.
func probeSmartDNSDNSTCPAtType(address string, qtype uint16) bool {
	return probeSmartDNSDNSTCPAtTypeError(address, qtype) == nil
}

func probeSmartDNSDNSTCPAtTypeError(address string, qtype uint16) error {
	conn, err := net.DialTimeout("tcp", address, 800*time.Millisecond)
	if err != nil { return fmt.Errorf("TCP dial %s: %w", address, err) }
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(800*time.Millisecond)); err != nil { return fmt.Errorf("set TCP deadline: %w", err) }
	query := make([]byte, 12)
	binary.BigEndian.PutUint16(query[0:2], 0x534d)
	binary.BigEndian.PutUint16(query[2:4], 0x0100)
	binary.BigEndian.PutUint16(query[4:6], 1)
	for _, label := range []string{"example", "com"} { query = append(query, byte(len(label))); query = append(query, label...) }
	query = append(query, 0, byte(qtype>>8), byte(qtype), 0, 1)
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
	copy(frame[2:], query)
	if _, err := conn.Write(frame); err != nil { return fmt.Errorf("write DNS-over-TCP query: %w", err) }
	var length [2]byte
	if _, err := io.ReadFull(conn, length[:]); err != nil { return fmt.Errorf("read DNS-over-TCP frame length: %w", err) }
	n := int(binary.BigEndian.Uint16(length[:]))
	if n < 12 || n > 4096 { return fmt.Errorf("invalid DNS-over-TCP frame length: %d", n) }
	response := make([]byte, n)
	if _, err := io.ReadFull(conn, response); err != nil { return fmt.Errorf("read DNS-over-TCP response: %w", err) }
	if err := smartDNSResponseValidationError(response, binary.BigEndian.Uint16(query[:2]), qtype); err != nil { return err }
	return nil
}
