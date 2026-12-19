package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

func centralHostname(centralURL string) string {
	parsed, err := url.Parse(strings.TrimSpace(centralURL))
	if err != nil || parsed.Host == "" {
		return ""
	}
	return strings.TrimSuffix(strings.TrimSpace(parsed.Hostname()), ".")
}

func resolvedCentralRouteCIDRs(centralURL string) ([]string, error) {
	host := centralHostname(centralURL)
	if host == "" {
		return nil, fmt.Errorf("主控域名无效")
	}
	ips := []net.IP{}
	if ip := net.ParseIP(host); ip != nil {
		ips = append(ips, ip)
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var err error
		ips, err = lookupAgentControlPlaneHostIPs(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("解析主控域名 %s 失败: %w", host, err)
		}
	}
	seen := map[string]bool{}
	result := make([]string, 0, len(ips))
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		cidr := ""
		if v4 := ip.To4(); v4 != nil {
			cidr = v4.String() + "/32"
		} else if v6 := ip.To16(); v6 != nil {
			cidr = ip.String() + "/128"
		}
		if cidr != "" && !seen[cidr] {
			seen[cidr] = true
			result = append(result, cidr)
			if len(result) > managedRouteCIDRsMaxEntries {
				return nil, fmt.Errorf("主控域名 %s 返回的 A/AAAA 地址超过 %d 条，拒绝写入路由记录", host, managedRouteCIDRsMaxEntries)
			}
		}
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("主控域名 %s 没有可用的 A/AAAA 记录", host)
	}
	return result, nil
}

func managedRouteCIDRsPath() string {
	return filepath.Join(mihomoHome(), "controller-route-cidrs.json")
}

const managedRouteCIDRsMaxBytes = 8 << 10
const managedRouteCIDRsMaxEntries = 64

// readManagedRouteCIDRs treats the persistent route journal as untrusted
// volume data. It must never follow symlinks, read unbounded input, or accept
// arbitrary CIDRs that could cause operator-owned route exclusions to be
// removed during a DNS refresh. Invalid state is ignored conservatively:
// stale exclusions may remain, but unrelated routes are never deleted.
func isManagedRouteHostCIDR(value string) bool {
	ip, network, err := net.ParseCIDR(strings.TrimSpace(value))
	if err != nil {
		return false
	}
	ones, bits := network.Mask.Size()
	if bits == 32 {
		return ones == 32 && ip.To4() != nil && value == ip.To4().String()+"/32"
	}
	if bits == 128 {
		return ones == 128 && ip.To4() == nil && value == ip.String()+"/128"
	}
	return false
}

func readManagedRouteCIDRs() map[string]bool {
	path := managedRouteCIDRsPath()
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return map[string]bool{}
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()

	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 ||
		info.Size() <= 0 || info.Size() > managedRouteCIDRsMaxBytes {
		return map[string]bool{}
	}
	data, err := io.ReadAll(io.LimitReader(file, managedRouteCIDRsMaxBytes+1))
	if err != nil || len(data) == 0 || len(data) > managedRouteCIDRsMaxBytes {
		return map[string]bool{}
	}
	var values []string
	if err := json.Unmarshal(data, &values); err != nil || len(values) > managedRouteCIDRsMaxEntries {
		return map[string]bool{}
	}
	result := make(map[string]bool, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if !isManagedRouteHostCIDR(value) {
			return map[string]bool{}
		}
		result[value] = true
	}
	return result
}

func writeManagedRouteCIDRs(values []string) error {
	if len(values) > managedRouteCIDRsMaxEntries {
		return fmt.Errorf("主控路由记录超过 %d 条，拒绝写入", managedRouteCIDRsMaxEntries)
	}
	for _, value := range values {
		if !isManagedRouteHostCIDR(value) {
			return fmt.Errorf("主控路由记录包含非主机路由 CIDR，拒绝写入")
		}
	}
	data, err := json.Marshal(values)
	if err != nil {
		return err
	}
	return atomicWriteFile(managedRouteCIDRsPath(), data, 0600)
}

// ensureV2NetDirectRule keeps the S5M controller domain family out of proxy-node routing.
// TUN route-exclude-address is IP/CIDR-only; controller host IPs are separately excluded below.
func controllerHostFromMihomoRules(cfg map[string]interface{}) string {
	if cfg == nil { return "" }
	rules, _ := cfg["rules"].([]interface{})
	for _, raw := range rules {
		value, ok := raw.(string); if !ok { continue }
		parts := strings.Split(strings.TrimSpace(value), ",")
		if len(parts) != 3 || !strings.EqualFold(strings.TrimSpace(parts[0]), "DOMAIN") ||
			!strings.EqualFold(strings.TrimSpace(parts[2]), "DIRECT") { continue }
		host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(parts[1])), ".")
		if host != "" && !strings.ContainsAny(host, " \t\r\n/*+") { return host }
	}
	return "bind.v2net.cc"
}

func ensureV2NetDirectRule(cfg map[string]interface{}, controllerHosts ...string) bool {
	if cfg == nil { return false }
	host := ""
	if len(controllerHosts) > 0 { host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(controllerHosts[0])), ".") }
	if host == "" { host = "bind.v2net.cc" }
	if host == "" || net.ParseIP(host) != nil || strings.ContainsAny(host, ", \t\r\n/*+") { return false }
	raw, ok := cfg["rules"].([]interface{})
	if !ok { raw = []interface{}{} }
	rule := "DOMAIN," + host + ",DIRECT"
	changed := false
	next := make([]interface{}, 0, len(raw)+1)
	count, firstAt := 0, -1
	for _, item := range raw {
		value, isString := item.(string)
		if isString {
			trimmed := strings.TrimSpace(value)
			if strings.EqualFold(trimmed, "DOMAIN-SUFFIX,v2net.cc,DIRECT") {
				changed = true
				continue
			}
			if strings.EqualFold(trimmed, rule) {
				if firstAt < 0 { firstAt = len(next) }
				count++
				continue
			}
		}
		next = append(next, item)
	}
	if count != 1 { changed = true }
	// Controller bypass must precede every user or generated routing rule,
	// not merely the terminal MATCH; otherwise a broader rule can shadow it.
	if count == 1 && firstAt == 0 && !changed {
		cfg["rules"] = raw
		return false
	}
	next = append(next, nil)
	copy(next[1:], next)
	next[0] = rule
	cfg["rules"] = next
	return true
}

func mihomoValueHasLocalSmartDNSListener(value interface{}) bool {
	switch typed := value.(type) {
	case string:
		value := strings.TrimSpace(typed)
		return value == "127.0.0.1:6053" || value == "127.0.0.1:6054"
	case []interface{}:
		for _, item := range typed { if mihomoValueHasLocalSmartDNSListener(item) { return true } }
	case map[string]interface{}:
		for _, item := range typed { if mihomoValueHasLocalSmartDNSListener(item) { return true } }
	}
	return false
}

func mihomoUsesLocalSmartDNS(dns map[string]interface{}) bool {
	if dns == nil { return false }
	return mihomoValueHasLocalSmartDNSListener(dns["nameserver"]) ||
		mihomoValueHasLocalSmartDNSListener(dns["nameserver-policy"])
}

func isMihomoSmartDNSBootstrapRoute(rule string) bool {
	upper := strings.ToUpper(strings.TrimSpace(rule))
	return strings.HasPrefix(upper, "AND,((PROCESS-NAME,SMARTDNS),(NETWORK,UDP),(DST-PORT,53)),") ||
		strings.HasPrefix(upper, "AND,((PROCESS-NAME,SMARTDNS),(NETWORK,TCP),(DST-PORT,53)),")
}

func isMihomoSmartDNSFamilyDoTRoute(rule string) bool {
	return strings.HasPrefix(strings.ToUpper(strings.TrimSpace(rule)),
		"AND,((PROCESS-NAME,SMARTDNS),(NETWORK,TCP),(DST-PORT,853),")
}

func ensureV2NetDNSBootstrap(cfg map[string]interface{}, controllerHosts ...string) (bool, error) {
	if cfg == nil { return false, fmt.Errorf("Mihomo 配置为空") }
	changed := false
	host := ""
	if len(controllerHosts) > 0 { host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(controllerHosts[0])), ".") }
	if host == "" { host = "bind.v2net.cc" }
	if host == "" || net.ParseIP(host) != nil || strings.ContainsAny(host, ", \t\r\n/*+") { host = "" }
	dns, ok := cfg["dns"].(map[string]interface{})
	if !ok {
		if _, exists := cfg["dns"]; exists { return false, fmt.Errorf("Mihomo dns 配置必须是对象") }
		dns = map[string]interface{}{}; cfg["dns"] = dns; changed = true
	}
	policy, ok := dns["nameserver-policy"].(map[string]interface{})
	if !ok {
		if _, exists := dns["nameserver-policy"]; exists { return false, fmt.Errorf("Mihomo dns.nameserver-policy 必须是对象") }
		policy = map[string]interface{}{}; dns["nameserver-policy"] = policy; changed = true
	}
	if _, exists := policy["+.v2net.cc"]; exists { delete(policy, "+.v2net.cc"); changed = true }
	// Mihomo's own DoH/DoT requests must obey the same proxy routing
	// policy as application traffic. Never allow a controller payload to
	// disable this and bypass the SmartDNS/proxy egress rules.
	if value, ok := dns["respect-rules"].(bool); !ok || !value {
		dns["respect-rules"] = true
		changed = true
	}
	// Mihomo requires proxy-server-nameserver when respect-rules is enabled.
	// Keep proxy-hostname bootstrap independent from the proxy being built by
	// using the same literal-IP encrypted DoT endpoints as the controller bootstrap.
	proxyBootstrap, ok := dns["proxy-server-nameserver"].([]interface{})
	if !ok {
		if raw, exists := dns["proxy-server-nameserver"]; exists && raw != nil {
			return false, fmt.Errorf("Mihomo dns.proxy-server-nameserver 必须是字符串数组")
		}
		proxyBootstrap = []interface{}{}
	}
	if len(proxyBootstrap) == 0 {
		proxyBootstrap = []interface{}{"tls://223.5.5.5", "tls://223.6.6.6"}
		dns["proxy-server-nameserver"] = proxyBootstrap
		changed = true
	}
	if !strings.EqualFold(strings.TrimSpace(fmt.Sprint(dns["fake-ip-filter-mode"])), "blacklist") {
		dns["fake-ip-filter-mode"] = "blacklist"; changed = true
	}
	fakeIPFilter, ok := dns["fake-ip-filter"].([]interface{})
	if !ok {
		switch existing := dns["fake-ip-filter"].(type) {
		case nil: fakeIPFilter = []interface{}{}
		case string: fakeIPFilter = []interface{}{existing}
		default: return false, fmt.Errorf("Mihomo dns.fake-ip-filter 必须是字符串数组")
		}
	}
	for _, pattern := range []string{"v2net.cc", "*.v2net.cc", "+.v2net.cc", "bind.v2net.cc"} {
		found := false
		for _, raw := range fakeIPFilter { if value, ok := raw.(string); ok && strings.EqualFold(strings.TrimSpace(value), pattern) { found = true; break } }
		if !found { fakeIPFilter = append(fakeIPFilter, pattern); changed = true }
	}
	dns["fake-ip-filter"] = fakeIPFilter
	if host != "" {
		requiredResolvers := []interface{}{"tls://223.5.5.5", "tls://223.6.6.6"}
		currentResolvers, _ := policy[host].([]interface{})
		if len(currentResolvers) != len(requiredResolvers) || fmt.Sprint(currentResolvers) != fmt.Sprint(requiredResolvers) {
			policy[host] = requiredResolvers; changed = true
		}
	}
	rawRules, ok := cfg["rules"].([]interface{})
	if !ok {
		if _, exists := cfg["rules"]; exists { return false, fmt.Errorf("Mihomo rules 必须是数组") }
		rawRules = []interface{}{}
	}
	requiredRules := []string{"IP-CIDR,223.5.5.5/32,DIRECT,no-resolve","IP-CIDR,223.6.6.6/32,DIRECT,no-resolve"}
	if mihomoUsesLocalSmartDNS(dns) {
		requiredRules = append(requiredRules,
			"IP-CIDR,1.12.12.12/32,DIRECT,no-resolve",
			"IP-CIDR,120.53.53.53/32,DIRECT,no-resolve",
			"IP-CIDR6,2400:3200::1/128,DIRECT,no-resolve",
			"IP-CIDR6,2400:3200:baba::1/128,DIRECT,no-resolve",
		)
	}
	requiredCIDRs := make(map[string]bool, len(requiredRules))
	for _, rule := range requiredRules {
		parts := strings.Split(rule, ",")
		requiredCIDRs[strings.ToUpper(strings.TrimSpace(parts[0]))+","+strings.TrimSpace(parts[1])] = true
	}
	next := make([]interface{}, 0, len(rawRules)+len(requiredRules))
	smartDNSProcessRouteIndex := -1
	smartDNSFamilyRouteIndex := -1
	for _, raw := range rawRules {
		value, isString := raw.(string)
		if isString {
			parts := strings.Split(strings.TrimSpace(value), ",")
			if len(parts) >= 3 {
				key := strings.ToUpper(strings.TrimSpace(parts[0]))+","+strings.TrimSpace(parts[1])
				if requiredCIDRs[key] { continue }
			}
		}
		next = append(next, raw)
		if isString {
			if smartDNSFamilyRouteIndex < 0 && isMihomoSmartDNSFamilyDoTRoute(value) {
				smartDNSFamilyRouteIndex = len(next)-1
			}
			if smartDNSProcessRouteIndex < 0 {
				parts := strings.Split(strings.TrimSpace(value), ",")
				isProcessRoute := len(parts) >= 3 && strings.EqualFold(strings.TrimSpace(parts[0]), "PROCESS-NAME") && strings.EqualFold(strings.TrimSpace(parts[1]), "smartdns")
				if isProcessRoute { smartDNSProcessRouteIndex = len(next)-1 }
			}
		}
	}
	// Global literal-IP DIRECT exceptions are for Mihomo's own resolver and
	// domestic DoT. Keep them after SmartDNS's explicit 53/853 bootstrap route
	// but before the family-specific DoT rules so domestic DoT stays DIRECT.
	insertAt := smartDNSFamilyRouteIndex
	if insertAt < 0 { insertAt = smartDNSProcessRouteIndex }
	if insertAt < 0 {
		insertAt = len(next)
		for i, raw := range next { if value, ok := raw.(string); ok { parts := strings.Split(strings.TrimSpace(value), ","); if len(parts)>0 && strings.EqualFold(strings.TrimSpace(parts[0]), "MATCH") { insertAt=i; break } } }
	} else {
		for i:=0; i<insertAt; i++ { if value,ok:=next[i].(string); ok { parts:=strings.Split(strings.TrimSpace(value),","); if len(parts)>0 && strings.EqualFold(strings.TrimSpace(parts[0]),"MATCH") { insertAt=i; break } } }
	}
	next = append(next, make([]interface{}, len(requiredRules))...)
	copy(next[insertAt+len(requiredRules):], next[insertAt:len(next)-len(requiredRules)])
	for i, rule := range requiredRules { next[insertAt+i] = rule }
	if len(next) != len(rawRules) || fmt.Sprint(next) != fmt.Sprint(rawRules) { changed = true }
	cfg["rules"] = next
	return changed, nil
}

func setCentralRouteExclusions(cfg map[string]interface{}, centralURL string) ([]string, bool, error) {
	controllerHost := ""
	centralURLForParse := strings.TrimSpace(centralURL)
	if centralURLForParse != "" && !strings.Contains(centralURLForParse, "://") {
		centralURLForParse = "https://" + centralURLForParse
	}
	if parsed, err := url.Parse(centralURLForParse); err == nil {
		controllerHost = parsed.Hostname()
	}
	domainRuleChanged := ensureV2NetDirectRule(cfg, controllerHost)
	dnsBootstrapChanged, bootstrapErr := ensureV2NetDNSBootstrap(cfg, controllerHost)
	if bootstrapErr != nil {
		return nil, domainRuleChanged, bootstrapErr
	}
	cidrs, err := resolvedCentralRouteCIDRs(centralURL)
	if err != nil {
		return nil, domainRuleChanged || dnsBootstrapChanged, err
	}
	tun, ok := cfg["tun"].(map[string]interface{})
	if !ok {
		return nil, domainRuleChanged || dnsBootstrapChanged, fmt.Errorf("Mihomo 配置缺少 tun 块")
	}
	managed := readManagedRouteCIDRs()
	values, _ := tun["route-exclude-address"].([]interface{})
	seen := map[string]bool{}
	next := make([]interface{}, 0, len(values)+len(cidrs))
	changed := domainRuleChanged || dnsBootstrapChanged
	for _, value := range values {
		text, ok := value.(string)
		if !ok {
			continue
		}
		text = strings.TrimSpace(text)
		if text == "" || seen[text] {
			continue
		}
		if managed[text] {
			isCurrent := false
			for _, cidr := range cidrs {
				if text == cidr {
					isCurrent = true
					break
				}
			}
			if !isCurrent {
				changed = true
				continue
			}
		}
		seen[text] = true
		next = append(next, text)
	}
	for _, cidr := range cidrs {
		if !seen[cidr] {
			seen[cidr] = true
			next = append(next, cidr)
			changed = true
		}
	}
	for oldCIDR := range managed {
		found := false
		for _, newCIDR := range cidrs {
			if oldCIDR == newCIDR {
				found = true
				break
			}
		}
		if !found {
			changed = true
		}
	}
	if changed {
		tun["route-exclude-address"] = next
	}
	return cidrs, changed, nil
}

func addCentralRouteExclusions(cfg map[string]interface{}, centralURL string) (bool, error) {
	_, changed, err := setCentralRouteExclusions(cfg, centralURL)
	return changed, err
}

// commitRouteConfig reports whether the candidate became visible even when
// the atomic writer returns an error after rename (for example, directory
// fsync failure). Callers must roll back any visible candidate before returning.
func commitRouteConfig(path string, candidate []byte, write func(string, []byte, os.FileMode) error) (bool, error) {
	if write == nil {
		write = atomicWriteFile
	}
	if err := write(path, candidate, 0600); err != nil {
		current, readErr := os.ReadFile(path)
		if readErr == nil && bytes.Equal(current, candidate) {
			return true, err
		}
		return false, err
	}
	return true, nil
}

// validateMihomoRouteConfig bounds the external validation process so a
// wedged binary cannot keep an obsolete WebSocket session's route worker alive.
func validateMihomoRouteConfig(binary, home, configPath string, timeout time.Duration) ([]byte, error) {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return exec.CommandContext(ctx, binary, "-t", "-d", home, "-f", configPath).CombinedOutput()
}

func refreshCentralRouteExclusions(centralURL string) (bool, error) {
	path := mihomoConfigPath()
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	var cfg map[string]interface{}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return false, err
	}
	cidrs, changed, err := setCentralRouteExclusions(cfg, centralURL)
	if err != nil || !changed {
		return false, err
	}
	normalized, err := yaml.Marshal(cfg)
	if err != nil {
		return false, err
	}
	validationFile, err := os.CreateTemp(mihomoHome(), ".mihomo-route-validate-*")
	if err != nil {
		return false, err
	}
	validationPath := validationFile.Name()
	defer os.Remove(validationPath)
	if err := validationFile.Chmod(0600); err != nil {
		_ = validationFile.Close()
		return false, err
	}
	if _, err := validationFile.Write(normalized); err != nil {
		_ = validationFile.Close()
		return false, err
	}
	if err := validationFile.Close(); err != nil {
		return false, err
	}
	validationOutput, validationErr := validateMihomoRouteConfig(
		mihomoBinaryPath(), mihomoHome(), validationPath, 20*time.Second,
	)
	if validationErr != nil {
		return false, fmt.Errorf("主控直连排除配置未通过 Mihomo 校验 (%v): %s", validationErr, safeMihomoValidationDiagnostic(validationOutput))
	}
	tmp, err := os.CreateTemp(mihomoHome(), ".mihomo-route-*")
	if err != nil {
		return false, err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if _, err := tmp.Write(normalized); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	// Keep a rollback copy until Mihomo confirms the reload succeeded.
	if err := atomicWriteFile(path+".previous", data, 0600); err != nil {
		return false, fmt.Errorf("备份旧 Mihomo 配置失败: %w", err)
	}
	committed, writeErr := commitRouteConfig(path, normalized, atomicWriteFile)
	if writeErr != nil {
		return committed, writeErr
	}
	_ = os.Remove(tmpPath)
	if err := writeManagedRouteCIDRs(cidrs); err != nil {
		return true, fmt.Errorf("已更新 TUN 排除地址，但保存动态地址记录失败: %w", err)
	}
	return true, nil
}

// mihomoConfigApplyMu serializes controller YAML updates and dynamic route
// exclusion refreshes. The latter now runs asynchronously beside the WebSocket
// session and must never race a controller config apply or rollback.
var mihomoConfigApplyMu sync.Mutex

func refreshAndApplyCentralRouteExclusions(centralURL string) error {
	mihomoConfigApplyMu.Lock()
	defer mihomoConfigApplyMu.Unlock()
	oldManaged := readManagedRouteCIDRs()
	oldManagedValues := make([]string, 0, len(oldManaged))
	for cidr := range oldManaged {
		oldManagedValues = append(oldManagedValues, cidr)
	}
	restoreManagedRoutes := func() error {
		return writeManagedRouteCIDRs(oldManagedValues)
	}

	changed, err := refreshCentralRouteExclusions(centralURL)
	if err != nil {
		// refreshCentralRouteExclusions may have committed the candidate config
		// before failing to persist its managed-CIDR bookkeeping.
		if changed {
			if rollbackErr := rollbackConfigAfterReloadFailure(); rollbackErr != nil {
				return fmt.Errorf("刷新路由后记录状态失败且回滚失败: %w", rollbackErr)
			}
			if stateErr := restoreManagedRoutes(); stateErr != nil {
				return fmt.Errorf("刷新路由失败，旧配置已恢复但管理地址记录恢复失败: %w", stateErr)
			}
			if retryErr := reloadMihomo(); retryErr != nil {
				return fmt.Errorf("刷新路由失败，旧配置和管理地址记录已恢复但重载失败: %w", retryErr)
			}
		}
		return err
	}
	if !changed {
		return nil
	}
	if err := reloadMihomo(); err != nil {
		fmt.Printf("Mihomo 重载动态主控路由失败，正在回滚配置: %s\n", safeMihomoValidationDiagnostic([]byte(err.Error())))
		if rollbackErr := rollbackConfigAfterReloadFailure(); rollbackErr != nil {
			return fmt.Errorf("动态路由重载失败且回滚失败: %w", rollbackErr)
		}
		if stateErr := restoreManagedRoutes(); stateErr != nil {
			return fmt.Errorf("动态路由已恢复旧配置，但恢复管理地址记录失败: %w", stateErr)
		}
		if retryErr := reloadMihomo(); retryErr != nil {
			return fmt.Errorf("动态路由已回滚配置和管理地址记录，但旧配置重载失败: %w", retryErr)
		}
		return fmt.Errorf("动态路由重载失败，已恢复旧配置及管理地址记录: %w", err)
	}
	_ = os.Remove(mihomoConfigPath() + ".previous")
	return nil
}
