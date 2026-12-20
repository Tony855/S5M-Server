package app

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"strings"

	"gopkg.in/yaml.v3"
)

// normalizeTemplateHistorySource canonicalizes provenance when writing a new
// history row. Empty values retain the historical independent meaning; unknown
// non-empty values remain unknown so history cannot silently upgrade trust.
func normalizeTemplateHistorySource(source string) string {
	source = strings.ToLower(strings.TrimSpace(source))
	if source == "" {
		return "independent"
	}
	return source
}

func validateMihomoTemplate(yml string) error {
	if strings.TrimSpace(yml) == "" {
		return fmt.Errorf("模板 YAML 不能为空")
	}
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(yml), &document); err != nil {
		return fmt.Errorf("YAML 语法错误: %w", err)
	}
	if err := validateUniqueYAMLMappingKeys(&document); err != nil {
		return fmt.Errorf("YAML 配置存在重复或歧义键: %w", err)
	}
	var cfg map[string]any
	if err := document.Decode(&cfg); err != nil {
		return fmt.Errorf("YAML 配置结构无效: %w", err)
	}
	if len(cfg) == 0 {
		return fmt.Errorf("模板配置不能为空")
	}
	if secret, ok := cfg["secret"]; ok {
		if value, ok := secret.(string); !ok || strings.TrimSpace(value) == "" {
			return fmt.Errorf("secret 必须是非空字符串")
		}
	}
	if tun, ok := cfg["tun"]; ok {
		if _, ok := tun.(map[string]any); !ok {
			return fmt.Errorf("tun 必须是 YAML 配置块")
		}
	}
	if dns, ok := cfg["dns"]; ok {
		if _, ok := dns.(map[string]any); !ok {
			return fmt.Errorf("dns 必须是 YAML 配置块")
		}
	}
	if err := validateMihomoTemplateSecurity(cfg); err != nil {
		return err
	}
	if err := validateMihomoProxyGraph(yml, false); err != nil {
		return fmt.Errorf("模板代理图安全校验失败: %w", err)
	}
	return nil
}

// validateMihomoTemplateSecurity enforces the template's DNS and catch-all
// egress contract. It intentionally rejects implicit DIRECT fallback: a
// template may allow only the two documented encrypted DoT bootstrap IPs.
// Runtime packet-level egress enforcement remains a separate requirement.
func validateMihomoTemplateSecurity(cfg map[string]any) error {
	if allowLAN, exists := cfg["allow-lan"]; !exists || allowLAN != false {
		return fmt.Errorf("安全模板必须设置 allow-lan: false")
	}
	controller, ok := cfg["external-controller"].(string)
	if !ok || !(strings.HasPrefix(controller, "127.0.0.1:") || strings.HasPrefix(controller, "[::1]:")) {
		return fmt.Errorf("external-controller 必须只绑定 loopback")
	}
	dns, ok := cfg["dns"].(map[string]any)
	if !ok {
		return fmt.Errorf("安全模板必须包含 dns 配置块")
	}
	if enabled, ok := dns["enable"].(bool); !ok || !enabled {
		return fmt.Errorf("安全模板必须启用 Mihomo DNS")
	}
	if respect, ok := dns["respect-rules"].(bool); !ok || !respect {
		return fmt.Errorf("dns.respect-rules 必须为 true，防止 DNS 上游绕过代理规则")
	}
	listen, ok := dns["listen"].(string)
	if !ok {
		return fmt.Errorf("dns.listen 必须显式设置为 loopback 地址")
	}
	listenHost, _, err := net.SplitHostPort(listen)
	if err != nil || net.ParseIP(strings.Trim(listenHost, "[]")) == nil || !net.ParseIP(strings.Trim(listenHost, "[]")).IsLoopback() {
		return fmt.Errorf("dns.listen 必须只绑定 127.0.0.1 或 ::1")
	}
	for _, key := range []string{"nameserver", "fallback", "default-nameserver", "proxy-server-nameserver"} {
		if raw, exists := dns[key]; exists {
			items, ok := raw.([]any)
			if !ok {
				return fmt.Errorf("dns.%s 必须是数组", key)
			}
			for i, item := range items {
				endpoint, ok := item.(string)
				if !ok || !isEncryptedMihomoDNSEndpoint(endpoint) {
					return fmt.Errorf("dns.%s[%d] 必须使用 tls://、https:// 或 quic:// 加密 DNS", key, i)
				}
				if (key == "default-nameserver" || key == "proxy-server-nameserver") && !isLiteralEncryptedBootstrapDNSEndpoint(endpoint) {
					return fmt.Errorf("dns.%s[%d] 必须是字面 IP 的加密 bootstrap resolver", key, i)
				}
			}
		}
	}
	if raw, exists := dns["nameserver-policy"]; exists {
		policies, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("dns.nameserver-policy 必须是对象")
		}
		for policy, rawEndpoints := range policies {
			items, ok := rawEndpoints.([]any)
			if !ok {
				if endpoint, scalarOK := rawEndpoints.(string); scalarOK {
					items = []any{endpoint}
				} else {
					return fmt.Errorf("dns.nameserver-policy[%s] 必须是加密 DNS 地址或数组", policy)
				}
			}
			for i, item := range items {
				endpoint, ok := item.(string)
				if !ok || !isEncryptedMihomoDNSEndpoint(endpoint) {
					return fmt.Errorf("dns.nameserver-policy[%s][%d] 必须使用加密 DNS", policy, i)
				}
			}
		}
	}
	rules, ok := cfg["rules"].([]any)
	if !ok || len(rules) == 0 {
		return fmt.Errorf("安全模板必须包含非空 rules 数组")
	}
	last, ok := rules[len(rules)-1].(string)
	if !ok || strings.TrimSpace(last) != "MATCH,REJECT" {
		return fmt.Errorf("安全模板最后一条规则必须是 MATCH,REJECT，禁止隐式直连兜底")
	}
	subRules := map[string]any{}
	if rawSubRules, exists := cfg["sub-rules"]; exists {
		var ok bool
		subRules, ok = rawSubRules.(map[string]any)
		if !ok {
			return fmt.Errorf("sub-rules 必须是对象")
		}
	}
	if err := validateMihomoTemplateRuleTargets(rules, "rules", subRules, true); err != nil {
		return err
	}
	for name, rawSubRules := range subRules {
		subRuleList, ok := rawSubRules.([]any)
		if !ok || len(subRuleList) == 0 {
			return fmt.Errorf("sub-rules[%s] 必须是非空规则数组", name)
		}
		if err := validateMihomoTemplateRuleTargets(subRuleList, "sub-rules["+name+"]", subRules, false); err != nil {
			return err
		}
	}
	return nil
}

func validateMihomoTemplateRuleTargets(rules []any, path string, subRules map[string]any, allowBootstrapDirect bool) error {
	for i, raw := range rules {
		rule, ok := raw.(string)
		if !ok || strings.TrimSpace(rule) == "" {
			return fmt.Errorf("%s[%d] 必须是非空字符串", path, i)
		}
		parts := strings.Split(strings.TrimSpace(rule), ",")
		kind := strings.ToUpper(strings.TrimSpace(parts[0]))
		targetIndex := mihomoRuleTargetIndex(parts)
		if targetIndex < 0 || targetIndex >= len(parts) {
			return fmt.Errorf("%s[%d] 缺少有效策略目标", path, i)
		}
		target := strings.TrimSpace(parts[targetIndex])
		if kind == "SUB-RULE" {
			if _, exists := subRules[target]; !exists {
				return fmt.Errorf("%s[%d] 引用了不存在的 sub-rule %q", path, i, target)
			}
		}
		if !strings.EqualFold(target, "DIRECT") {
			continue
		}
		allowedBootstrap := allowBootstrapDirect && len(parts) == 4 &&
			strings.EqualFold(kind, "IP-CIDR") &&
			(strings.TrimSpace(parts[1]) == "223.5.5.5/32" || strings.TrimSpace(parts[1]) == "223.6.6.6/32") &&
			strings.EqualFold(strings.TrimSpace(parts[3]), "no-resolve")
		allowedController := allowBootstrapDirect && len(parts) == 3 &&
			strings.EqualFold(kind, "DOMAIN") &&
			strings.EqualFold(strings.TrimSpace(parts[1]), "bind.v2net.cc")
		if !allowedBootstrap && !allowedController {
			return fmt.Errorf("%s[%d] 存在未授权 DIRECT；仅允许精确控制端域名和指定 DoT bootstrap IP 例外", path, i)
		}
	}
	return nil
}

func isEncryptedMihomoDNSEndpoint(endpoint string) bool {
	value := strings.TrimSpace(strings.ToLower(endpoint))
	return strings.HasPrefix(value, "tls://") ||
		strings.HasPrefix(value, "https://") ||
		strings.HasPrefix(value, "quic://")
}

func isLiteralEncryptedBootstrapDNSEndpoint(endpoint string) bool {
	value := strings.TrimSpace(endpoint)
	if !strings.HasPrefix(strings.ToLower(value), "tls://") {
		return false
	}
	host := strings.TrimPrefix(value, "tls://")
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	host = strings.Trim(host, "[]")
	ip := net.ParseIP(host)
	return ip != nil && !ip.IsUnspecified() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast()
}

func hashConfig(yml string) string {
	sum := sha256.Sum256([]byte(yml))
	return hex.EncodeToString(sum[:])
}
