package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type mihomoRuntimeRule struct {
	Type    string `json:"type"`
	Payload string `json:"payload"`
	Proxy   string `json:"proxy"`
}

func expectedMihomoRules(config []byte) ([]mihomoRuntimeRule, error) {
	var parsed map[string]interface{}
	if err := yaml.Unmarshal(config, &parsed); err != nil {
		return nil, fmt.Errorf("解析待验证 Mihomo 配置失败: %w", err)
	}
	raw, ok := parsed["rules"].([]interface{})
	if !ok || len(raw) == 0 {
		return nil, fmt.Errorf("待验证 Mihomo 配置缺少非空 rules")
	}
	rules := make([]mihomoRuntimeRule, 0, len(raw))
	for i, item := range raw {
		line, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("待验证规则第 %d 项不是字符串", i)
		}
		parts := strings.Split(line, ",")
		if len(parts) < 2 {
			return nil, fmt.Errorf("待验证规则第 %d 项格式无效", i)
		}
		// Mihomo accepts no-resolve as a trailing IP-CIDR option after
		// the policy target. It is not the target proxy itself.
		end := len(parts)
		if end > 2 && strings.EqualFold(strings.TrimSpace(parts[end-1]), "no-resolve") {
			end--
		}
		if end < 2 {
			return nil, fmt.Errorf("待验证规则第 %d 项缺少目标策略", i)
		}
		rule := mihomoRuntimeRule{
			Type:    strings.TrimSpace(parts[0]),
			Proxy:   strings.TrimSpace(parts[end-1]),
			Payload: strings.TrimSpace(strings.Join(parts[1:end-1], ",")),
		}
		if rule.Type == "" || rule.Proxy == "" {
			return nil, fmt.Errorf("待验证规则第 %d 项缺少类型或目标策略", i)
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

// normalizeMihomoRuleType makes YAML and Mihomo API rule names comparable.
func normalizeMihomoRuleType(value string) string {
	value = strings.TrimSpace(value)
	value = strings.NewReplacer("-", "", "_", "", " ", "").Replace(value)
	value = strings.ToLower(value)

	// Mihomo's /rules API reports both YAML IP-CIDR and IP-CIDR6
	// entries as IPCIDR. Keep payload comparison exact so IPv4 and IPv6
	// networks, masks, and addresses are still distinguished.
	if value == "ipcidr6" {
		return "ipcidr"
	}
	return value
}

// mihomoLogicalPayloadParser converts Mihomo's YAML and /rules API
// renderings of logical rules into the same ordered expression. YAML uses
// comma-separated child tuples; the API renders those children with && or ||.
type mihomoLogicalPayloadParser struct {
	input string
	pos int
	operator string
	depth int
}

func (p *mihomoLogicalPayloadParser) skipSpace() {
	for p.pos < len(p.input) && (p.input[p.pos] == ' ' || p.input[p.pos] == '\t' || p.input[p.pos] == '\n' || p.input[p.pos] == '\r') {
		p.pos++
	}
}

func (p *mihomoLogicalPayloadParser) parseNode() (string, error) {
	p.skipSpace()
	if p.pos >= len(p.input) || p.input[p.pos] != '(' { return "", fmt.Errorf("logical rule child must start with '('") }
	if p.pos+1 < len(p.input) && p.input[p.pos+1] == '(' {
		return p.parseGroup()
	}
	p.pos++
	fieldStart := p.pos
	for p.pos < len(p.input) && p.input[p.pos] != ',' && p.input[p.pos] != ')' { p.pos++ }
	if p.pos >= len(p.input) || p.input[p.pos] != ',' { return "", fmt.Errorf("logical rule leaf is missing its field separator") }
	field := strings.TrimSpace(p.input[fieldStart:p.pos])
	p.pos++
	valueStart, depth := p.pos, 0
	isRegex := strings.HasSuffix(strings.ToLower(field), "regex")
	inCharClass, classFirst := false, false
	escaped := false
	for p.pos < len(p.input) {
		ch := p.input[p.pos]
		if escaped { escaped = false; p.pos++; continue }
		if ch == 92 { escaped = true; p.pos++; continue }
		if isRegex {
			if ch == '[' && !inCharClass {
				inCharClass, classFirst = true, true
				p.pos++
				continue
			}
			if inCharClass {
				if ch == ']' && !classFirst {
					inCharClass = false
					p.pos++
					continue
				}
				if ch != '^' || !classFirst { classFirst = false }
				p.pos++
				continue
			}
		}
		if ch == '(' { depth++; p.pos++; continue }
		if ch == ')' {
			if depth == 0 { break }
			depth--
			p.pos++
			continue
		}
		p.pos++
	}
	if p.pos >= len(p.input) || p.input[p.pos] != ')' { return "", fmt.Errorf("logical rule leaf has an invalid value") }
	value := strings.TrimSpace(p.input[valueStart:p.pos])
	p.pos++
	if field == "" || value == "" { return "", fmt.Errorf("logical rule leaf has an empty field or value") }
	field = strings.ToLower(strings.NewReplacer("-", "", "_", "", " ", "").Replace(field))
	if field == "ipcidr6" { field = "ipcidr" }
	if field == "and" || field == "or" || field == "not" {
		normalized, ok := normalizeMihomoLogicalPayloadDepth(field, value, p.depth)
		if !ok { return "", fmt.Errorf("nested %s rule payload is invalid", field) }
		value = normalized
	}
	return field + ":" + value, nil
}

func (p *mihomoLogicalPayloadParser) parseGroup() (string, error) {
	if p.depth >= 32 { return "", fmt.Errorf("logical rule nesting exceeds limit") }
	p.depth++
	defer func() { p.depth-- }()
	p.skipSpace()
	if p.pos >= len(p.input) || p.input[p.pos] != '(' { return "", fmt.Errorf("logical rule group must start with '('") }
	p.pos++
	first, err := p.parseNode()
	if err != nil { return "", err }
	children := []string{first}
	for {
		p.skipSpace()
		if p.pos >= len(p.input) { return "", fmt.Errorf("logical rule group is not closed") }
		if p.input[p.pos] == ')' { p.pos++; break }
		if p.operator == "" { return "", fmt.Errorf("NOT logical rule must contain exactly one condition") }
		separator := ""
		switch {
		case p.input[p.pos] == ',': separator = p.operator; p.pos++
		case strings.HasPrefix(p.input[p.pos:], "&&"): separator = "&&"; p.pos += 2
		case strings.HasPrefix(p.input[p.pos:], "||"): separator = "||"; p.pos += 2
		default: return "", fmt.Errorf("logical rule group has an invalid separator")
		}
		if separator != p.operator { return "", fmt.Errorf("logical rule separator does not match %s", p.operator) }
		child, childErr := p.parseNode()
		if childErr != nil { return "", childErr }
		children = append(children, child)
	}
	return "(" + strings.Join(children, p.operator) + ")", nil
}

func normalizeMihomoLogicalPayload(ruleType, payload string) (string, bool) {
	return normalizeMihomoLogicalPayloadDepth(ruleType, payload, 0)
}

func normalizeMihomoLogicalPayloadDepth(ruleType, payload string, depth int) (string, bool) {
	operator := ""
	switch normalizeMihomoRuleType(ruleType) {
	case "and": operator = "&&"
	case "or": operator = "||"
	case "not":
	default: return "", false
	}
	parser := mihomoLogicalPayloadParser{input: strings.TrimSpace(payload), operator: operator, depth: depth}
	if parser.input == "" { return "", false }
	normalized, err := parser.parseGroup()
	if err != nil { return "", false }
	parser.skipSpace()
	return normalized, parser.pos == len(parser.input)
}

func normalizeMihomoConditionPayload(payload string) (string, bool) {
	parser := mihomoLogicalPayloadParser{input: strings.TrimSpace(payload)}
	if parser.input == "" { return "", false }
	normalized, err := parser.parseNode()
	if err != nil { return "", false }
	parser.skipSpace()
	return normalized, parser.pos == len(parser.input)
}

// Compare parsed conditions rather than their YAML/API spellings. Values,
// child order and the rule's target policy remain strict.
func mihomoRulePayloadEqual(ruleType, expected, actual string) bool {
	expected, actual = strings.TrimSpace(expected), strings.TrimSpace(actual)
	switch normalizeMihomoRuleType(ruleType) {
	case "geoip": return strings.EqualFold(expected, actual)
	case "and", "or", "not":
		want, wantOK := normalizeMihomoLogicalPayload(ruleType, expected)
		got, gotOK := normalizeMihomoLogicalPayload(ruleType, actual)
		if wantOK && gotOK { return want == got }
		return expected == actual
	case "subrule":
		want, wantOK := normalizeMihomoConditionPayload(expected)
		got, gotOK := normalizeMihomoConditionPayload(actual)
		if wantOK && gotOK { return want == got }
		return expected == actual
	default: return expected == actual
	}
}

func compareMihomoRuntimeRules(expected, actual []mihomoRuntimeRule) error {
	if len(expected) != len(actual) {
		return fmt.Errorf("Mihomo 生效规则数量不匹配: 期望 %d，实际 %d", len(expected), len(actual))
	}
	for i := range expected {
		want, got := expected[i], actual[i]
		if normalizeMihomoRuleType(want.Type) != normalizeMihomoRuleType(got.Type) ||
			!mihomoRulePayloadEqual(want.Type, want.Payload, got.Payload) ||
			strings.TrimSpace(want.Proxy) != strings.TrimSpace(got.Proxy) {
			return fmt.Errorf("Mihomo 第 %d 条生效规则不匹配: 期望 %s,%s,%s；实际 %s,%s,%s",
				i, want.Type, want.Payload, want.Proxy, got.Type, got.Payload, got.Proxy)
		}
	}
	return nil
}

func verifyMihomoRuntimeRules(client *http.Client, controllerURL, secret string, config []byte) error {
	expected, err := expectedMihomoRules(config)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(controllerURL, "/")+"/rules", nil)
	if err != nil {
		return fmt.Errorf("创建 Mihomo 规则读取请求失败: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("读取 Mihomo 当前生效规则失败: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return fmt.Errorf("读取 Mihomo 规则响应失败: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("读取 Mihomo 生效规则返回 HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Rules []mihomoRuntimeRule `json:"rules"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return fmt.Errorf("解析 Mihomo 生效规则响应失败: %w", err)
	}
	if payload.Rules == nil {
		return fmt.Errorf("Mihomo 生效规则响应缺少 rules 数组")
	}
	return compareMihomoRuntimeRules(expected, payload.Rules)
}

// mihomoSecretCandidates returns unique secrets in previous-then-current order.
// During a config transition, the running core may still accept the old secret,
// or it may already have applied the new one despite a lost/ambiguous response.
func mihomoSecretCandidates(configPath string) ([]string, error) {
	seen := make(map[string]struct{}, 2)
	secrets := make([]string, 0, 2)
	for _, path := range []string{configPath + ".previous", configPath} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var candidate map[string]interface{}
		if err := yaml.Unmarshal(data, &candidate); err != nil {
			continue
		}
		value, ok := candidate["secret"].(string)
		secret := strings.TrimSpace(value)
		if !ok || secret == "" {
			continue
		}
		if _, exists := seen[secret]; exists {
			continue
		}
		seen[secret] = struct{}{}
		secrets = append(secrets, secret)
	}
	if len(secrets) == 0 {
		return nil, fmt.Errorf("当前 Mihomo 配置和备份均没有有效 secret")
	}
	return secrets, nil
}

func reloadMihomo() error {
	configPath := mihomoConfigPath()
	configData, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("读取待重载 Mihomo 配置失败: %w", err)
	}
	secrets, err := mihomoSecretCandidates(configPath)
	if err != nil {
		return fmt.Errorf("无法确定 Mihomo API 鉴权密钥: %w", err)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	var lastUnauthorized string
	for _, secret := range secrets {
		reloadBody := strings.NewReader(
			fmt.Sprintf(`{"path": %q}`, configPath),
		)
		reloadReq, err := http.NewRequest(
			http.MethodPut,
			"http://127.0.0.1:8088/configs?force=true",
			reloadBody,
		)
		if err != nil {
			return fmt.Errorf("创建 Mihomo 重载请求失败: %w", err)
		}
		reloadReq.Header.Set("Content-Type", "application/json")
		reloadReq.Header.Set("Authorization", "Bearer "+secret)

		reloadResp, err := client.Do(reloadReq)
		if err != nil {
			return fmt.Errorf("请求 Mihomo 重载失败: %w", err)
		}
		responseBody, _ := io.ReadAll(io.LimitReader(reloadResp.Body, 4096))
		statusCode := reloadResp.StatusCode
		_ = reloadResp.Body.Close()

		if statusCode == http.StatusOK || statusCode == http.StatusNoContent {
			if err := verifyMihomoRuntimeRules(client, "http://127.0.0.1:8088", secret, configData); err != nil {
				return fmt.Errorf("Mihomo 已接受重载请求，但运行规则回读校验失败: %w", err)
			}
			if err := verifyMihomoRuntimeConfig(client, "http://127.0.0.1:8088", secret, configData); err != nil {
				return fmt.Errorf("Mihomo 已接受重载请求，但 DNS/TUN 运行配置回读校验失败: %w", err)
			}
			return nil
		}
		if statusCode == http.StatusUnauthorized {
			lastUnauthorized = strings.TrimSpace(string(responseBody))
			continue
		}
		return fmt.Errorf(
			"Mihomo 重载返回 HTTP %d: %s",
			statusCode,
			strings.TrimSpace(string(responseBody)),
		)
	}
	if lastUnauthorized == "" {
		lastUnauthorized = http.StatusText(http.StatusUnauthorized)
	}
	return fmt.Errorf("Mihomo 重载鉴权失败：已尝试旧配置和当前配置的有效密钥，最后返回 HTTP 401: %s", lastUnauthorized)
}
