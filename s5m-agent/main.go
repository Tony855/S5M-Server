package main

import (
	"bytes"
	"errors"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	mathrand "math/rand"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"github.com/gorilla/websocket"
	"gopkg.in/yaml.v3"
)

// 结构体定义
type Config struct {
	CentralURL string `json:"central_url"`
	Token      string `json:"token"`
}

// Mihomo 配置目录统一由 MIHOMO_HOME 控制，默认使用持久化挂载目录 /data。
func mihomoHome() string {
	home := strings.TrimSpace(os.Getenv("MIHOMO_HOME"))
	if home == "" {
		return "/data"
	}
	return strings.TrimRight(home, "/")
}

// normalizeCentralURLInput defaults bare hostnames and IP addresses to HTTPS.
// Plain HTTP is only accepted when an operator explicitly opts in on a trusted network.
// newAgentRegistrationHTTPClient deliberately refuses redirects. The
// registration secret is in the POST body, so following a 307/308 redirect
// could disclose it to a different origin even when Authorization headers are
// stripped by net/http.
// safeAgentRegistrationFailure maps the controller's bounded response to actionable,
// non-secret diagnostics. Never echo arbitrary upstream bodies into the local UI.
func safeAgentRegistrationFailure(status int, body []byte) string {
	message := strings.TrimSpace(string(body))
	switch status {
	case http.StatusForbidden:
		if strings.Contains(message, "机器码或专属 Token 不匹配") {
			return "主控端拒绝绑定：该机器码没有匹配的专属注册密钥。请在主控端核对机器码并重新生成/复制该设备的专属密钥；不要使用全局 Token。"
		}
		return "主控端拒绝注册（HTTP 403）：请核对该机器码对应的专属注册密钥及设备授权状态。"
	case http.StatusBadRequest:
		if strings.Contains(message, "机器码格式错误") { return "主控端认为机器码格式无效，请升级 Agent 并核对机器码。" }
		if strings.Contains(message, "专属 Token 长度无效") { return "主控端认为专属注册密钥长度无效，请重新复制密钥。" }
		return "主控端拒绝注册请求（HTTP 400）：请检查机器码和注册密钥格式。"
	case http.StatusInternalServerError:
		if strings.Contains(message, "未初始化全局 Token") { return "主控端尚未初始化 Agent 全局授权配置，请管理员先完成初始化。" }
		return "主控端注册服务内部错误（HTTP 500），请管理员检查主控端日志。"
	case http.StatusNotFound:
		return "主控端没有找到 Agent 注册接口（HTTP 404），请检查服务器地址和部署版本。"
	case http.StatusTooManyRequests:
		return "主控端注册请求过于频繁，请等待 Retry-After 指定时间后重试。"
	default:
		return fmt.Sprintf("主控端注册失败（HTTP %d），请管理员检查主控端日志。", status)
	}
}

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
	return strings.ToLower(value)
}

// mihomoRulePayloadEqual applies case-insensitive comparison only where the
// rule grammar defines the payload as case-insensitive. GEOIP country codes are
// case-insensitive (for example CN and cn); domain matching, regexes, file
// paths, and other rule payloads retain their existing exact comparison.
func mihomoRulePayloadEqual(ruleType, expected, actual string) bool {
	expected = strings.TrimSpace(expected)
	actual = strings.TrimSpace(actual)
	if normalizeMihomoRuleType(ruleType) == "geoip" {
		return strings.EqualFold(expected, actual)
	}
	return expected == actual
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

// reportHeartbeat sends runtime telemetry exclusively over WebSocket.
// HTTP is intentionally not used as a fallback: a failed session is retried by the
// Agent reconnect loop so the controller has one authoritative runtime channel.
func reportHeartbeat(cfg Config, status map[string]any) error {
	return reportHeartbeatWebSocket(cfg, status)
}

// fetchAgentConfigWebSocket fetches this machine's configuration without HTTP polling.
// A config hash allows the controller to avoid retransmitting unchanged YAML.
func fetchAgentConfigWebSocket(cfg Config, localHash string) ([]byte, bool, error) {
	base, err := url.Parse(strings.TrimRight(cfg.CentralURL, "/"))
	if err != nil || base.Host == "" {
		return nil, false, fmt.Errorf("主控地址无效")
	}
	switch strings.ToLower(base.Scheme) {
	case "http":
		base.Scheme = "ws"
	case "https":
		base.Scheme = "wss"
	default:
		return nil, false, fmt.Errorf("主控地址协议不支持")
	}
	base.Path = strings.TrimRight(base.Path, "/") + "/api/v1/agent/ws"
	base.RawPath = ""
	header := http.Header{}
	header.Set("Authorization", "Bearer "+cfg.Token)
	conn, response, err := newAgentWebSocketDialer().Dial(base.String(), header)
	if err != nil {
		if response != nil {
			return nil, false, fmt.Errorf("WebSocket 握手失败：HTTP %d：%w", response.StatusCode, err)
		}
		return nil, false, fmt.Errorf("WebSocket 连接失败：%w", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	_ = conn.SetWriteDeadline(time.Now().Add(8 * time.Second))
	var welcome struct {
		Type string `json:"type"`
	}
	if err := conn.ReadJSON(&welcome); err != nil {
		return nil, false, fmt.Errorf("读取 WebSocket 欢迎消息失败：%w", err)
	}
	if welcome.Type != "welcome" {
		return nil, false, fmt.Errorf("WebSocket 欢迎消息类型无效")
	}
	requestID := fmt.Sprintf("cfg-%d", time.Now().UnixNano())
	if err := conn.WriteJSON(map[string]string{"type": "config.request", "id": requestID, "config_sha256": localHash}); err != nil {
		return nil, false, fmt.Errorf("发送配置请求失败：%w", err)
	}
	var result struct {
		Type    string `json:"type"`
		ID      string `json:"id"`
		SHA256  string `json:"sha256"`
		YAML    string `json:"yaml"`
		Message string `json:"message"`
	}
	if err := conn.ReadJSON(&result); err != nil {
		return nil, false, fmt.Errorf("读取 WebSocket 配置响应失败：%w", err)
	}
	if result.ID != requestID {
		return nil, false, fmt.Errorf("WebSocket 配置响应 ID 不匹配")
	}
	switch result.Type {
	case "config.unchanged":
		return nil, true, nil
	case "config.sync":
		if strings.TrimSpace(result.YAML) == "" {
			return nil, false, fmt.Errorf("主控端返回空配置")
		}
		sum := sha256.Sum256([]byte(result.YAML))
		if result.SHA256 != hex.EncodeToString(sum[:]) {
			return nil, false, fmt.Errorf("主控端配置 SHA-256 校验失败")
		}
		return []byte(result.YAML), false, nil
	case "error":
		return nil, false, fmt.Errorf("主控端拒绝配置请求：%s", result.Message)
	default:
		return nil, false, fmt.Errorf("未知的 WebSocket 配置响应类型: %s", result.Type)
	}
}

func reportHeartbeatWebSocket(cfg Config, status map[string]any) error {
	base, err := url.Parse(strings.TrimRight(cfg.CentralURL, "/"))
	if err != nil || base.Host == "" {
		return fmt.Errorf("主控地址无效")
	}
	switch strings.ToLower(base.Scheme) {
	case "http":
		base.Scheme = "ws"
	case "https":
		base.Scheme = "wss"
	default:
		return fmt.Errorf("主控地址协议不支持")
	}
	base.Path = strings.TrimRight(base.Path, "/") + "/api/v1/agent/ws"
	base.RawPath = ""
	header := http.Header{}
	header.Set("Authorization", "Bearer "+cfg.Token)
	dialer := newAgentWebSocketDialer()
	conn, response, err := dialer.Dial(base.String(), header)
	if err != nil {
		if response != nil {
			if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden {
				return fmt.Errorf("Agent authorization revoked: WebSocket handshake HTTP %d", response.StatusCode)
			}
			return fmt.Errorf("WebSocket 握手失败：HTTP %d：%w", response.StatusCode, err)
		}
		return fmt.Errorf("WebSocket 连接失败：%w", err)
	}
	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now().Add(8 * time.Second)); err != nil {
		return err
	}
	if err := conn.SetWriteDeadline(time.Now().Add(8 * time.Second)); err != nil {
		return err
	}
	var welcome struct {
		Type string `json:"type"`
	}
	if err := conn.ReadJSON(&welcome); err != nil {
		return fmt.Errorf("读取 WebSocket 欢迎消息失败：%w", err)
	}
	if welcome.Type != "welcome" {
		return fmt.Errorf("WebSocket 欢迎消息类型无效")
	}
	heartbeatID := fmt.Sprintf("hb-%d", time.Now().UnixNano())
	if err := conn.WriteJSON(map[string]any{
		"type":   "heartbeat",
		"id":     heartbeatID,
		"status": status,
	}); err != nil {
		return fmt.Errorf("发送 WebSocket 心跳失败：%w", err)
	}
	var ack struct {
		Type string `json:"type"`
		ID   string `json:"id"`
		OK   bool   `json:"ok"`
	}
	if err := conn.ReadJSON(&ack); err != nil {
		return fmt.Errorf("读取 WebSocket 心跳确认失败：%w", err)
	}
	if ack.Type != "heartbeat.ack" || ack.ID != heartbeatID || !ack.OK {
		return fmt.Errorf("主控端心跳确认无效")
	}
	return nil
}

func reportHeartbeatHTTP(cfg Config, status map[string]any) error {
	body, err := json.Marshal(status)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(cfg.CentralURL, "/")+"/api/v1/agent/heartbeat", strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+cfg.Token)
	client := newAgentHTTPClient(10 * time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("主控端心跳返回 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return nil
}

type agentCommand struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
	Config       string `json:"config"`
	Enabled      *bool  `json:"enabled"`
	MihomoConfig string `json:"mihomo_config"`
	IngressContract *smartDNSPerClientIngressContract `json:"ingress_contract,omitempty"`
}

// processAgentCommandWebSocket polls and acknowledges commands through the authenticated WebSocket protocol.
func processAgentCommandWebSocket(cfg Config) error {
	base, err := url.Parse(strings.TrimRight(cfg.CentralURL, "/"))
	if err != nil || base.Host == "" {
		return fmt.Errorf("主控地址无效")
	}
	switch strings.ToLower(base.Scheme) {
	case "http":
		base.Scheme = "ws"
	case "https":
		base.Scheme = "wss"
	default:
		return fmt.Errorf("主控地址协议不支持")
	}
	base.Path = strings.TrimRight(base.Path, "/") + "/api/v1/agent/ws"
	base.RawPath = ""
	header := http.Header{}
	header.Set("Authorization", "Bearer "+cfg.Token)
	conn, response, err := newAgentWebSocketDialer().Dial(base.String(), header)
	if err != nil {
		if response != nil {
			return fmt.Errorf("WebSocket 握手失败：HTTP %d：%w", response.StatusCode, err)
		}
		return fmt.Errorf("WebSocket 连接失败：%w", err)
	}
	defer conn.Close()
	conn.SetReadLimit(3 << 20)
	_ = conn.SetReadDeadline(time.Now().Add(12 * time.Second))
	_ = conn.SetWriteDeadline(time.Now().Add(8 * time.Second))
	var welcome struct {
		Type string `json:"type"`
	}
	if err := conn.ReadJSON(&welcome); err != nil {
		return fmt.Errorf("读取 WebSocket 欢迎消息失败：%w", err)
	}
	if welcome.Type != "welcome" {
		return fmt.Errorf("WebSocket 欢迎消息类型无效")
	}
	requestID := fmt.Sprintf("cmd-poll-%d", time.Now().UnixNano())
	if err := conn.WriteJSON(map[string]string{"type": "command.request", "id": requestID}); err != nil {
		return err
	}
	var envelope struct {
		Type    string        `json:"type"`
		ID      string        `json:"id"`
		Command *agentCommand `json:"command"`
		Message string        `json:"message"`
	}
	if err := readAgentWSJSONStrict(conn, &envelope, 90*time.Second); err != nil {
		return fmt.Errorf("读取 WebSocket 命令失败：%w", err)
	}
	if envelope.ID != requestID {
		return fmt.Errorf("WebSocket 命令响应 ID 不匹配")
	}
	if envelope.Type == "command.none" {
		return nil
	}
	if envelope.Type == "error" {
		return fmt.Errorf("主控命令查询失败：%s", envelope.Message)
	}
	if envelope.Type != "command.deliver" || envelope.Command == nil {
		return fmt.Errorf("主控端命令响应格式无效")
	}
	cmd := *envelope.Command
	var runErr error
	var data []byte
	message := ""
	switch cmd.Type {
	case "update_mihomo":
		message, runErr = updateMihomoKernel(cmd)
	case "read_smartdns_config":
		if !smartDNSFeatureSupported() {
			runErr = fmt.Errorf("当前 Agent 镜像不包含 SmartDNS")
		} else {
			data, runErr = readSmartDNSConfig()
			if runErr == nil { message = "已读取 Agent 当前 SmartDNS 配置" }
		}
	case "configure_smartdns":
		if !smartDNSFeatureSupported() {
			runErr = fmt.Errorf("当前 Agent 镜像不包含 SmartDNS")
		} else if hasPerClientSmartDNSDirectives([]byte(cmd.Config)) {
			runErr = fmt.Errorf("per-client SmartDNS 必须通过带 ingress contract 的联合事务应用")
		} else if cmd.IngressContract != nil {
			runErr = fmt.Errorf("shared SmartDNS 命令不应携带 per-client ingress contract")
		} else {
			mihomoConfig, configErr := configHashSource()
			if configErr != nil { runErr = configErr } else {
				runErr = applyAgentConfigTransaction(mihomoConfig, []byte(cmd.Config), true, cfg.CentralURL)
			}
			if runErr == nil { message = "SmartDNS/Mihomo 联合配置已应用并通过健康检查" }
		}
	case "set_smartdns_enabled":
		if !smartDNSFeatureSupported() {
			runErr = fmt.Errorf("当前 Agent 镜像不包含 SmartDNS")
		} else if cmd.Enabled == nil {
			runErr = fmt.Errorf("SmartDNS 启停命令缺少明确的 enabled 布尔值")
		} else if hasPerClientSmartDNSDirectives([]byte(cmd.Config)) {
			if !*cmd.Enabled {
				runErr = applyAgentSmartDNSEnabled(false, []byte(cmd.MihomoConfig), []byte(cmd.Config), cfg.CentralURL)
			} else if cmd.IngressContract == nil {
				runErr = fmt.Errorf("per-client SmartDNS 启用命令缺少 ingress contract，拒绝操作")
			} else {
				runErr = applyAgentSmartDNSEnabledWithIngress(true, []byte(cmd.MihomoConfig), []byte(cmd.Config), cfg.CentralURL, *cmd.IngressContract)
			}
		} else if cmd.IngressContract != nil {
			runErr = fmt.Errorf("shared SmartDNS 启停命令不应携带 per-client ingress contract")
		} else {
			runErr = applyAgentSmartDNSEnabled(*cmd.Enabled, []byte(cmd.MihomoConfig), []byte(cmd.Config), cfg.CentralURL)
		}
		if runErr == nil {
			if *cmd.Enabled { message = "SmartDNS 已启动，DNS 健康检查通过，Mihomo 已切换到 SmartDNS" } else { message = "Mihomo 已切换并验证备用 DNS，SmartDNS 进程已停止" }
		}
	default:
		runErr = fmt.Errorf("不支持的 Agent 命令类型: %s", cmd.Type)
	}
	status := "success"
	if runErr != nil {
		status = "failed"
		message = runErr.Error()
	}
	if len(message) > 2048 {
		message = message[:2048]
	}
	// The command may take longer than the initial connection deadlines (for
	// example, downloading and restarting Mihomo). Refresh the deadline for the
	// ACK write instead of reusing the deadline set before command execution.
	if err := writeAgentWSJSON(conn, map[string]any{"type": "command.ack", "id": cmd.ID, "command_status": status, "message": message, "config": string(data)}); err != nil {
		return fmt.Errorf("命令已执行但 WebSocket ACK 发送失败，主控端可能重新投递: %w", err)
	}
	var ack struct {
		Type    string `json:"type"`
		ID      string `json:"id"`
		OK      bool   `json:"ok"`
		Message string `json:"message"`
	}
	// Command execution may also outlive the original read deadline.
	if err := readAgentWSJSON(conn, &ack, 12*time.Second); err != nil {
		return fmt.Errorf("读取命令 ACK 确认失败：%w", err)
	}
	if ack.Type != "command.acknowledged" || ack.ID != cmd.ID || !ack.OK {
		return fmt.Errorf("主控端命令 ACK 确认无效: %s", ack.Message)
	}
	if runErr != nil {
		return runErr
	}
	fmt.Printf("Agent 命令 %s 执行成功: %s\n", cmd.ID, message)
	return nil
}

func processAgentCommand(cfg Config) error {
	request, err := http.NewRequest(http.MethodGet, strings.TrimRight(cfg.CentralURL, "/")+"/api/v1/agent/command", nil)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+cfg.Token)
	client := newAgentHTTPClient(10 * time.Second)
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 2048))
		return fmt.Errorf("读取主控命令返回 HTTP %d: %s", response.StatusCode, strings.TrimSpace(string(body)))
	}
	var envelope struct {
		Command *agentCommand `json:"command"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 16<<10)).Decode(&envelope); err != nil {
		return err
	}
	if envelope.Command == nil {
		return nil
	}
	cmd := envelope.Command
	var runErr error
	message := ""
	switch cmd.Type {
	case "update_mihomo":
		message, runErr = updateMihomoKernel(*cmd)
	default:
		runErr = fmt.Errorf("不支持的 Agent 命令类型: %s", cmd.Type)
	}
	status := "success"
	if runErr != nil {
		status = "failed"
		message = runErr.Error()
	}
	ackBody, _ := json.Marshal(map[string]string{"id": cmd.ID, "status": status, "message": message})
	ackReq, err := http.NewRequest(http.MethodPost, strings.TrimRight(cfg.CentralURL, "/")+"/api/v1/agent/command/ack", bytes.NewReader(ackBody))
	if err != nil {
		return err
	}
	ackReq.Header.Set("Authorization", "Bearer "+cfg.Token)
	ackReq.Header.Set("Content-Type", "application/json")
	ackResp, err := newAgentHTTPClient(10 * time.Second).Do(ackReq)
	if err != nil {
		return fmt.Errorf("执行命令后上报结果失败: %w", err)
	}
	defer ackResp.Body.Close()
	if ackResp.StatusCode < 200 || ackResp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(ackResp.Body, 2048))
		return fmt.Errorf("上报命令结果返回 HTTP %d: %s", ackResp.StatusCode, strings.TrimSpace(string(body)))
	}
	if runErr != nil {
		return runErr
	}
	fmt.Printf("Agent 命令 %s 执行成功: %s\n", cmd.ID, message)
	return nil
}

var mihomoVersionPattern = regexp.MustCompile("^v[0-9]+\\.[0-9]+\\.[0-9]+$")
var sha256Pattern = regexp.MustCompile("^[a-fA-F0-9]{64}$")

// probeControllerHTTP is deliberately limited to controller reachability.
// A received HTTP response proves network reachability; application data is never
// read from this endpoint and no HTTP fallback is used for Agent status/config/commands.
func probeControllerHTTP(cfg Config) error {
	base, err := url.Parse(strings.TrimRight(cfg.CentralURL, "/"))
	if err != nil || base.Host == "" {
		return fmt.Errorf("主控地址无效")
	}
	base.Path = strings.TrimRight(base.Path, "/") + "/api/v1/health"
	base.RawPath = ""
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base.String(), nil)
	if err != nil {
		return err
	}
	resp, err := newAgentHTTPClient(5 * time.Second).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	// Even a 4xx/5xx response proves that the controller host is reachable.
	return nil
}

func nextReconnectDelay(current time.Duration) time.Duration {
	if current < 2*time.Second {
		return 2 * time.Second
	}
	current *= 2
	if current > 60*time.Second {
		return 60 * time.Second
	}
	return current
}

// reconnectDelayWithJitter spreads reconnect attempts across Agents after a
// controller outage. The returned delay is in [base, base+50% of base).
func reconnectDelayWithJitter(current time.Duration) time.Duration {
	base := current
	if base < 2*time.Second {
		base = 2 * time.Second
	}
	if base > 60*time.Second {
		base = 60 * time.Second
	}
	jitterMax := int64(base / 2)
	if jitterMax <= 0 {
		return base
	}
	return base + time.Duration(mathrand.Int63n(jitterMax))
}

// runAgentWebSocketSession owns one persistent connection for all Agent control-plane
// traffic. Every request/response is correlated by ID, and the existing safe config
// apply/rollback and idempotent kernel-upgrade paths are reused.
// applyAgentControlError exposes the most recent config-apply failure in the next
// heartbeat, while preserving any independent Mihomo health diagnostic.
var agentControlErrorMu sync.RWMutex
var agentLastConfigSyncError string
var agentLastRouteSyncError string

func setAgentConfigSyncError(message string) {
	agentControlErrorMu.Lock()
	agentLastConfigSyncError = strings.TrimSpace(message)
	agentControlErrorMu.Unlock()
}

func clearAgentConfigSyncError() {
	setAgentConfigSyncError("")
}

func setAgentRouteSyncError(message string) {
	agentControlErrorMu.Lock()
	agentLastRouteSyncError = strings.TrimSpace(message)
	agentControlErrorMu.Unlock()
}

func agentControlSyncErrors() (string, string) {
	agentControlErrorMu.RLock()
	defer agentControlErrorMu.RUnlock()
	return agentLastConfigSyncError, agentLastRouteSyncError
}

func applyAgentControlError(status map[string]any, controlErr string) {
	controlErr = strings.TrimSpace(controlErr)
	if controlErr == "" {
		return
	}
	controlErr = safeMihomoValidationDiagnostic([]byte(controlErr))
	if existing, ok := status["last_error"].(string); ok && strings.TrimSpace(existing) != "" {
		status["last_error"] = safeMihomoValidationDiagnostic([]byte(controlErr + "; Mihomo: " + existing))
		return
	}
	status["last_error"] = controlErr
}

func recordAgentConfigSyncFailure(err error) error {
	if err == nil {
		return nil
	}
	setAgentConfigSyncError("Agent 配置同步失败: " + err.Error())
	return err
}

func controllerWebSocketResponseError(operation, message string) error {
	message = strings.TrimSpace(message)
	if message == "" {
		message = "主控端未提供错误详情"
	}
	return fmt.Errorf("主控端%s失败: %s", operation, message)
}

func runAgentRouteRefreshLoop(ctx context.Context, centralURL string, interval time.Duration) {
	if interval < 30*time.Second {
		interval = 30 * time.Second
	}
	refresh := func() {
		if err := refreshAndApplyCentralRouteExclusions(centralURL); err != nil {
			setAgentRouteSyncError("主控直连路由更新失败: " + err.Error())
			fmt.Printf("刷新主控直连排除地址失败: %s\n", safeMihomoValidationDiagnostic([]byte(err.Error())))
			return
		}
		setAgentRouteSyncError("")
	}
	refresh()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			refresh()
		}
	}
}

// Serialize the complete registration exchange and credential commit. Concurrent
// bind requests must not interleave controller registrations and local token writes.
var agentBindMu sync.Mutex

func lockAgentBind() func() {
	agentBindMu.Lock()
	return agentBindMu.Unlock
}

// tryLockAgentBind rejects overlapping public registration attempts instead of
// queuing unbounded handler goroutines behind a slow upstream registration.
func tryLockAgentBind() (func(), bool) {
	if !agentBindMu.TryLock() {
		return nil, false
	}
	return agentBindMu.Unlock, true
}

func newAgentHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              ":80",
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}

// Track the single active control-plane socket so a successful rebind can
// terminate the old authenticated session immediately. The reconnect loop then
// rereads agent.json and authenticates with the newly committed token.
var agentActiveWSMu sync.Mutex
var agentActiveWSConn *websocket.Conn
var agentBindingGeneration atomic.Uint64

func setAgentActiveWebSocket(conn *websocket.Conn, expectedGeneration uint64) bool {
	agentActiveWSMu.Lock()
	defer agentActiveWSMu.Unlock()
	if agentBindingGeneration.Load() != expectedGeneration {
		return false
	}
	agentActiveWSConn = conn
	return true
}

func markAgentWebSocketConnected(conn *websocket.Conn, expectedGeneration uint64) bool {
	agentActiveWSMu.Lock()
	defer agentActiveWSMu.Unlock()
	if agentActiveWSConn != conn || agentBindingGeneration.Load() != expectedGeneration {
		return false
	}
	agentConnected.Store(true)
	return true
}

func clearAgentActiveWebSocket(conn *websocket.Conn) {
	agentActiveWSMu.Lock()
	if agentActiveWSConn == conn {
		agentActiveWSConn = nil
		agentConnected.Store(false)
	}
	agentActiveWSMu.Unlock()
}

func closeAgentWebSocketForRebind(conn *websocket.Conn) {
	if conn == nil {
		return
	}
	_ = conn.WriteControl(websocket.CloseMessage,
		websocket.FormatCloseMessage(websocket.CloseNormalClosure, "Agent credentials rebound"),
		time.Now().Add(time.Second))
	_ = conn.Close()
}

func closeAgentActiveWebSocketForRebind() {
	agentActiveWSMu.Lock()
	conn := agentActiveWSConn
	agentActiveWSConn = nil
	agentConnected.Store(false)
	agentActiveWSMu.Unlock()
	closeAgentWebSocketForRebind(conn)
}

// markAgentBindingCommitted serializes the generation change and stale status
// reset with connection-failure publication. A late failure from the old
// session can therefore never overwrite the new binding's connecting state.
func markAgentBindingCommitted() {
	agentActiveWSMu.Lock()
	agentBindingGeneration.Add(1)
	conn := agentActiveWSConn
	agentActiveWSConn = nil
	agentConnected.Store(false)
	agentConnectionFailed.Store(false)
	agentActiveWSMu.Unlock()
	closeAgentWebSocketForRebind(conn)
}

func markAgentConnectionFailed(expectedGeneration uint64) bool {
	agentActiveWSMu.Lock()
	defer agentActiveWSMu.Unlock()
	if agentBindingGeneration.Load() != expectedGeneration {
		return false
	}
	agentConnectionFailed.Store(true)
	return true
}

// runAgentConnectionAttempt treats the HTTP health probe as diagnostic only.
// A transient health endpoint failure must not prevent the authoritative
// authenticated WebSocket handshake from being attempted.
func runAgentConnectionAttempt(cfg Config, generation uint64, probe func(Config) error, session func(Config, uint64) error) (bool, error) {
	if agentBindingGeneration.Load() != generation {
		return false, nil
	}
	sessionErr := session(cfg, generation)
	// A rebind may invalidate the session while its handshake is in flight.
	// Do not let that stale attempt publish an error for the newly saved binding.
	if agentBindingGeneration.Load() != generation {
		return false, nil
	}
	if sessionErr != nil && !isAgentAuthorizationRevoked(sessionErr) {
		// Probe only after the authenticated WebSocket attempt has failed. This
		// preserves HTTP diagnostics without delaying or gating control-plane recovery.
		if probeErr := probe(cfg); probeErr != nil {
			fmt.Printf("主控 HTTP 连通性探测失败（仅诊断）: %s\n", safeMihomoValidationDiagnostic([]byte(probeErr.Error())))
		}
	}
	return true, sessionErr
}

var agentConnected atomic.Bool
var agentConnectionFailed atomic.Bool

func isAgentAuthorizationRevoked(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "agent authorization revoked")
}

func clearRevokedAgentBinding() error {
	unlock := lockAgentBind()
	defer unlock()
	agentBindingGeneration.Add(1)
	closeAgentActiveWebSocketForRebind()
	err := os.Remove(filepath.Join(mihomoHome(), "agent.json"))
	if err != nil && !os.IsNotExist(err) { return fmt.Errorf("清除已撤销的本地绑定凭证失败: %w", err) }
	agentConnectionFailed.Store(false)
	return nil
}

func agentConfigHandler(w http.ResponseWriter, r *http.Request) {
	configPath := filepath.Join(mihomoHome(), "agent.json")
	data, readErr := os.ReadFile(configPath)
	configExists := readErr == nil
	configReadable := true
	configValid := true
	var cfg Config
	if readErr != nil && !os.IsNotExist(readErr) {
		configReadable = false
	}
	if readErr == nil {
		if err := json.Unmarshal(data, &cfg); err != nil {
			configValid = false
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"has_token":       strings.TrimSpace(cfg.Token) != "",
		"central_url":     cfg.CentralURL,
		"connected":       agentConnected.Load(),
		"connection_error": agentConnectionFailed.Load(),
		"config_exists":   configExists,
		"config_readable": configReadable,
		"config_valid":    configValid,
	})
}

func writeAgentWSJSON(conn *websocket.Conn, value any) error {
	unlock := lockAgentWSWrite(conn)
	defer unlock()
	if err := conn.SetWriteDeadline(time.Now().Add(8 * time.Second)); err != nil {
		return err
	}
	return conn.WriteJSON(value)
}

func readAgentWSJSON(conn *websocket.Conn, target any, timeout time.Duration) error {
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	return conn.ReadJSON(target)
}

// decodeAgentWSJSONStrict rejects duplicate members, unknown fields (including
// nested contract fields), and trailing JSON values before an instruction can
// reach the config transaction. The regular decoder remains for non-contract
// compatibility messages such as the initial welcome frame.
func decodeAgentWSJSONStrict(data []byte, target any) error {
	if len(data) == 0 || len(data) > 3<<20 {
		return fmt.Errorf("WebSocket JSON message is empty or exceeds 3 MiB")
	}
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return fmt.Errorf("WebSocket JSON message contains duplicate or invalid members: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("decode strict WebSocket JSON message: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return fmt.Errorf("WebSocket JSON message contains multiple values")
		}
		return fmt.Errorf("WebSocket JSON message contains trailing data: %w", err)
	}
	return nil
}

func readAgentWSJSONStrict(conn *websocket.Conn, target any, timeout time.Duration) error {
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	messageType, data, err := conn.ReadMessage()
	if err != nil {
		return err
	}
	if messageType != websocket.TextMessage {
		return fmt.Errorf("WebSocket instruction must use a text frame")
	}
	return decodeAgentWSJSONStrict(data, target)
}

// serveAgentRegistrationPage prevents browsers and intermediary proxies from
// retaining an obsolete registration UI after an Agent image upgrade.
func serveAgentRegistrationPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Expires", "0")
	http.ServeFile(w, r, "/app/index.html")
}

func validateSmartDNSUpstreamRouteForDeploymentBeforeServiceStart() error {
 data, err := os.ReadFile(mihomoConfigPath())
 if err != nil { return fmt.Errorf("读取 Mihomo 配置失败: %w", err) }
 return validateSmartDNSUpstreamRouteForDeployment(data)
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == "--check-controller-dns" {
		if err := checkAgentControlPlaneDNS(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--validate-smartdns-upstream-before-service" {
		if err := validateSmartDNSUpstreamRouteBeforeServiceStart(); err != nil {
			fmt.Fprintf(os.Stderr, "SmartDNS upstream route guard rejected startup: %v\\n", err)
			if errors.Is(err, errSmartDNSUpstreamRouteNotReady) { os.Exit(2) }
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--validate-smartdns-upstream-for-deployment" {
  if err := validateSmartDNSUpstreamRouteForDeploymentBeforeServiceStart(); err != nil {
   fmt.Fprintf(os.Stderr, "SmartDNS deployment route guard rejected readiness: %v\\n", err)
   os.Exit(1)
  }
  return
 }
	if len(os.Args) == 2 && os.Args[1] == "--validate-smartdns-ingress-before-service" {
		if err := validateSmartDNSIngressBeforeServiceStart(); err != nil {
			fmt.Fprintf(os.Stderr, "SmartDNS ingress service guard rejected startup: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--ensure-v2net-dns-bootstrap-before-services" {
		if err := initializeAgentRuntimeLifecycleState(); err != nil {
			fmt.Fprintf(os.Stderr, "初始化 Agent 运行生命周期失败: %v\\n", err)
			os.Exit(1)
		}
		if err := os.MkdirAll(mihomoHome(), 0700); err != nil {
			fmt.Fprintf(os.Stderr, "创建 Agent 数据目录失败: %v\n", err)
			os.Exit(1)
		}
		path := mihomoConfigPath()
		data, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "读取 Mihomo 配置失败: %v\n", err)
			os.Exit(1)
		}
		var cfg map[string]interface{}
		if err := yaml.Unmarshal(data, &cfg); err != nil {
			fmt.Fprintf(os.Stderr, "解析 Mihomo 配置失败: %v\n", err)
			os.Exit(1)
		}
		controllerHost := controllerHostFromMihomoRules(cfg)
		changed := ensureV2NetDirectRule(cfg, controllerHost)
		dnsChanged, err := ensureV2NetDNSBootstrap(cfg, controllerHost)
		if err != nil {
			fmt.Fprintf(os.Stderr, "设置 v2net.cc DNS 引导失败: %v\n", err)
			os.Exit(1)
		}
		if changed || dnsChanged {
			normalized, err := yaml.Marshal(cfg)
			if err != nil {
				fmt.Fprintf(os.Stderr, "序列化 Mihomo 配置失败: %v\n", err)
				os.Exit(1)
			}
			if err := atomicWriteFile(path, normalized, 0600); err != nil {
				fmt.Fprintf(os.Stderr, "保存 v2net.cc DNS 引导配置失败: %v\n", err)
				os.Exit(1)
			}
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--recover-config-transaction-before-services" {
		if err := os.MkdirAll(mihomoHome(), 0700); err != nil {
			fmt.Fprintf(os.Stderr, "创建 Agent 数据目录失败: %v\n", err)
			os.Exit(1)
		}
		if err := recoverInterruptedConfigTransactionBeforeServices(); err != nil {
			fmt.Fprintf(os.Stderr, "Agent 联合配置事务启动前恢复失败: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "--migrate-no-smartdns-dns" {
		if err := migrateNoSmartDNSConfigForImage(os.Args[2]); err != nil {
			fmt.Fprintf(os.Stderr, "No-SmartDNS DNS migration failed: %v\n", err)
			os.Exit(1)
		}
		return
	}
	// Recover an interrupted multi-file config transaction before the Agent
	// reconnects to the controller or accepts another config update.
	if err := os.MkdirAll(mihomoHome(), 0700); err != nil {
		fmt.Fprintf(os.Stderr, "创建 Agent 数据目录失败: %v\n", err)
		os.Exit(1)
	}
	if err := recoverInterruptedConfigTransaction(); err != nil {
		fmt.Fprintf(os.Stderr, "Agent 联合配置事务恢复失败，停止启动以避免使用不一致配置: %v\n", err)
		os.Exit(1)
	}

	// 启动 80 端口提供 Web 注册界面
	go func() {
		http.HandleFunc("/", serveAgentRegistrationPage)

		// ====== 提供前端页面的 API ======
		http.HandleFunc("/api/machine-id", machineIDHandler)
		http.HandleFunc("/api/hostname", hostnameHandler)

		http.HandleFunc("/api/config", agentConfigHandler)
		http.HandleFunc("/api/support-links", supportLinksHandler)

		http.HandleFunc("/api/bind", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", http.MethodPost)
				http.Error(w, "仅允许 POST", http.StatusMethodNotAllowed)
				return
			}
			// Hold the lock through remote registration and the atomic local commit:
			// otherwise overlapping requests can leave the controller and agent.json
			// referring to different registration tokens.
			unlockBind, acquired := tryLockAgentBind()
			if !acquired {
				w.Header().Set("Retry-After", "2")
				http.Error(w, "已有绑定请求正在处理，请稍后重试", http.StatusTooManyRequests)
				return
			}
			defer unlockBind()
			r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
			var in struct {
				CentralURL string `json:"central_url"`
				Secret     string `json:"secret"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				http.Error(w, "参数错误", http.StatusBadRequest)
				return
			}
			centralURL, urlErr := normalizeCentralURLInput(in.CentralURL)
			if urlErr != nil || strings.TrimSpace(in.Secret) == "" {
				http.Error(w, "主控地址或授权密钥无效；默认要求 HTTPS，可信内网如需 HTTP 必须显式设置 S5M_ALLOW_INSECURE_HTTP=1；地址不能包含凭据、查询参数或片段", http.StatusBadRequest)
				return
			}
			machineID, machineErr := getMachineID()
			if machineErr != nil {
				http.Error(w, "无法生成或读取有效机器码: "+machineErr.Error(), http.StatusInternalServerError)
				return
			}
			requestData, err := json.Marshal(map[string]string{"machine_code": machineID, "secret": in.Secret})
			if err != nil {
				http.Error(w, "生成注册请求失败", http.StatusInternalServerError)
				return
			}
			registerReq, err := http.NewRequest(http.MethodPost, centralURL+"/api/v1/agent/register", bytes.NewReader(requestData))
			if err != nil {
				http.Error(w, "主控地址无效", http.StatusBadRequest)
				return
			}
			registerReq.Header.Set("Content-Type", "application/json")
			resp, err := newAgentRegistrationHTTPClient().Do(registerReq)
			if err != nil {
				http.Error(w, "连接主控端失败，请检查地址和网络", http.StatusBadGateway)
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
				status := http.StatusBadGateway
				if resp.StatusCode == http.StatusTooManyRequests {
					status = http.StatusTooManyRequests
					if retryAfter := strings.TrimSpace(resp.Header.Get("Retry-After")); retryAfter != "" {
						w.Header().Set("Retry-After", retryAfter)
					}
				} else if resp.StatusCode >= 400 && resp.StatusCode < 500 {
					status = http.StatusUnauthorized
				}
				http.Error(w, safeAgentRegistrationFailure(resp.StatusCode, body), status)
				return
			}
			var result struct {
				Token string `json:"token"`
			}
			if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&result); err != nil || strings.TrimSpace(result.Token) == "" {
				http.Error(w, "主控端返回的注册凭证无效", http.StatusBadGateway)
				return
			}
			if err := os.MkdirAll(mihomoHome(), 0700); err != nil {
				http.Error(w, "创建 Agent 数据目录失败", http.StatusInternalServerError)
				return
			}
			b, err := json.Marshal(Config{CentralURL: centralURL, Token: result.Token})
			if err != nil {
				http.Error(w, "序列化绑定配置失败", http.StatusInternalServerError)
				return
			}
			configPath := filepath.Join(mihomoHome(), "agent.json")
			// The binding token is a credential: use the same fsync + atomic
			// replacement path as controller-managed configuration writes.
			if err := atomicWriteFile(configPath, b, 0600); err != nil {
				http.Error(w, "保存绑定配置失败", http.StatusInternalServerError)
				return
			}
			// Only after the new token is durably committed do we close the old
			// session. Failed registration or disk writes leave it untouched.
			markAgentBindingCommitted()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"message": "绑定成功"})
		})
		fmt.Println("Agent Web 服务已启动: :80")
		server := newAgentHTTPServer(http.DefaultServeMux)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fmt.Println("Agent Web 服务启动失败:", err)
		}
	}()

	// 确保 data 目录存在
	os.MkdirAll(mihomoHome(), 0700)

	// 控制面采用单条持久 WebSocket：状态、配置同步、命令投递与 ACK 均走该连接。
	// HTTP 仅用于主控连通性探测和首次注册；绝不通过 HTTP 回退传输状态/配置/命令。
	backoff := 2 * time.Second
	for {
		bindingGeneration := agentBindingGeneration.Load()
		data, readErr := os.ReadFile(filepath.Join(mihomoHome(), "agent.json"))
		if readErr != nil || len(data) == 0 {
			time.Sleep(5 * time.Second)
			continue
		}
		var cfg Config
		if err := json.Unmarshal(data, &cfg); err != nil || strings.TrimSpace(cfg.Token) == "" {
			time.Sleep(5 * time.Second)
			continue
		}
		if routeErr := refreshAndApplyCentralRouteExclusions(cfg.CentralURL); routeErr != nil {
			fmt.Printf("刷新主控直连排除地址失败（将继续重试）: %s\n", safeMihomoValidationDiagnostic([]byte(routeErr.Error())))
		}
		sessionStarted := time.Now()
		attempted, sessionErr := runAgentConnectionAttempt(cfg, bindingGeneration, probeControllerHTTP, runAgentWebSocketSession)
		if !attempted {
			continue
		}
		if err := sessionErr; err != nil {
			if isAgentAuthorizationRevoked(err) {
				if clearErr := clearRevokedAgentBinding(); clearErr != nil {
					fmt.Printf("撤销授权后清除本地凭证失败: %s\n", safeMihomoValidationDiagnostic([]byte(clearErr.Error())))
				} else {
					fmt.Println("主控端已撤销 Agent 授权，本地绑定凭证已清除")
				}
				backoff = 2 * time.Second
				continue
			}
			markAgentConnectionFailed(bindingGeneration)
			fmt.Printf("Agent WebSocket 会话断开: %s\n", safeMihomoValidationDiagnostic([]byte(err.Error())))
		}
		// A session that stayed healthy for at least two minutes resets the
		// exponential backoff; short-lived sessions continue backing off.
		if time.Since(sessionStarted) >= 2*time.Minute {
			backoff = 2 * time.Second
		}
		time.Sleep(reconnectDelayWithJitter(backoff))
		backoff = nextReconnectDelay(backoff)
	}
}
