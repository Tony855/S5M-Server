package app

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/gorilla/websocket"
)

const (
	agentWSMaxMessageBytes         = 16 << 10
	agentWSHeartbeatTTL    = 10 * time.Minute
	agentWSMaxVersionBytes = 128
	agentWSMaxErrorBytes   = 2048
)

var agentWSUpgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
	// Agent clients do not need browser Origin headers. Reject browser-originated
	// connections rather than accepting arbitrary cross-site WebSocket requests.
	CheckOrigin: func(r *http.Request) bool {
		return strings.TrimSpace(r.Header.Get("Origin")) == ""
	},
}

type agentWSConnection struct {
	conn *websocket.Conn
}

type agentWSMessage struct {
	Type                    string         `json:"type"`
	ID                      string         `json:"id,omitempty"`
	Status                  map[string]any `json:"status,omitempty"`
	ConfigHash              string         `json:"config_sha256,omitempty"`
	SmartDNSHash            string         `json:"smartdns_config_sha256,omitempty"`
	CommandStatus           string         `json:"command_status,omitempty"`
	Message                 string         `json:"message,omitempty"`
	Config                  string         `json:"config,omitempty"`
	ConfigGeneration        uint64         `json:"config_generation,omitempty"`
	AppliedSHA256           string         `json:"applied_sha256,omitempty"`
	SmartDNSAppliedSHA256   string         `json:"smartdns_applied_sha256,omitempty"`
	ApplyState              string         `json:"apply_state,omitempty"`
	RollbackState           string         `json:"rollback_state,omitempty"`
}

// rejectDuplicateAgentJSONMembers rejects ambiguous object members before
 // encoding/json can collapse duplicates or case-fold struct field names.
func rejectDuplicateAgentJSONMembers(data []byte) error {
	if !utf8.Valid(data) {
		return fmt.Errorf("Agent JSON message is not valid UTF-8")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	root, err := decoder.Token()
	if err != nil {
		return err
	}
	if root != json.Delim('{') {
		return fmt.Errorf("Agent JSON message must be an object")
	}
	var consume func(json.Token) error
	consume = func(token json.Token) error {
		delim, isDelimiter := token.(json.Delim)
		if !isDelimiter {
			return nil
		}
		switch delim {
		case '{':
			seen := make(map[string]struct{})
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return err
				}
				key, ok := keyToken.(string)
				if !ok || !isCanonicalAgentJSONMemberName(key) {
					return fmt.Errorf("Agent JSON member name is not canonical ASCII snake_case")
				}
				if _, duplicate := seen[key]; duplicate {
					return fmt.Errorf("duplicate Agent JSON member %q", key)
				}
				seen[key] = struct{}{}
				value, err := decoder.Token()
				if err != nil {
					return err
				}
				if err := consume(value); err != nil {
					return err
				}
			}
			end, err := decoder.Token()
			if err != nil {
				return err
			}
			if end != json.Delim('}') {
				return fmt.Errorf("unterminated Agent JSON object")
			}
		case '[':
			for decoder.More() {
				value, err := decoder.Token()
				if err != nil {
					return err
				}
				if err := consume(value); err != nil {
					return err
				}
			}
			end, err := decoder.Token()
			if err != nil {
				return err
			}
			if end != json.Delim(']') {
				return fmt.Errorf("unterminated Agent JSON array")
			}
		default:
			return fmt.Errorf("unexpected Agent JSON delimiter %q", delim)
		}
		return nil
	}
	if err := consume(root); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		if err == nil {
			return fmt.Errorf("multiple Agent JSON values")
		}
		return fmt.Errorf("invalid trailing Agent JSON data: %w", err)
	}
	return nil
}

func isCanonicalAgentJSONMemberName(value string) bool {
	if value == "" {
		return false
	}
	for _, char := range value {
		if !((char >= 'a' && char <= 'z') || (char >= '0' && char <= '9') || char == '_') {
			return false
		}
	}
	return true
}

func decodeAgentWSMessage(data []byte) (agentWSMessage, error) {
	var message agentWSMessage
	if err := rejectDuplicateAgentJSONMembers(data); err != nil {
		return message, err
	}
	if err := json.Unmarshal(data, &message); err != nil {
		return message, err
	}
	return message, nil
}

// validateAgentWSStatus rejects malformed telemetry before it reaches persistent
// node status. JSON numbers decode as float64, so integer counters are bounded
// to the exact-integer range supported by float64.
func validateAgentWSStatus(status map[string]any) error {
	required := []string{
		"mihomo_version", "mihomo_healthy", "upload_total",
		"download_total", "upload_speed", "download_speed",
		"connections", "config_sha256", "last_error",
	}
	for _, key := range required {
		if _, ok := status[key]; !ok {
			return fmt.Errorf("心跳缺少必需字段: %s", key)
		}
	}

	version, ok := status["mihomo_version"].(string)
	if !ok || len(version) > agentWSMaxVersionBytes {
		return fmt.Errorf("mihomo_version 必须是长度不超过 %d 字节的字符串", agentWSMaxVersionBytes)
	}
	if healthy, ok := status["mihomo_healthy"].(bool); !ok {
		return fmt.Errorf("mihomo_healthy 必须是布尔值")
	} else if healthy && strings.TrimSpace(version) == "" {
		return fmt.Errorf("mihomo_healthy 为 true 时 mihomo_version 不能为空")
	}

	for _, key := range []string{"upload_total", "download_total", "upload_speed", "download_speed"} {
		value, ok := status[key].(float64)
		if !ok || math.IsNaN(value) || math.IsInf(value, 0) || value < 0 || value > 9.0e15 {
			return fmt.Errorf("%s 必须是有限的非负数且不超过 9e15", key)
		}
		if strings.HasSuffix(key, "_total") && math.Trunc(value) != value {
			return fmt.Errorf("%s 必须是整数", key)
		}
	}
	connections, ok := status["connections"].(float64)
	if !ok || math.IsNaN(connections) || math.IsInf(connections, 0) ||
		connections < 0 || connections > 9.0e15 || math.Trunc(connections) != connections {
		return fmt.Errorf("connections 必须是有限的非负整数且不超过 9e15")
	}

	configHash, ok := status["config_sha256"].(string)
	if !ok {
		return fmt.Errorf("config_sha256 必须是字符串")
	}
	if configHash != "" {
		decoded, err := hex.DecodeString(configHash)
		if err != nil || len(decoded) != 32 {
			return fmt.Errorf("config_sha256 必须为空或 64 位十六进制 SHA-256")
		}
	}
	lastError, ok := status["last_error"].(string)
	if !ok || len(lastError) > agentWSMaxErrorBytes {
		return fmt.Errorf("last_error 必须是长度不超过 %d 字节的字符串", agentWSMaxErrorBytes)
	}
	rulesVerified := false
	if value, exists := status["mihomo_runtime_rules_verified"]; exists {
		var ok bool
		rulesVerified, ok = value.(bool)
		if !ok {
			return fmt.Errorf("mihomo_runtime_rules_verified 必须是布尔值")
		}
	}
	runtimeHashValid := false
	if value, exists := status["runtime_config_sha256"]; exists {
		hash, ok := value.(string)
		if !ok {
			return fmt.Errorf("runtime_config_sha256 必须是字符串")
		}
		if hash != "" {
			decoded, err := hex.DecodeString(hash)
			if err != nil || len(decoded) != 32 {
				return fmt.Errorf("runtime_config_sha256 必须为空或 64 位十六进制 SHA-256")
			}
			runtimeHashValid = true
		}
	}
	// A positive runtime-rule attestation without its exact config snapshot
	// cannot be persisted as a valid heartbeat. Legacy Agents may omit both.
	if rulesVerified && !runtimeHashValid {
		return fmt.Errorf("mihomo_runtime_rules_verified=true 时必须提供有效 runtime_config_sha256")
	}
	return nil
}


// validateAgentWSTelemetry validates high-frequency runtime metrics separately
// from the slower, richer Agent heartbeat payload.
func validateAgentWSTelemetry(status map[string]any) error {
	if status == nil { return fmt.Errorf("telemetry 缺少 status") }
	for _, key := range []string{"upload_speed", "download_speed", "upload_total", "download_total", "connections"} {
		value, ok := status[key].(float64)
		if !ok || math.IsNaN(value) || math.IsInf(value, 0) || value < 0 || value > 9.0e15 {
			return fmt.Errorf("telemetry %s 必须是有限的非负数", key)
		}
		if (key == "upload_total" || key == "download_total" || key == "connections") && math.Trunc(value) != value {
			return fmt.Errorf("telemetry %s 必须是整数", key)
		}
	}
	for _, key := range []string{"traffic_error", "connections_error"} {
		value, ok := status[key].(string)
		if !ok || len(value) > 512 {
			return fmt.Errorf("telemetry %s 必须是长度不超过 512 字节的字符串", key)
		}
	}
	if value, exists := status["telemetry_stale"]; exists {
		if _, ok := value.(bool); !ok {
			return fmt.Errorf("telemetry telemetry_stale 必须是布尔值")
		}
	}
	if value, exists := status["telemetry_sampled_at_ms"]; exists {
		timestamp, ok := value.(float64)
		if !ok || math.IsNaN(timestamp) || math.IsInf(timestamp, 0) ||
			timestamp < 0 || timestamp > 9.0e15 || math.Trunc(timestamp) != timestamp {
			return fmt.Errorf("telemetry telemetry_sampled_at_ms 必须是有限的非负整数")
		}
	}
	return nil
}

func newAgentCommandID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", fmt.Errorf("生成 Agent 命令 ID 失败: %w", err)
	}
	return hex.EncodeToString(id[:]), nil
}

func (a *App) queueAgentMihomoUpdate(machineCode, version, sha256sum string) error {
	machineCode = strings.TrimSpace(machineCode)
	version = strings.TrimSpace(version)
	sha256sum = strings.ToLower(strings.TrimSpace(sha256sum))
	if !regexp.MustCompile("^[A-Za-z0-9_-]{1,64}$").MatchString(machineCode) ||
		!regexp.MustCompile("^v[0-9]+\\.[0-9]+\\.[0-9]+$").MatchString(version) ||
		!regexp.MustCompile("^[a-f0-9]{64}$").MatchString(sha256sum) {
		return fmt.Errorf("机器码、版本号或 SHA-256 格式无效")
	}
	commandID, err := newAgentCommandID()
	if err != nil {
		return err
	}
	command := map[string]string{"id": commandID, "type": "update_mihomo", "version": version, "sha256": sha256sum}
	payload, err := json.Marshal(command)
	if err != nil {
		return fmt.Errorf("生成内核更新命令失败")
	}
	if err := a.store.QueueAuthorizedAgentCommand(machineCode, string(payload)); err != nil {
		if errors.Is(err, ErrAgentCommandPending) {
			return fmt.Errorf("该 Agent 已有待执行命令，请等待完成后重试")
		}
		return fmt.Errorf("Agent 未授权或保存内核更新命令失败: %w", err)
	}
	now := time.Now()
	a.publishBrowserEvent(map[string]any{"type": "agent.command.queued", "machine_code": machineCode, "command_id": command["id"], "command_type": command["type"], "version": version, "at": now.Unix(), "at_ms": now.UnixMilli()})
	return nil
}

// requireAgentSmartDNSControlCapability prevents SmartDNS-only commands from
// being queued for offline, legacy, or no-SmartDNS Agent images.
func (a *App) requireAgentSmartDNSControlCapability(machineCode string) error {
	settings, err := a.store.GetSettings()
	if err != nil {
		return fmt.Errorf("读取 Agent 状态失败: %w", err)
	}
	token := strings.TrimSpace(settings["agent_machine_"+machineCode])
	if token == "" || token == settings["agent_token"] {
		return fmt.Errorf("目标 Agent 未授权")
	}
	var status map[string]any
	if err := json.Unmarshal([]byte(settings["agent_status_"+machineCode]), &status); err != nil || status == nil {
		return fmt.Errorf("尚未收到目标 Agent 的有效能力心跳，暂不能执行 SmartDNS 操作")
	}
	receivedAt, ok := status["received_at"].(float64)
	if !ok || receivedAt <= 0 || receivedAt > 9.0e15 {
		return fmt.Errorf("目标 Agent 尚未上报有效心跳时间，暂不能执行 SmartDNS 操作")
	}
	age := time.Since(time.Unix(int64(receivedAt), 0))
	if age > 90*time.Second || age < -30*time.Second {
		return fmt.Errorf("目标 Agent 心跳已过期，请等待 Agent 重新上报后再执行 SmartDNS 操作")
	}
	if included, reported := status["smartdns_image_included"].(bool); !reported {
		return fmt.Errorf("目标 Agent 未上报 SmartDNS 镜像能力，请先升级 Agent")
	} else if !included {
		return fmt.Errorf("目标节点使用无 SmartDNS 镜像，不支持 SmartDNS 操作")
	}
	if status["smartdns_available"] != true {
		return fmt.Errorf("目标镜像包含 SmartDNS，但未检测到可用程序，不能执行操作")
	}
	if status["smartdns_control_supported"] != true {
		return fmt.Errorf("目标 Agent 版本不支持 SmartDNS 远程管理，请先升级 Agent")
	}
	return nil
}

func (a *App) queueAgentSmartDNSRead(machineCode string) error {
	machineCode = strings.TrimSpace(machineCode)
	if !regexp.MustCompile("^[A-Za-z0-9_-]{1,64}$").MatchString(machineCode) {
		return fmt.Errorf("机器码格式无效")
	}

	if err := a.requireAgentSmartDNSControlCapability(machineCode); err != nil {
		return err
	}

	commandID, err := newAgentCommandID()
	if err != nil {
		return err
	}
	command, marshalErr := json.Marshal(map[string]string{
		"id": commandID, "type": "read_smartdns_config",
	})
	if marshalErr != nil {
		return fmt.Errorf("生成 SmartDNS 读取命令失败: %w", marshalErr)
	}
	if err := a.store.QueueAgentSmartDNSReadCommand(machineCode, string(command)); err != nil {
		if errors.Is(err, ErrAgentCommandPending) {
			return fmt.Errorf("该 Agent 已有待执行命令，请等待完成后重试")
		}
		return fmt.Errorf("Agent 授权已失效或读取命令排队失败: %w", err)
	}
	now := time.Now()
	a.publishBrowserEvent(map[string]any{
		"type": "agent.command.queued", "machine_code": machineCode,
		"command_id": commandID, "command_type": "read_smartdns_config",
		"at": now.Unix(), "at_ms": now.UnixMilli(),
	})
	return nil
}

func (a *App) queueAgentSmartDNSEnabled(machineCode string, enabled bool) error {
	machineCode = strings.TrimSpace(machineCode)
	if !regexp.MustCompile("^[A-Za-z0-9_-]{1,64}$").MatchString(machineCode) {
		return fmt.Errorf("机器码格式无效")
	}
	settings, err := a.store.GetSettings()
	if err != nil { return fmt.Errorf("读取 Agent 状态失败: %w", err) }
	token := strings.TrimSpace(settings["agent_machine_"+machineCode])
	if token == "" || token == settings["agent_token"] { return fmt.Errorf("目标 Agent 未授权") }
	var receivedAt int64
	if statusRaw := settings["agent_status_"+machineCode]; statusRaw != "" {
		var latest map[string]any
		if json.Unmarshal([]byte(statusRaw), &latest) == nil {
			if value, ok := latest["received_at"].(float64); ok && value > 0 && value <= 9.0e15 { receivedAt = int64(value) }
		}
	}
	age := time.Since(time.Unix(receivedAt, 0))
	if receivedAt <= 0 || age > 90*time.Second || age < -30*time.Second {
		return fmt.Errorf("目标 Agent 离线或心跳已超时，不能切换 SmartDNS")
	}
	var status map[string]any
	if err := json.Unmarshal([]byte(settings["agent_status_"+machineCode]), &status); err != nil {
		return fmt.Errorf("读取节点 SmartDNS 能力状态失败")
	}
	if status["smartdns_available"] != true {
		return fmt.Errorf("目标节点未安装 SmartDNS；普通 Agent 镜像不支持此操作")
	}
	if status["smartdns_control_supported"] != true {
		return fmt.Errorf("目标节点已安装 SmartDNS，但 Agent 版本过旧，请先升级 Agent")
	}
	perClient := false
	if rawRouting := strings.TrimSpace(settings["smartdns_routing_config_"+machineCode]); rawRouting != "" {
		var routing SmartDNSRoutingConfig
		if err := json.Unmarshal([]byte(rawRouting), &routing); err != nil {
			return fmt.Errorf("SmartDNS 路由设置 JSON 无效: %w", err)
		}
		perClient = strings.EqualFold(strings.TrimSpace(routing.Mode), SmartDNSProxyModePerClient)
	}
	if enabled && !perClient && status["smartdns_domestic_listener"] != true {
		return fmt.Errorf("目标节点 SmartDNS 未配置完整的 UDP/TCP china-dot 6054 国内监听，不能启用")
	}
	config := strings.TrimSpace(settings["smartdns_config_"+machineCode])
	if enabled && config == "" && !perClient {
		return fmt.Errorf("该节点尚无已保存的 SmartDNS 配置，请先读取并保存 SmartDNS 配置")
	}
	if len(config) > 8<<10 { return fmt.Errorf("SmartDNS 配置超过 Agent 允许的 8 KiB 限制") }
	var ingressContract *SmartDNSAgentIngressContract
	if enabled && perClient {
		ingressContract, err = a.smartDNSIngressProvisioningContractForMachine(machineCode)
		if err != nil { return err }
		if ingressContract == nil { return fmt.Errorf("per-client SmartDNS 启用缺少 ingress contract") }
	}
	// Build routing for the requested state without persisting it before ACK.
	var generated string
	if perClient {
		generated, err = a.buildConfigForMachineWithSmartDNSOverrideAndPerClient(machineCode, &enabled, true)
	} else {
		generated, err = a.buildConfigForMachineWithSmartDNSOverride(machineCode, &enabled)
	}
	if err != nil { return fmt.Errorf("生成目标 SmartDNS 状态的节点配置失败: %w", err) }
	nodeConfig, err := a.store.GetNodeConfig(machineCode)
	if err != nil { return fmt.Errorf("读取节点配置失败: %w", err) }
	yml := generated
	if nodeConfig != nil && strings.TrimSpace(nodeConfig.YAML) != "" {
		saved, normalizeErr := normalizeAgentProxyConfig(nodeConfig.YAML)
		if normalizeErr != nil { return fmt.Errorf("校验节点 Mihomo 配置失败: %w", normalizeErr) }
		yml, err = mergeManagedProxySections(saved, generated)
		if err != nil { return fmt.Errorf("合并节点托管代理路由失败: %w", err) }
	}
	normalized, err := normalizeAgentProxyConfig(yml)
	if err != nil { return fmt.Errorf("校验节点 Mihomo 配置失败: %w", err) }
	yml = normalized
	if enabled && perClient {
		var routing SmartDNSRoutingConfig
		if err := json.Unmarshal([]byte(settings["smartdns_routing_config_"+machineCode]), &routing); err != nil {
			return fmt.Errorf("解析 per-client SmartDNS 路由设置失败: %w", err)
		}
		proxies, err := a.store.ListProxies()
		if err != nil { return fmt.Errorf("读取 per-client 代理列表失败: %w", err) }
		refs := make([]SmartDNSProxyRef, 0, len(proxies))
		for _, proxy := range proxies {
			owner := strings.TrimSpace(proxy.MachineCode)
			if owner == "__GLOBAL__" || owner == machineCode {
				refs = append(refs, SmartDNSProxyRef{Name: proxy.Name, Enabled: proxy.Enabled})
			}
		}
		var mappings []SmartDNSClientRuntimeMapping
		yml, config, mappings, err = buildSmartDNSPerClientRuntimeConfigsWithIngress(yml, routing, refs, ingressContract.IPv4Address, ingressContract.IPv6Address)
		if err != nil { return fmt.Errorf("生成 per-client SmartDNS 启用配置失败: %w", err) }
		if len(mappings) != len(ingressContract.ClientCIDRs) {
			return fmt.Errorf("per-client 代理映射与 ingress CIDR 数量不一致")
		}
		ingressContract.Mappings = smartDNSAgentIngressMappingsFromRuntime(mappings)
	}
	yml, err = applyAgentRuntimeDNS(yml, enabled, enabled)
	if err != nil { return fmt.Errorf("生成 SmartDNS 切换 DNS 配置失败: %w", err) }
	commandID, err := newAgentCommandID()
	if err != nil { return err }
	command := map[string]any{
		"id": commandID, "type": "set_smartdns_enabled", "enabled": enabled,
		"config": config, "mihomo_config": yml,
	}
	if ingressContract != nil {
		command["ingress_contract"] = ingressContract
	}
	payload, err := json.Marshal(command)
	if err != nil { return fmt.Errorf("生成 SmartDNS 启停命令失败: %w", err) }
	if err := a.store.QueueAuthorizedAgentCommand(machineCode, string(payload)); err != nil {
		if errors.Is(err, ErrAgentCommandPending) { return fmt.Errorf("该 Agent 已有待执行命令，请等待完成后重试") }
		return fmt.Errorf("保存 SmartDNS 启停命令失败: %w", err)
	}
	a.publishBrowserEvent(map[string]any{
		"type": "agent.command.queued", "machine_code": machineCode,
		"command_id": commandID, "command_type": "set_smartdns_enabled",
		"enabled": enabled, "at": time.Now().Unix(),
	})
	return nil
}

func (a *App) queueAgentSmartDNSConfig(machineCode, config string) error {
	machineCode = strings.TrimSpace(machineCode)
	if !regexp.MustCompile("^[A-Za-z0-9_-]{1,64}$").MatchString(machineCode) {
		return fmt.Errorf("机器码格式无效")
	}
	ingressContract, err := a.smartDNSIngressContractForMachine(machineCode)
	if err != nil {
		return err
	}
	if ingressContract != nil {
		return fmt.Errorf("per-client SmartDNS 配置必须通过主控生成的 Mihomo/SmartDNS 联合配置同步，不能单独排队")
	}
	if strings.TrimSpace(config) == "" || len(config) > 8<<10 {
		return fmt.Errorf("SmartDNS 配置不能为空且不能超过 8 KiB（Agent 安全限制）")
	}
	if err := a.requireAgentSmartDNSControlCapability(machineCode); err != nil {
		return err
	}

	commandID, err := newAgentCommandID()
	if err != nil {
		return err
	}
	command := map[string]any{"id": commandID, "type": "configure_smartdns", "config": config}
	if ingressContract != nil {
		command["ingress_contract"] = ingressContract
	}
	payload, err := json.Marshal(command)
	if err != nil {
		return fmt.Errorf("生成 SmartDNS 配置命令失败")
	}
	if err := a.store.QueueAgentSmartDNSCommand(machineCode, string(payload)); err != nil {
		if errors.Is(err, ErrAgentCommandPending) {
			return fmt.Errorf("该 Agent 已有待执行命令，请等待完成后重试")
		}
		return fmt.Errorf("原子保存 SmartDNS 配置和命令失败: %w", err)
	}
	a.publishBrowserEvent(map[string]any{"type": "agent.command.queued", "machine_code": machineCode, "command_id": command["id"], "command_type": command["type"], "at": time.Now().Unix()})
	return nil
}

// writeAgentWSJSON applies a bounded write deadline to every server-to-Agent
// frame. Without this, a slow or half-open peer can stall command/config handling
// indefinitely and make the control channel appear unresponsive.
func writeAgentWSJSON(conn *websocket.Conn, machineCode string, payload any) error {
	messageType := "unknown"
	switch message := payload.(type) {
	case map[string]any:
		if value, ok := message["type"].(string); ok {
			messageType = value
		}
	case map[string]string:
		if value, ok := message["type"]; ok {
			messageType = value
		}
	}
	if err := conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		fmt.Printf("agent_ws: set write deadline failed machine_code=%q message_type=%q: %s\n", machineCode, messageType, safeAgentWebSocketError("设置写入超时", err))
		return err
	}
	if err := conn.WriteJSON(payload); err != nil {
		fmt.Printf("agent_ws: write failed machine_code=%q message_type=%q: %s\n", machineCode, messageType, safeAgentWebSocketError("发送消息", err))
		return err
	}
	return nil
}

func sanitizeAgentWebSocketText(value string) string {
	detail := strings.TrimSpace(value)
	// Handle both plain key=value diagnostics and JSON-like quoted fields.
	detail = regexp.MustCompile(`(?i)(["']?(?:secret|token|password|api[_-]?key)["']?\s*[:=]\s*)("[^"\\]*(?:\\.[^"\\]*)*"|'[^'\\]*(?:\\.[^'\\]*)*'|[^"'[:space:],;}{]+)`).ReplaceAllString(detail, "$1\"[已隐藏]\"")
	// Authorization headers commonly carry credentials without a token key.
	detail = regexp.MustCompile(`(?i)(authorization\s*[:=]\s*bearer\s+)[A-Za-z0-9._~+/=-]+`).ReplaceAllString(detail, "$1[已隐藏]")
	detail = regexp.MustCompile(`([A-Za-z]:)?[/\\\\][^[:space:]\\"']+`).ReplaceAllString(detail, "[路径已隐藏]")
	detail = strings.Join(strings.Fields(detail), " ")
	if len(detail) > 600 {
		detail = detail[:600] + "…"
	}
	return detail
}

// sanitizeAgentStatusDiagnostics prevents Agent-provided error details from
// leaking credentials or local paths into persisted status, logs, and browser events.
func sanitizeAgentStatusDiagnostics(status map[string]any) {
	for _, key := range []string{"last_error", "traffic_error", "connections_error"} {
		if value, ok := status[key].(string); ok {
			status[key] = sanitizeAgentWebSocketText(value)
		}
	}
}

func safeAgentWebSocketError(operation string, err error) string {
	detail := "未知错误"
	if err != nil && strings.TrimSpace(err.Error()) != "" {
		detail = sanitizeAgentWebSocketText(err.Error())
	}
	return operation + "失败: " + detail
}

// shouldLogAgentTelemetry rate-limits successful receive diagnostics per Agent.
// It is independent from persistence throttling and never affects telemetry delivery.
func shouldLogAgentTelemetry(now, last time.Time, interval time.Duration) bool {
	return interval > 0 && (last.IsZero() || now.Sub(last) >= interval)
}

func (a *App) handleAgentWebSocket(w http.ResponseWriter, r *http.Request) {
	machineCode, err := a.agentMachineFromRequest(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}

	conn, err := agentWSUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return // The upgrader has already written the HTTP error response.
	}
	defer conn.Close()

	// Serialize session replacement with per-Agent command delivery/ACK. Without
	// this fence, a new socket could supersede the old generation after the old
	// socket passed its generation check but before it sent a command or persisted
	// an ACK. Keep lock ordering consistent: command lock, then agentWSMu.
	unlockCommand := a.lockAgentWSCommand(machineCode)

	// The credential may have been revoked after the initial JWT check but
	// before the WebSocket upgrade completed. Revalidate under the same lock
	// used by revocation before registering this socket: telemetry intentionally
	// relies on the registered session generation instead of querying PostgreSQL
	// for every frame.
	// The per-Agent lock fences revocation and replacement while this
	// credential lookup runs. Keep PostgreSQL reads outside the global session mutex.
	currentCode, authErr := a.agentMachineFromRequest(r)
	if authErr != nil || currentCode != machineCode {
		unlockCommand()
		closeAgentWebSocket(conn, "Agent binding is no longer authorized")
		return
	}
	a.agentWSMu.Lock()

	// A newly authenticated connection supersedes any older connection for the
	// same Agent. Older sockets may still be blocked in ReadJSON, so every
	// heartbeat must verify its generation before it can mutate persisted state.
	if a.agentWSGeneration == nil {
		a.agentWSGeneration = make(map[string]uint64)
	}
	a.agentWSGeneration[machineCode]++
	generation := a.agentWSGeneration[machineCode]
	if a.agentWSConnections == nil {
		a.agentWSConnections = make(map[string]*agentWSConnection)
	}
	// Detach the previous socket while holding the session mutex, but perform
	// the potentially blocking network close only after releasing the global lock.
	var previousConn *websocket.Conn
	if previous := a.agentWSConnections[machineCode]; previous != nil {
		previousConn = previous.conn
	}
	session := &agentWSConnection{conn: conn}
	a.agentWSConnections[machineCode] = session
	a.agentWSMu.Unlock()
	if previousConn != nil {
		closeAgentWebSocket(previousConn, "Agent connection superseded")
	}
	unlockCommand()
	defer func() {
		a.agentWSMu.Lock()
		if a.agentWSConnections[machineCode] == session {
			delete(a.agentWSConnections, machineCode)
		}
		a.agentWSMu.Unlock()
	}()
	// Keep the generation counter after disconnect to prevent an ABA reuse.

	conn.SetReadLimit(agentWSMaxMessageBytes)
	_ = conn.SetReadDeadline(time.Now().Add(agentWSHeartbeatTTL))
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(agentWSHeartbeatTTL))
	})

	if err := writeAgentWSJSON(conn, machineCode, map[string]any{
		"type":                   "welcome",
		"protocol":               1,
		"heartbeat_interval_sec": 30,
	}); err != nil {
		return
	}

	for {
		messageType, payload, readErr := conn.ReadMessage()
		if readErr != nil {
			if !websocket.IsCloseError(readErr, websocket.CloseNormalClosure, websocket.CloseGoingAway) {
				fmt.Printf("agent_ws: read failed machine_code=%q: %s\n", machineCode, safeAgentWebSocketError("读取消息", readErr))
			}
			return
		}
		if messageType != websocket.TextMessage {
			fmt.Printf("agent_ws: rejected non-text message machine_code=%q\n", machineCode)
			return
		}
		msg, decodeErr := decodeAgentWSMessage(payload)
		if decodeErr != nil {
			fmt.Printf("agent_ws: rejected ambiguous JSON machine_code=%q: %s\n", machineCode, safeAgentWebSocketError("解析消息", decodeErr))
			return
		}
		if msg.Type == "telemetry" {
			if err := validateAgentWSTelemetry(msg.Status); err != nil {
				_ = writeAgentWSJSON(conn, machineCode, map[string]string{"type": "error", "id": msg.ID, "message": err.Error()})
				continue
			}
			sanitizeAgentStatusDiagnostics(msg.Status)
			receivedAt := time.Now()
			telemetry := map[string]any{
				"upload_speed": msg.Status["upload_speed"],
				"download_speed": msg.Status["download_speed"],
				"connections": msg.Status["connections"],
				"upload_total": msg.Status["upload_total"],
				"download_total": msg.Status["download_total"],
				"traffic_error": msg.Status["traffic_error"],
				"connections_error": msg.Status["connections_error"],
				"telemetry_received_at_ms": receivedAt.UnixMilli(),
			}
			if stale, ok := msg.Status["telemetry_stale"].(bool); ok {
				telemetry["telemetry_stale"] = stale
			}
			if sampledAt, ok := msg.Status["telemetry_sampled_at_ms"]; ok {
				telemetry["telemetry_sampled_at_ms"] = sampledAt
			}
			// Serialize persisted state changes per Agent, not globally. Revocation
			// and session replacement take the same per-Agent lock before agentWSMu.
			// This keeps a node's heartbeat/telemetry snapshots ordered while allowing
			// unrelated nodes to proceed during PostgreSQL I/O.
			unlockNode := a.lockAgentWSCommand(machineCode)
			a.agentWSMu.Lock()
			if a.agentWSGeneration[machineCode] != generation || a.agentWSConnections[machineCode] != session {
				a.agentWSMu.Unlock()
				unlockNode()
				return
			}
			if a.agentTelemetrySeq == nil {
				a.agentTelemetrySeq = make(map[string]uint64)
			}
			a.agentTelemetrySeq[machineCode]++
			telemetryEventSeq := a.agentTelemetrySeq[machineCode]
			// The socket was authenticated at upgrade. Its generation/session
			// identity is the revocation fence; do not hit the credential store
			// for every 200ms telemetry frame. Heartbeats still revalidate tokens.
			// Keep the latest snapshot in the existing status record at most once
			// every 5 seconds.
			if a.agentTelemetryPersistAt == nil {
				a.agentTelemetryPersistAt = make(map[string]time.Time)
			}
			if a.agentTelemetryLogAt == nil {
				a.agentTelemetryLogAt = make(map[string]time.Time)
			}
			shouldPersist := receivedAt.Sub(a.agentTelemetryPersistAt[machineCode]) >= 5*time.Second
			shouldLog := shouldLogAgentTelemetry(receivedAt, a.agentTelemetryLogAt[machineCode], time.Minute)
			if shouldLog {
				a.agentTelemetryLogAt[machineCode] = receivedAt
			}
			if shouldPersist {
				// Throttle failed persistence attempts too; a database outage must
				// not turn every 200ms frame into another database read/write.
				a.agentTelemetryPersistAt[machineCode] = receivedAt
			}
			a.agentWSMu.Unlock()
			if shouldLog {
				fmt.Printf("agent_ws: telemetry received machine_code=%q upload_speed=%v download_speed=%v upload_total=%v download_total=%v connections=%v stale=%v traffic_error=%q connections_error=%q\n",
					machineCode, telemetry["upload_speed"], telemetry["download_speed"], telemetry["upload_total"], telemetry["download_total"], telemetry["connections"], telemetry["telemetry_stale"], telemetry["traffic_error"], telemetry["connections_error"])
			}
			if shouldPersist {
				settings, settingsErr := a.store.GetSettings()
				if settingsErr != nil {
					fmt.Printf("agent_ws: telemetry snapshot read failed machine_code=%q: %s\n", machineCode, safeAgentWebSocketError("读取统计快照", settingsErr))
				} else {
					var saved map[string]any
					raw := strings.TrimSpace(settings["agent_status_"+machineCode])
					if raw != "" {
						if unmarshalErr := json.Unmarshal([]byte(raw), &saved); unmarshalErr != nil {
							fmt.Printf("agent_ws: telemetry snapshot decode failed machine_code=%q: %s\n", machineCode, safeAgentWebSocketError("解析已有统计快照", unmarshalErr))
						}
					}
					if saved == nil {
						saved = make(map[string]any)
					}
					for key, value := range telemetry { saved[key] = value }
					// Persist server receive time separately from the Agent's sample clock
					// so dashboard freshness is not affected by remote clock skew.
					saved["telemetry_received_at_ms"] = receivedAt.UnixMilli()
					payload, marshalErr := json.Marshal(saved)
					if marshalErr != nil {
						fmt.Printf("agent_ws: telemetry snapshot encode failed machine_code=%q: %s\n", machineCode, safeAgentWebSocketError("序列化统计快照", marshalErr))
					} else if updateErr := a.store.UpdateSettings(map[string]string{"agent_status_"+machineCode: string(payload)}); updateErr != nil {
						fmt.Printf("agent_ws: telemetry snapshot persistence failed machine_code=%q: %s\n", machineCode, safeAgentWebSocketError("保存统计快照", updateErr))
					}
				}
			}
			unlockNode()
			a.publishBrowserEvent(map[string]any{"type": "agent.telemetry.updated", "machine_code": machineCode, "event_seq": telemetryEventSeq, "received_at_ms": receivedAt.UnixMilli(), "status": telemetry})
			_ = conn.SetReadDeadline(time.Now().Add(agentWSHeartbeatTTL))
			continue
		}
		if msg.Type != "heartbeat" {
			if msg.Type == "config.request" {
				fmt.Printf("agent_ws: config request machine_code=%q id=%q client_sha256=%q\n", machineCode, msg.ID, msg.ConfigHash)
			} else {
				fmt.Printf("agent_ws: request received machine_code=%q type=%q id=%q\n", machineCode, msg.Type, msg.ID)
			}
		}
		if msg.Type == "config.request" || msg.Type == "config.ack" || msg.Type == "config.activated" || msg.Type == "command.request" || msg.Type == "command.ack" {
			// Serialize each node's operation with revocation, but never hold the
			// process-wide session mutex across credential or configuration DB I/O.
			unlockNode := a.lockAgentWSCommand(machineCode)
			a.agentWSMu.Lock()
			stale := a.agentWSGeneration[machineCode] != generation
			a.agentWSMu.Unlock()
			if stale {
				unlockNode()
				_ = writeAgentWSJSON(conn, machineCode, map[string]string{"type": "error", "id": msg.ID, "message": "Agent WebSocket 连接已被更新连接取代"})
				return
			}
			authorizedCode, authErr := a.agentMachineFromRequest(r)
			if authErr != nil || authorizedCode != machineCode {
				unlockNode()
				_ = writeAgentWSJSON(conn, machineCode, map[string]string{"type": "error", "id": msg.ID, "message": "Agent 未授权或授权已失效"})
				return
			}
			switch msg.Type {
			case "config.request":
				err = a.sendAgentWSConfig(conn, machineCode, msg.ID, msg.ConfigHash, msg.SmartDNSHash)
			case "config.ack":
				err = a.ackAgentWSConfig(machineCode, msg)
			case "config.activated":
				err = a.ackAgentWSActivated(machineCode, msg)
			case "command.request":
				err = a.sendAgentWSCommand(conn, machineCode, msg.ID)
			case "command.ack":
				err = a.ackAgentWSCommand(machineCode, msg.ID, msg.CommandStatus, msg.Message, msg.Config)
			}
			unlockNode()
			if err != nil {
				operation := "处理 Agent WebSocket 请求"
				if msg.Type == "config.request" {
					operation = "读取节点配置"
				} else if msg.Type == "command.request" {
					operation = "读取待执行命令"
				}
				message := safeAgentWebSocketError(operation, err)
				fmt.Printf("agent_ws: request failed machine_code=%q type=%q id=%q: %s\n", machineCode, msg.Type, msg.ID, message)
				_ = writeAgentWSJSON(conn, machineCode, map[string]string{"type": "error", "id": msg.ID, "message": message})
				continue
			}
			if msg.Type == "command.ack" {
				if err := writeAgentWSJSON(conn, machineCode, map[string]any{"type": "command.acknowledged", "id": msg.ID, "ok": true}); err != nil {
					return
				}
			}
			if msg.Type == "config.ack" {
				if err := writeAgentWSJSON(conn, machineCode, map[string]any{"type":"config.acknowledged","id":msg.ID,"config_generation":msg.ConfigGeneration,"ok":true}); err != nil { return }
			}
			if msg.Type == "config.activated" {
				if err := writeAgentWSJSON(conn, machineCode, map[string]any{"type":"config.activated.acknowledged","id":msg.ID,"config_generation":msg.ConfigGeneration,"ok":true}); err != nil { return }
			}
			continue
		}
		if msg.Type != "heartbeat" || msg.Status == nil {
			_ = writeAgentWSJSON(conn, machineCode, map[string]string{"type": "error", "id": msg.ID, "message": "不支持的 WebSocket 消息类型"})
			continue
		}
		if err := validateAgentWSStatus(msg.Status); err != nil {
			_ = writeAgentWSJSON(conn, machineCode, map[string]string{
				"type":    "error",
				"id":      msg.ID,
				"message": err.Error(),
			})
			continue
		}
		sanitizeAgentStatusDiagnostics(msg.Status)
		receivedAt := time.Now()
		msg.Status["received_at"] = receivedAt.Unix()
		payload, marshalErr := json.Marshal(msg.Status)
		if marshalErr != nil {
			return
		}
		now := strconv.FormatInt(receivedAt.Unix(), 10)
		// Serialize this Agent's heartbeat with its telemetry persistence and
		// revocation/session replacement, but never hold the global session mutex
		// while PostgreSQL performs a potentially blocking write.
		unlockNode := a.lockAgentWSCommand(machineCode)
		// Revocation and session replacement also take unlockNode first, so
		// credential lookup can safely happen without holding the global mutex.
		// This avoids blocking unrelated Agents on a PostgreSQL read.
		authorizedCode, authErr := a.agentMachineFromRequest(r)
		a.agentWSMu.Lock()
		if a.agentWSGeneration[machineCode] != generation {
			a.agentWSMu.Unlock()
			unlockNode()
			_ = writeAgentWSJSON(conn, machineCode, map[string]string{
				"type":    "error",
				"id":      msg.ID,
				"message": "Agent WebSocket 连接已被更新连接取代",
			})
			return
		}
		// Revalidate credentials for heartbeats as well as config/command
		// operations. The per-Agent lock fences revocation while this lookup runs.
		if authErr != nil || authorizedCode != machineCode {
			a.agentWSMu.Unlock()
			unlockNode()
			_ = writeAgentWSJSON(conn, machineCode, map[string]string{
				"type":    "error",
				"id":      msg.ID,
				"message": "Agent 未授权或授权已失效",
			})
			return
		}
		if a.agentHeartbeatAt == nil {
			a.agentHeartbeatAt = make(map[string]int64)
		}
		if receivedAt.UnixNano() < a.agentHeartbeatAt[machineCode] {
			a.agentWSMu.Unlock()
			unlockNode()
			_ = writeAgentWSJSON(conn, machineCode, map[string]string{
				"type":    "error",
				"id":      msg.ID,
				"message": "已忽略较旧的 Agent 心跳",
			})
			continue
		}
		a.agentWSMu.Unlock()
		if err := a.store.UpdateSettings(map[string]string{
			"agent_lastseen_" + machineCode: now,
			"agent_status_" + machineCode:   string(payload),
		}); err != nil {
			unlockNode()
			_ = writeAgentWSJSON(conn, machineCode, map[string]string{
				"type":    "error",
				"id":      msg.ID,
				"message": "保存 Agent 心跳失败",
			})
			continue
		}
		a.agentWSMu.Lock()
		a.agentHeartbeatAt[machineCode] = receivedAt.UnixNano()
		a.agentWSMu.Unlock()
		unlockNode()
		a.publishBrowserEvent(map[string]any{"type": "agent.status.updated", "machine_code": machineCode, "last_seen": receivedAt.Unix(), "server_time": time.Now().Unix(), "status": msg.Status})
		_ = conn.SetReadDeadline(time.Now().Add(agentWSHeartbeatTTL))
		if err := writeAgentWSJSON(conn, machineCode, map[string]any{
			"type": "heartbeat.ack",
			"id":   msg.ID,
			"ok":   true,
		}); err != nil {
			return
		}
	}
}

// sendAgentWSConfig returns only the configuration assigned to the authenticated machine.
func (a *App) sendAgentWSConfig(conn *websocket.Conn, machineCode, requestID, clientHash, clientSmartDNSHash string) error {
	ingressContract, readinessErr := a.smartDNSIngressContractForMachine(machineCode)
	usedProvisioningContract := false
	if readinessErr != nil {
		// config.request is also the recovery channel after an Agent restart.
		// Fall back only to the host-provisioning gate; the Agent's joint
		// transaction must still bind the exact SmartDNS sockets and pass DNS
		// probes before committing. Host source-IP/firewall/CIDR gates stay intact.
		provisioning, provisionErr := a.smartDNSIngressProvisioningContractForMachine(machineCode)
		if provisionErr != nil {
			return fmt.Errorf("per-client runtime readiness failed (%v); host ingress provisioning gate also failed: %w", readinessErr, provisionErr)
		}
		if provisioning == nil {
			return readinessErr
		}
		ingressContract = provisioning
		usedProvisioningContract = true
	}
	if ingressContract != nil {
		settings, settingsErr := a.store.GetSettings()
		if settingsErr != nil { return settingsErr }
		if strings.EqualFold(strings.TrimSpace(settings["smartdns_enabled_"+machineCode]), "false") {
			return fmt.Errorf("该 Agent 已显式禁用 SmartDNS，拒绝发布 per-client 配置")
		}
	}
	nodeConfig, err := a.store.GetNodeConfig(machineCode)
	if err != nil {
		return err
	}
	yml := ""
	if nodeConfig != nil {
		// Preserve the exact persisted bytes for compare-and-swap and hashing.
		// Trimming here makes the expected snapshot differ from the DB value when
		// the YAML has a trailing newline, causing every normalization to conflict.
		yml = nodeConfig.YAML
	}
	if strings.TrimSpace(yml) == "" {
		if ingressContract != nil {
			yml, err = a.buildConfigForMachineWithSmartDNSOverrideAndPerClient(machineCode, nil, true)
		} else {
			yml, err = a.BuildConfigForMachine(machineCode)
		}
		if err != nil {
			return err
		}
	}
	// Repair stale persisted node configs before hashing/sending; otherwise the Agent
	// would keep receiving the controller's local listener configuration instead of the Agent's transparent-only configuration.
	normalized, normalizeErr := normalizeAgentProxyConfig(yml)
	if normalizeErr != nil {
		return normalizeErr
	}
	if normalized != yml {
		updated, saveErr := a.store.SaveNodeConfigIfUnchanged(machineCode, yml, normalized)
		if saveErr != nil {
			return saveErr
		}
		if updated {
			yml = normalized
		} else {
			// A concurrent operator save is newer than this normalization snapshot.
			latest, readErr := a.store.GetNodeConfig(machineCode)
			if readErr != nil {
				return readErr
			}
			if latest == nil || strings.TrimSpace(latest.YAML) == "" {
				return fmt.Errorf("并发更新后节点配置不存在")
			}
			// A concurrent operator edit may itself reintroduce an unpublished
			// proxy listener. Never send that snapshot without re-validating it.
			latestNormalized, latestNormalizeErr := normalizeAgentProxyConfig(latest.YAML)
			if latestNormalizeErr != nil {
				return fmt.Errorf("并发更新后的节点配置规范化失败: %w", latestNormalizeErr)
			}
			if latestNormalized != latest.YAML {
				return fmt.Errorf("节点配置在规范化期间发生并发更新；为避免下发未规范化配置，请重试同步")
			}
			yml = latest.YAML
		}
	}

	generatedPerClientSmartDNS := ""
	if ingressContract != nil {
		rawRouting, readErr := a.store.GetSetting("smartdns_routing_config_" + machineCode)
		if readErr != nil {
			return fmt.Errorf("读取 per-client SmartDNS 路由设置失败: %w", readErr)
		}
		var routing SmartDNSRoutingConfig
		if err := json.Unmarshal([]byte(rawRouting), &routing); err != nil {
			return fmt.Errorf("解析 per-client SmartDNS 路由设置失败: %w", err)
		}
		proxies, err := a.store.ListProxies()
		if err != nil {
			return fmt.Errorf("读取 per-client 代理列表失败: %w", err)
		}
		refs := make([]SmartDNSProxyRef, 0, len(proxies))
		for _, proxy := range proxies {
			owner := strings.TrimSpace(proxy.MachineCode)
			if owner == "__GLOBAL__" || owner == machineCode {
				refs = append(refs, SmartDNSProxyRef{Name: proxy.Name, Enabled: proxy.Enabled})
			}
		}
		var mappings []SmartDNSClientRuntimeMapping
		yml, generatedPerClientSmartDNS, mappings, err = buildSmartDNSPerClientRuntimeConfigsWithIngress(yml, routing, refs, ingressContract.IPv4Address, ingressContract.IPv6Address)
		if err != nil {
			return fmt.Errorf("生成 per-client Mihomo/SmartDNS 联合运行配置失败: %w", err)
		}
		if len(mappings) != len(ingressContract.ClientCIDRs) {
			return fmt.Errorf("per-client 路由映射与已验收 ingress CIDR 数量不一致")
		}
		ingressContract.Mappings = smartDNSAgentIngressMappingsFromRuntime(mappings)
	}

	// SmartDNS is a runtime capability, not part of the saved node configuration.
	// Healthy runtimes use the full listener-ready contract. If the runtime is
	// unhealthy, the host-only provisioning contract above lets this transaction
	// repair it without relaxing the physical ingress readiness gate.
	domesticListener, domesticReported := a.agentSmartDNSDomesticListenerStatus(machineCode)
	smartDNSHealthy := a.agentHasHealthySmartDNS(machineCode)
	if ingressContract != nil && !smartDNSHealthy && !usedProvisioningContract {
		// A fresh host attestation is still mandatory, but an unhealthy local
		// resolver must be repairable through this same WebSocket config path.
		// Do not use the full listener-ready contract until the Agent reports
		// healthy again; its transaction verifies the candidate before commit.
		provisioning, provisionErr := a.smartDNSIngressProvisioningContractForMachine(machineCode)
		if provisionErr != nil {
			return fmt.Errorf("per-client SmartDNS runtime is unhealthy and host ingress provisioning is not ready: %w", provisionErr)
		}
		if provisioning == nil {
			return fmt.Errorf("per-client SmartDNS mode changed while preparing runtime recovery; retry config sync")
		}
		ingressContract = provisioning
		usedProvisioningContract = true
	}
	if ingressContract != nil {
		yml, err = applyAgentRuntimeDNS(yml, true, true)
	} else if domesticReported {
		yml, err = applyAgentRuntimeDNS(yml, smartDNSHealthy, domesticListener)
	} else {
		yml, err = applyAgentRuntimeDNS(yml, smartDNSHealthy)
	}
	if err != nil {
		return err
	}
	// Capability-aware delivery: only a node that has authenticated and
	// reported the RouterOS runtime marker receives a TUN-disabled payload.
	// Keep the saved node YAML unchanged; this is a per-node runtime projection.
	settings, settingsErr := a.store.GetSettings()
	if settingsErr != nil {
		return fmt.Errorf("读取 Agent 运行能力失败: %w", settingsErr)
	}
	runtimeStatus, capabilityErr := decodeAgentRuntimeCapabilitySnapshot(settings["agent_status_"+machineCode])
	if capabilityErr != nil {
		return fmt.Errorf("Agent 运行能力快照无效，拒绝下发配置: %w", capabilityErr)
	}
	yml, err = applyAgentRuntimeCapabilities(yml, runtimeStatus)
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(yml))
	hash := hex.EncodeToString(sum[:])
	// A controller-managed SmartDNS document participates in the same
	// compare-and-sync decision as Mihomo. If no managed document exists,
	// preserve the legacy Agent-local SmartDNS behavior.
	smartDNSYAML, smartDNSErr := a.store.GetSetting("smartdns_config_" + machineCode)
	if smartDNSErr != nil && smartDNSErr != sql.ErrNoRows {
		return fmt.Errorf("读取主控端 SmartDNS 配置失败: %w", smartDNSErr)
	}
	if smartDNSErr == sql.ErrNoRows {
		smartDNSYAML = ""
	}
	// An Agent image without the SmartDNS runtime must never receive a
	// controller-managed SmartDNS document. BuildConfigForMachine has already
	// projected Mihomo onto encrypted fallback resolvers for this capability;
	// sending the stale managed SmartDNS payload alongside it would make the
	// Agent reject the otherwise valid configuration transaction.
	smartDNSUnsupported := false
	if available, reported := runtimeStatus["smartdns_available"].(bool); reported && !available {
		smartDNSUnsupported = true
	}
	if smartDNSUnsupported && ingressContract != nil {
		return fmt.Errorf("Agent 镜像不支持 SmartDNS，拒绝发布 per-client ingress 配置")
	}
	if ingressContract != nil {
		smartDNSYAML = generatedPerClientSmartDNS
	} else if smartDNSUnsupported {
		smartDNSYAML = ""
	}
	if len(smartDNSYAML) > 8<<10 {
		return fmt.Errorf("主控端 SmartDNS 配置超过 8 KiB 限制")
	}
	smartDNSHash := ""
	if strings.TrimSpace(smartDNSYAML) != "" {
		smartSum := sha256.Sum256([]byte(smartDNSYAML))
		smartDNSHash = hex.EncodeToString(smartSum[:])
	}
	if err := a.store.UpdateSettings(map[string]string{"agent_config_requested_at_" + machineCode: strconv.FormatInt(time.Now().Unix(), 10)}); err != nil {
		return err
	}
	generationSettings, err := a.store.GetSettings()
	if err != nil {
		return fmt.Errorf("读取 Agent 配置 generation 失败: %w", err)
	}
	generationKey := "agent_config_generation_" + machineCode
	currentGeneration := uint64(0)
	if raw := strings.TrimSpace(generationSettings[generationKey]); raw != "" {
		currentGeneration, err = strconv.ParseUint(raw, 10, 64)
		if err != nil {
			return fmt.Errorf("Agent 配置 generation 已损坏，拒绝继续下发: %w", err)
		}
	}
	if currentGeneration == ^uint64(0) {
		return fmt.Errorf("Agent 配置 generation 已耗尽")
	}
	configGeneration := currentGeneration + 1
	pendingTransaction := map[string]any{
		"id": requestID, "generation": configGeneration, "desired_sha256": hash,
		"smartdns_sha256": smartDNSHash, "state": "pending", "issued_at": time.Now().Unix(),
	}
	pendingJSON, err := json.Marshal(pendingTransaction)
	if err != nil {
		return err
	}
	if err := a.store.UpdateSettings(map[string]string{
		generationKey: strconv.FormatUint(configGeneration, 10),
		"agent_config_transaction_" + machineCode: string(pendingJSON),
	}); err != nil {
		return fmt.Errorf("持久化 Agent 配置事务失败: %w", err)
	}
	if ingressContract == nil && clientHash == hash && (smartDNSHash == "" || clientSmartDNSHash == smartDNSHash) {
		if err := writeAgentWSJSON(conn, machineCode, map[string]any{
			"type": "config.unchanged", "id": requestID, "sha256": hash,
			"smartdns_sha256": smartDNSHash, "config_generation": configGeneration,
		}); err != nil {
			return fmt.Errorf("发送配置未变更确认失败: %w", err)
		}
		fmt.Printf("agent_ws: config unchanged machine_code=%q request_id=%q sha256=%s smartdns_sha256=%s\n", machineCode, requestID, hash, smartDNSHash)
		return nil
	}
	payload := map[string]any{"type": "config.sync", "id": requestID, "sha256": hash, "yaml": yml, "config_generation": configGeneration}
	if smartDNSHash != "" {
		payload["smartdns_sha256"] = smartDNSHash
		payload["smartdns_yaml"] = smartDNSYAML
	}
	if ingressContract != nil {
		if strings.TrimSpace(smartDNSYAML) == "" {
			return fmt.Errorf("per-client ingress 已就绪，但缺少主控托管的 SmartDNS 配置；拒绝只发布 Mihomo 配置")
		}
		payload["ingress_contract"] = ingressContract
	}
	if err := writeAgentWSJSON(conn, machineCode, payload); err != nil {
		return fmt.Errorf("发送配置失败: %w", err)
	}
	fmt.Printf("agent_ws: config delivered machine_code=%q request_id=%q bytes=%d sha256=%s smartdns_bytes=%d smartdns_sha256=%s\n", machineCode, requestID, len(yml), hash, len(smartDNSYAML), smartDNSHash)
	return nil
}


type agentWSConfigTransaction struct {
	ID             string `json:"id"`
	Generation     uint64 `json:"generation"`
	DesiredSHA256  string `json:"desired_sha256"`
	SmartDNSSHA256 string `json:"smartdns_sha256"`
	State          string `json:"state"`
	ApplyState     string `json:"apply_state,omitempty"`
	RollbackState  string `json:"rollback_state,omitempty"`
	AppliedSHA256  string `json:"applied_sha256,omitempty"`
	SmartDNSAppliedSHA256 string `json:"smartdns_applied_sha256,omitempty"`
	Message        string `json:"message,omitempty"`
	ServerReceivedAt int64 `json:"server_received_at,omitempty"`
	ActivatedAt int64 `json:"activated_at,omitempty"`
}

func (a *App) ackAgentWSConfig(machineCode string, msg agentWSMessage) error {
	if strings.TrimSpace(msg.ID) == "" || msg.ConfigGeneration == 0 {
		return fmt.Errorf("配置事务 ACK 缺少 request ID 或 generation")
	}
	if msg.ApplyState != "applied" && msg.ApplyState != "unchanged" && msg.ApplyState != "failed" {
		return fmt.Errorf("配置事务 ACK 状态无效")
	}
	if msg.RollbackState != "none" && msg.RollbackState != "succeeded" && msg.RollbackState != "failed" && msg.RollbackState != "not_reported" {
		return fmt.Errorf("配置事务回滚状态无效")
	}
	validHash := func(value string, allowEmpty bool) bool {
		if value == "" { return allowEmpty }
		decoded, err := hex.DecodeString(value)
		return err == nil && len(decoded) == 32 && value == strings.ToLower(value)
	}
	if !validHash(msg.AppliedSHA256, msg.ApplyState == "failed") ||
		!validHash(msg.SmartDNSAppliedSHA256, true) || len(msg.Message) > 2048 {
		return fmt.Errorf("配置事务 ACK 摘要或消息无效")
	}
	settings, err := a.store.GetSettings()
	if err != nil { return err }
	key := "agent_config_transaction_" + machineCode
	var transaction agentWSConfigTransaction
	if err := json.Unmarshal([]byte(settings[key]), &transaction); err != nil {
		return fmt.Errorf("当前 Agent 没有有效的待确认配置事务")
	}
	if transaction.ID != msg.ID || transaction.Generation != msg.ConfigGeneration {
		return fmt.Errorf("配置事务 ACK 已过期或不匹配")
	}
	if transaction.State == "applied" || transaction.State == "activated" || transaction.State == "failed" {
		if transaction.ApplyState == msg.ApplyState && transaction.RollbackState == msg.RollbackState &&
			transaction.AppliedSHA256 == msg.AppliedSHA256 && transaction.SmartDNSAppliedSHA256 == msg.SmartDNSAppliedSHA256 {
			return nil
		}
		return fmt.Errorf("同一配置事务收到冲突的重复 ACK")
	}
	if transaction.State != "pending" {
		return fmt.Errorf("配置事务不处于待确认状态")
	}
	if msg.ApplyState == "failed" {
		if msg.RollbackState == "none" {
			return fmt.Errorf("配置应用失败时必须明确报告回滚结果")
		}
	} else {
		if msg.RollbackState != "none" {
			return fmt.Errorf("配置应用成功时回滚状态必须为 none")
		}
		if msg.AppliedSHA256 != transaction.DesiredSHA256 {
			return fmt.Errorf("Agent 已应用摘要与主控期望摘要不一致")
		}
		if transaction.SmartDNSSHA256 != msg.SmartDNSAppliedSHA256 {
			return fmt.Errorf("Agent SmartDNS 应用摘要与主控期望摘要不一致")
		}
	}
	transaction.State = "applied"
	if msg.ApplyState == "failed" {
		transaction.State = "failed"
	}
	transaction.ApplyState = msg.ApplyState
	transaction.RollbackState = msg.RollbackState
	transaction.AppliedSHA256 = msg.AppliedSHA256
	transaction.SmartDNSAppliedSHA256 = msg.SmartDNSAppliedSHA256
	transaction.Message = sanitizeAgentWebSocketText(msg.Message)
	transaction.ServerReceivedAt = time.Now().Unix()
	encoded, err := json.Marshal(transaction)
	if err != nil { return err }
	if err := a.store.UpdateSettings(map[string]string{key: string(encoded)}); err != nil {
		return fmt.Errorf("持久化配置事务 ACK 失败: %w", err)
	}
	a.publishBrowserEvent(map[string]any{
		"type": "agent.config.updated", "machine_code": machineCode,
		"generation": transaction.Generation, "request_id": transaction.ID,
		"state": transaction.ApplyState, "rollback_state": transaction.RollbackState,
		"desired_sha256": transaction.DesiredSHA256, "applied_sha256": transaction.AppliedSHA256,
		"server_received_at": transaction.ServerReceivedAt,
	})
	return nil
}

// ackAgentWSActivated persists the Agent's post-readiness receipt. The caller
// has already authenticated and serialized this machine's WebSocket session.
func (a *App) ackAgentWSActivated(machineCode string, msg agentWSMessage) error {
	if strings.TrimSpace(msg.ID) == "" || msg.ConfigGeneration == 0 {
		return fmt.Errorf("Activated receipt 缺少 request ID 或 generation")
	}
	validHash := func(value string, optional bool) bool {
		if value == "" {
			return optional
		}
		decoded, err := hex.DecodeString(value)
		return err == nil && len(decoded) == 32 && value == strings.ToLower(value)
	}
	if !validHash(msg.AppliedSHA256, false) || !validHash(msg.SmartDNSAppliedSHA256, true) {
		return fmt.Errorf("Activated receipt digest 无效")
	}
	settings, err := a.store.GetSettings()
	if err != nil {
		return err
	}
	key := "agent_config_transaction_" + machineCode
	var transaction agentWSConfigTransaction
	if err := json.Unmarshal([]byte(settings[key]), &transaction); err != nil {
		return fmt.Errorf("当前 Agent 没有可激活的配置事务")
	}
	if transaction.ID != msg.ID || transaction.Generation != msg.ConfigGeneration ||
		transaction.DesiredSHA256 != msg.AppliedSHA256 || transaction.SmartDNSSHA256 != msg.SmartDNSAppliedSHA256 ||
		transaction.ApplyState != "applied" || transaction.AppliedSHA256 != msg.AppliedSHA256 ||
		transaction.SmartDNSAppliedSHA256 != msg.SmartDNSAppliedSHA256 {
		return fmt.Errorf("Activated receipt 与已确认 Apply 快照不匹配")
	}
	if transaction.State == "activated" {
		return nil
	}
	if transaction.State != "applied" {
		return fmt.Errorf("只有 Applied 状态事务可以进入 Activated")
	}
	transaction.State = "activated"
	transaction.ActivatedAt = time.Now().Unix()
	encoded, err := json.Marshal(transaction)
	if err != nil {
		return err
	}
	if err := a.store.UpdateSettings(map[string]string{key: string(encoded)}); err != nil {
		return fmt.Errorf("持久化 Activated 状态失败: %w", err)
	}
	a.publishBrowserEvent(map[string]any{
		"type": "agent.config.updated", "machine_code": machineCode,
		"generation": transaction.Generation, "request_id": transaction.ID,
		"state": "activated", "desired_sha256": transaction.DesiredSHA256,
		"applied_sha256": transaction.AppliedSHA256, "activated_at": transaction.ActivatedAt,
	})
	return nil
}

// sendAgentWSCommand redelivers the persisted pending command until an ACK is stored.
// lockAgentWSCommand serializes commands for one Agent while allowing
// unrelated nodes to execute and acknowledge commands concurrently.
type agentWSCommandLock struct {
	mu   sync.Mutex
	refs int
}

// lockAgentWSCommand serializes commands for one Agent while allowing unrelated
// Agents to proceed independently. References include both holders and waiters,
// so an idle lock can be safely removed without splitting a node's lock domain.
func (a *App) lockAgentWSCommand(machineCode string) func() {
	a.agentWSCommandMu.Lock()
	if a.agentWSCommandLocks == nil {
		a.agentWSCommandLocks = make(map[string]*agentWSCommandLock)
	}
	lock := a.agentWSCommandLocks[machineCode]
	if lock == nil {
		lock = &agentWSCommandLock{}
		a.agentWSCommandLocks[machineCode] = lock
	}
	lock.refs++
	a.agentWSCommandMu.Unlock()

	lock.mu.Lock()
	return func() {
		lock.mu.Unlock()
		a.agentWSCommandMu.Lock()
		lock.refs--
		if lock.refs == 0 && a.agentWSCommandLocks[machineCode] == lock {
			delete(a.agentWSCommandLocks, machineCode)
		}
		a.agentWSCommandMu.Unlock()
	}
}

func (a *App) sendAgentWSCommand(conn *websocket.Conn, machineCode, requestID string) error {
	settings, err := a.store.GetSettings()
	if err != nil {
		return err
	}
	raw := strings.TrimSpace(settings["agent_command_"+machineCode])
	if raw == "" {
		return writeAgentWSJSON(conn, machineCode, map[string]any{"type": "command.none", "id": requestID})
	}
	var command map[string]any
	if err := json.Unmarshal([]byte(raw), &command); err != nil {
		return fmt.Errorf("解析待执行命令失败: %w", err)
	}
	if err := writeAgentWSJSON(conn, machineCode, map[string]any{"type": "command.deliver", "id": requestID, "command": command}); err != nil {
		return fmt.Errorf("发送待执行命令失败: %w", err)
	}
	fmt.Printf("agent_ws: command delivered machine_code=%q request_id=%q command_id=%v command_type=%v\n", machineCode, requestID, command["id"], command["type"])
	return nil
}

// ackAgentWSCommand persists an ACK only for the currently pending command.
// Duplicate ACKs are accepted only when the prior result has the same command ID.
func (a *App) ackAgentWSCommand(machineCode, commandID, status, message, config string) error {
	if strings.TrimSpace(commandID) == "" || (status != "success" && status != "failed") || len(message) > 2048 {
		return fmt.Errorf("命令 ID、状态或结果消息无效")
	}
	// Treat Agent-provided command output as untrusted: redact credentials and
	// local filesystem paths before persisting it or publishing it to the UI.
	message = sanitizeAgentWebSocketText(message)
	if len(config) > 8<<10 { return fmt.Errorf("Agent 返回的 SmartDNS 配置超过 8 KiB") }
	_, matched, err := a.store.AckAgentCommandWithConfig(machineCode, commandID, status, message, config, time.Now().Unix())
	if err != nil {
		return fmt.Errorf("原子保存命令结果失败: %w", err)
	}
	if !matched {
		return fmt.Errorf("命令已被替换或不存在")
	}
	fmt.Printf("agent_ws: command ack persisted machine_code=%q command_id=%q status=%q message=%q\n", machineCode, commandID, status, message)
	now := time.Now()
	a.publishBrowserEvent(map[string]any{"type": "agent.command.updated", "machine_code": machineCode, "command_id": commandID, "status": status, "message": message, "at": now.Unix(), "at_ms": now.UnixMilli()})
	return nil
}
