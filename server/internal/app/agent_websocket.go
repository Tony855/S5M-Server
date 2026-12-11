package app

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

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
	command := map[string]string{"id": commandID, "type": "configure_smartdns", "config": config}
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
