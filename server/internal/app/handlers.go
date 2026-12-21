package app

import (
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"gopkg.in/yaml.v3"
)


func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	slog.Error("API 报错", "code", code, "msg", msg)
	writeJSON(w, code, map[string]string{"error": msg})
}

const maxJSONRequestBody = 2 << 20

var errRequestBodyTooLarge = errors.New("请求体超过大小限制")

func decodeLimited(r *http.Request, maxBytes int64, sizeLabel string, v any) error {
	if maxBytes <= 0 {
		return errors.New("请求体大小限制无效")
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil {
		return err
	}
	if int64(len(body)) > maxBytes {
		return fmt.Errorf("%w: %s", errRequestBodyTooLarge, sizeLabel)
	}
	if err := json.Unmarshal(body, v); err != nil {
		return err
	}
	return nil
}

func decode(r *http.Request, v any) error {
	return decodeLimited(r, maxJSONRequestBody, "2 MiB", v)
}

func decodeErrorStatus(err error) int {
	if errors.Is(err, errRequestBodyTooLarge) {
		return http.StatusRequestEntityTooLarge
	}
	return http.StatusBadRequest
}






































func (a *App) handleOverview(w http.ResponseWriter, r *http.Request) {
	list, err := a.store.ListProxies()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取代理概览失败")
		return
	}

	enabled := 0
	for _, p := range list {
		if p.Enabled {
			enabled++
		}
	}

	// Server is control-plane only. Runtime and traffic telemetry come from Agent nodes.
	var downloadTotal uint64
	var uploadTotal uint64
	connections := []any{}

	// Remote Agent telemetry is stored separately from the controller's own Mihomo
	// overview. Include it explicitly because the dashboard renders remote_nodes.
	remoteNodes := make([]map[string]any, 0)
	settings, settingsErr := a.store.GetSettings()
	if settingsErr == nil {
		now := time.Now()
		for key := range settings {
			if !strings.HasPrefix(key, "agent_machine_") {
				continue
			}
			code := strings.TrimPrefix(key, "agent_machine_")
			if code == "" {
				continue
			}
			token := settings[key]
			if strings.TrimSpace(token) == "" || token == settings["agent_token"] {
				continue
			}
			lastSeen, _ := strconv.ParseInt(settings["agent_lastseen_"+code], 10, 64)
			status := map[string]any{}
			if raw := settings["agent_status_"+code]; raw != "" {
				_ = json.Unmarshal([]byte(raw), &status)
			}
			if lastSeen <= 0 {
				if receivedAt, ok := status["received_at"].(float64); ok && receivedAt > 0 && receivedAt <= 9.0e15 {
					lastSeen = int64(receivedAt)
				}
			}
			online := agentStatusIsOnline(lastSeen, now)
			healthy, _ := status["mihomo_api_healthy"].(bool)
			if _, exists := status["mihomo_api_healthy"]; !exists {
				// Backward compatibility for Agents that only report the legacy alias.
				healthy, _ = status["mihomo_healthy"].(bool)
			}
			apiOnline := healthy
			updatedAt := ""
			if lastSeen > 0 {
				updatedAt = time.Unix(lastSeen, 0).Format(time.RFC3339)
			}
			hostEgressTx := hostEgressTransaction(settings, code)
			remoteNodes = append(remoteNodes, map[string]any{
				"machine_code":      code,
				"hostname":          status["hostname"],
				"online":            online,
				"healthy":           remoteAgentMihomoHealthy(online, healthy, status),
				"mihomo_api_online": online && apiOnline,
				"mihomo_runtime_rules_verified": status["mihomo_runtime_rules_verified"],
				"mihomo_runtime_rules_readback": status["mihomo_runtime_rules_readback"],
				"mihomo_runtime_config_readback": status["mihomo_runtime_config_readback"],
				"runtime_config_sha256": status["runtime_config_sha256"],
				"runtime_config_generation": status["runtime_config_generation"],
				"mihomo_version":    status["mihomo_version"],
				"connections":       status["connections"],
				"downloadSpeed":     status["download_speed"],
				"uploadSpeed":       status["upload_speed"],
				"downloadTotal":     status["download_total"],
				"uploadTotal":       status["upload_total"],
				"telemetryStale":    status["telemetry_stale"],
				"telemetrySampledAt": status["telemetry_sampled_at_ms"],
				"telemetryUpdatedAt": status["telemetry_received_at_ms"],
				"last_seen":         lastSeen,
				"updated_at":        updatedAt,
				"last_error":        status["last_error"],
				"host_egress_ack_state": settingsHostEgressState(settings, code),
				"host_egress_acknowledged": remoteAgentHostEgressAcknowledged(hostEgressTx, now),
				"host_egress_ready": remoteAgentHostEgressReady(online, healthy, status, hostEgressTx, now),
				"host_egress_plan_v2_ready": remoteAgentHostEgressPlanV2Ready(online, healthy, status, hostEgressTx, now),
				"plan_generation": hostEgressTx.PlanGeneration,
				"host_egress_generation": hostEgressTx.HostEgressGeneration,
				"host_egress_expires_at": hostEgressTx.HostEgressExpiresAt,
			})
		}
	}
	for _, node := range remoteNodes {
		if online, _ := node["online"].(bool); !online { continue }
		if stale, _ := node["telemetryStale"].(bool); stale { continue }
		if value, ok := node["downloadTotal"].(float64); ok && value > 0 { downloadTotal += uint64(value) }
		if value, ok := node["uploadTotal"].(float64); ok && value > 0 { uploadTotal += uint64(value) }
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"server_time":    time.Now().Unix(),
		"mihomo":         map[string]any{"managed_by": "agent_nodes"},
		"total":          len(list),
		"enabled":        enabled,
		"proxy_total":    len(list),
		"proxy_enabled":  enabled,
		"downloadTotal":  downloadTotal,
		"uploadTotal":    uploadTotal,
		"connections":    connections,
		"remote_nodes":   remoteNodes,
		"agent_total":    len(remoteNodes),
		"agent_online":   countRemoteAgentOnline(remoteNodes),
		"mihomo_healthy": countRemoteMihomoHealthy(remoteNodes),
		// Keep dashboard counter names aligned with the frontend's overview contract.
		"remote_node_total":     len(remoteNodes),
		"remote_online":         countRemoteAgentOnline(remoteNodes),
		"remote_mihomo_healthy": countRemoteMihomoHealthy(remoteNodes),
	})
}


func remoteAgentHostEgressAcknowledged(transaction agentWSConfigTransaction, now time.Time) bool {
	if transaction.State != "activated" || transaction.ApplyState != "applied" ||
		transaction.DesiredSHA256 == "" || transaction.AppliedSHA256 != transaction.DesiredSHA256 ||
		transaction.HostEgressState != "acknowledged" || transaction.HostEgressGeneration == 0 ||
		transaction.HostEgressTransactionID == "" {
		return false
	}
	validHash := func(value string) bool {
		decoded, err := hex.DecodeString(value)
		return err == nil && len(decoded) == 32 && value == strings.ToLower(value)
	}
	if !validHash(transaction.HostAttestationSHA256) ||
		!validHash(transaction.NetworkIdentitySHA256) ||
		!validHash(transaction.RuntimeConfigSHA256) ||
		!validHash(transaction.NFTExpectedSHA256) ||
		!validHash(transaction.NFTReadbackSHA256) {
		return false
	}
	if transaction.RuntimeConfigSHA256 != transaction.AppliedSHA256 ||
		transaction.NFTExpectedSHA256 != transaction.NFTReadbackSHA256 {
		return false
	}
	current := now.Unix()
	return transaction.HostEgressObservedAt > 0 &&
		transaction.HostEgressExpiresAt > transaction.HostEgressObservedAt &&
		transaction.HostEgressObservedAt <= current &&
		transaction.HostEgressExpiresAt > current &&
		transaction.HostEgressExpiresAt-transaction.HostEgressObservedAt <= 300 &&
		current-transaction.HostEgressObservedAt <= 120
}

// remoteAgentHostEgressReady publishes readiness only when the persisted
// Server ACK still matches the Agent's latest heartbeat verification evidence
// and the same currently active runtime generation.
func remoteAgentHostEgressReady(online, apiHealthy bool, status map[string]any, transaction agentWSConfigTransaction, now time.Time) bool {
	if !remoteAgentHostEgressAcknowledged(transaction, now) ||
		!remoteAgentMihomoHealthy(online, apiHealthy, status) {
		return false
	}
	verified, ok := status["host_egress_attestation_verified"].(bool)
	if !ok || !verified {
		return false
	}
	if status["host_egress_transaction_id"] != transaction.HostEgressTransactionID ||
		status["host_attestation_sha256"] != transaction.HostAttestationSHA256 ||
		status["runtime_config_sha256"] != transaction.RuntimeConfigSHA256 {
		return false
	}
	runtimeGeneration, ok := status["runtime_config_generation"].(float64)
	if !ok || math.IsNaN(runtimeGeneration) || math.IsInf(runtimeGeneration, 0) ||
		runtimeGeneration <= 0 || math.Trunc(runtimeGeneration) != runtimeGeneration ||
		runtimeGeneration != float64(transaction.Generation) {
		return false
	}
	hostGeneration, ok := status["host_egress_generation"].(float64)
	if !ok || math.IsNaN(hostGeneration) || math.IsInf(hostGeneration, 0) ||
		hostGeneration <= 0 || math.Trunc(hostGeneration) != hostGeneration ||
		hostGeneration != float64(transaction.HostEgressGeneration) {
		return false
	}
	return true
}

// remoteAgentHostEgressPlanV2Ready is intentionally stricter than the legacy
// v1 readiness projection. It requires the current ACK tuple and the latest
// Agent-verified v2 heartbeat to agree on Plan generation and both digests.
func remoteAgentHostEgressPlanV2Ready(online, apiHealthy bool, status map[string]any, transaction agentWSConfigTransaction, now time.Time) bool {
	if !remoteAgentHostEgressReady(online, apiHealthy, status, transaction, now) || transaction.PlanGeneration == 0 {
		return false
	}
	validHash := func(value string) bool {
		decoded, err := hex.DecodeString(value)
		return err == nil && len(decoded) == 32 && value == strings.ToLower(value)
	}
	if !validHash(transaction.PlanSHA256) || !validHash(transaction.PolicySHA256) { return false }
	if status["host_egress_attestation_schema"] != "s5m.host-egress.payload.v2" ||
		status["plan_sha256"] != transaction.PlanSHA256 || status["policy_sha256"] != transaction.PolicySHA256 {
		return false
	}
	generation, ok := status["plan_generation"].(float64)
	return ok && generation > 0 && !math.IsNaN(generation) && !math.IsInf(generation, 0) &&
		math.Trunc(generation) == generation && generation == float64(transaction.PlanGeneration)
}
func hostEgressTransaction(settings map[string]string, machineCode string) agentWSConfigTransaction {
	var transaction agentWSConfigTransaction
	_ = json.Unmarshal([]byte(settings["agent_config_transaction_"+machineCode]), &transaction)
	return transaction
}

func settingsHostEgressState(settings map[string]string, machineCode string) string {
	transaction := hostEgressTransaction(settings, machineCode)
	if transaction.HostEgressState == "" {
		return "not_reported"
	}
	return transaction.HostEgressState
}

func countRemoteAgentOnline(nodes []map[string]any) int {
	count := 0
	for _, node := range nodes {
		if online, _ := node["online"].(bool); online {
			count++
		}
	}
	return count
}

// remoteAgentMihomoHealthy is a DNS-safety signal, not merely API liveness.
// Agents that do not report runtime rule verification remain online but are
// deliberately not counted healthy until their active rules have been read back.
func remoteAgentMihomoHealthy(online, apiHealthy bool, status map[string]any) bool {
	if !online || !apiHealthy {
		return false
	}
	verified, ok := status["mihomo_runtime_rules_verified"].(bool)
	if !ok || !verified {
		return false
	}
	// New Agents report a separate TUN runtime-config readback signal.
	// Preserve compatibility with older Agents that do not send this field,
	// but never count an explicit failed readback as Mihomo-healthy.
	if value, exists := status["mihomo_runtime_config_readback"]; exists {
		configReadback, ok := value.(bool)
		if !ok || !configReadback {
			return false
		}
	}
	// Runtime rule verification is only accepted when it is bound to the
	// exact on-disk config snapshot reported by the Agent. Older Agents and
	// partial heartbeats remain online but are not Mihomo-healthy.
	hash, ok := status["runtime_config_sha256"].(string)
	if !ok || len(hash) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(hash)
	if err != nil || len(decoded) != 32 {
		return false
	}
	// DNS health is tied to a completed Managed lifecycle generation, not
	// merely a valid hash from a Bootstrap or pending configuration.
	generation, ok := status["runtime_config_generation"].(float64)
	return ok && generation > 0 && !math.IsNaN(generation) &&
		!math.IsInf(generation, 0) && math.Trunc(generation) == generation
}

func countRemoteMihomoHealthy(nodes []map[string]any) int {
	count := 0
	for _, node := range nodes {
		if healthy, _ := node["healthy"].(bool); healthy {
			count++
		}
	}
	return count
}

func (a *App) handleGetLogs(w http.ResponseWriter, r *http.Request) {
	// Support both the legacy s5m-next unit and the current s5m-server unit.
	cmd := exec.Command("journalctl", "-u", "s5m-server", "-u", "s5m-next", "-n", "100", "--no-pager", "-o", "short-iso", "--quiet")
	output, err := cmd.CombinedOutput()
	if err != nil {
		slog.Warn("读取 S5M systemd 日志失败", "error", err, "output", strings.TrimSpace(string(output)))
		writeJSON(w, http.StatusOK, map[string]string{
			"logs": "无法读取 S5M 服务日志。请确认服务账号具有 systemd-journal 组权限，并检查 s5m-server / s5m-next 服务是否存在。\n" + strings.TrimSpace(string(output)),
		})
		return
	}
	lines := strings.Split(string(output), "\n")
	var result []string
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		line = regexp.MustCompile(`\s+[a-zA-Z0-9.-]+\.bytevirt\.com\s+`).ReplaceAllString(line, " ")
		line = strings.ReplaceAll(line, " systemd[1]: ", " ")
		line = strings.ReplaceAll(line, "s5m-next.service:", "S5M:")
		line = regexp.MustCompile(`time=\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z?\s*`).ReplaceAllString(line, "")
		if len(line) >= 25 && line[10] == 'T' {
			line = strings.Replace(line[:19], "T", " ", 1) + " " + strings.TrimSpace(line[25:])
		}
		result = append(result, line)
	}
	writeJSON(w, 200, map[string]string{"logs": strings.Join(result, "\n")})
}

func (a *App) handleSubscribe(w http.ResponseWriter, r *http.Request) {
	machineCode := strings.TrimSpace(r.URL.Query().Get("machine_code"))
	if !validSubscriptionMachineCode(machineCode) {
		writeErr(w, http.StatusBadRequest, "必须提供有效的设备机器码"); return
	}
	token := strings.TrimSpace(r.URL.Query().Get("token"))
	if token == "" || len(token) > 256 { writeErr(w, http.StatusForbidden, "无效订阅凭据"); return }
	storedHash, err := a.store.GetSetting(subscriptionTokenHashPrefix + machineCode)
	if err == sql.ErrNoRows || strings.TrimSpace(storedHash) == "" {
		writeErr(w, http.StatusForbidden, "该设备没有有效的订阅凭据"); return
	}
	if err != nil { writeErr(w, http.StatusInternalServerError, "验证设备订阅凭据失败"); return }
	providedHash := subscriptionTokenHash(token)
	if subtle.ConstantTimeCompare([]byte(storedHash), []byte(providedHash)) != 1 {
		writeErr(w, http.StatusForbidden, "订阅凭据与设备身份不匹配"); return
	}
	machineToken, err := a.store.GetSetting("agent_machine_" + machineCode)
	if err == sql.ErrNoRows || strings.TrimSpace(machineToken) == "" {
		writeErr(w, http.StatusForbidden, "设备不存在或未授权"); return
	}
	if err != nil { writeErr(w, http.StatusInternalServerError, "读取设备授权失败"); return }
	proxies, err := a.store.ListProxies()
	if err != nil { writeErr(w, http.StatusInternalServerError, "读取订阅代理失败"); return }
	var outs []proxyOut
	for _, p := range proxies {
		if strings.TrimSpace(p.MachineCode) != machineCode { continue }
		if !p.Enabled || p.Mode == "direct" || p.Mode == "reject" { continue }
		ex := map[string]any{}
		for k, v := range p.Extra {
			switch k { case "name", "type", "server", "port": continue }
			ex[k] = v
		}
		outs = append(outs, proxyOut{Name:p.Name, Type:p.Type, Server:p.Server, Port:p.Port, Extra:ex})
	}
	b, err := yaml.Marshal(map[string]any{"proxies":outs, "rules":[]string{"MATCH,DIRECT"}})
	if err != nil { writeErr(w, http.StatusInternalServerError, "生成订阅配置失败"); return }
	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
}

func (a *App) agentMachineFromRequest(r *http.Request) (string, error) {
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") {
		return "", fmt.Errorf("缺少 Agent Token")
	}
	token, err := jwt.Parse(strings.TrimPrefix(header, "Bearer "), func(t *jwt.Token) (interface{}, error) {
		if t.Method.Alg() != jwt.SigningMethodHS256.Alg() {
			return nil, fmt.Errorf("不支持的 JWT 签名算法")
		}
		return a.jwtKey, nil
	}, jwt.WithValidMethods([]string{"HS256"}))
	if err != nil || token == nil || !token.Valid {
		return "", fmt.Errorf("无效或已过期的 Agent Token")
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return "", fmt.Errorf("Agent Token claims 无效")
	}
	code, codeOK := claims["sub"].(string)
	role, roleOK := claims["role"].(string)
	version, versionOK := claims["ver"].(string)
	if !codeOK || code == "" || !roleOK || role != "agent" || !versionOK || version == "" {
		return "", fmt.Errorf("Agent 身份无效")
	}
	settings, err := a.store.GetSettings()
	if err != nil {
		return "", fmt.Errorf("读取 Agent 授权失败: %w", err)
	}
	machineToken := settings["agent_machine_"+code]
	// A whitespace-only per-Agent token is not an active credential. Keep the
	// exact token bytes for version verification; only use TrimSpace to reject
	// blank values so valid credentials are never silently rewritten.
	if strings.TrimSpace(machineToken) == "" || machineToken == settings["agent_token"] ||
		version != fmt.Sprintf("%x", sha256.Sum256([]byte(machineToken))) {
		return "", fmt.Errorf("Agent 未授权或授权已失效")
	}
	return code, nil
}

// handleAgentMihomoUpdateInfo resolves the official latest stable release for a
// registered Agent's architecture and calculates the checksum from the downloaded
// official release asset. The checksum is never accepted from browser input.
// 删除指定的机器码
func (a *App) handleDeleteAgent(w http.ResponseWriter, r *http.Request) {
	code := r.URL.Query().Get("code")
	if code == "" {
		writeErr(w, 400, "机器码和密钥不能为空")
		return
	}
	// Serialize revocation with token allocation as well as command delivery/ACK.
	// Without the shared token lock, a concurrent generator could insert a new
	// credential after this delete commits, effectively resurrecting the binding.
	// The per-node command lock closes the gap between a WebSocket authorization
	// check and its subsequent DB read/write: revocation must not race a command
	// frame onto an already-revoked Agent connection.
	agentTokenGenerateMu.Lock()
	defer agentTokenGenerateMu.Unlock()
	unlockCommand := a.lockAgentWSCommand(code)
	defer unlockCommand()
	// The per-node lock fences concurrent heartbeats, commands, ACKs and
	// reconnects. Keep the global session mutex free while PostgreSQL revokes the
	// credential and removes its associated records.
	if err := a.store.DeleteAgentBinding(code); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, http.StatusNotFound, "Agent 绑定不存在")
			return
		}
		writeErr(w, http.StatusInternalServerError, "删除失败")
		return
	}
	a.agentWSMu.Lock()
	if a.agentWSGeneration == nil {
		a.agentWSGeneration = make(map[string]uint64)
	}
	// Force any existing WebSocket connection to fail its generation check
	// before it can persist another heartbeat.
	a.agentWSGeneration[code]++
	delete(a.agentHeartbeatAt, code)
	// Telemetry timestamps are per-Agent caches too; unlike the generation
	// counter, they have no ABA/revocation role and must be reclaimed on delete.
	delete(a.agentTelemetryPersistAt, code)
	delete(a.agentTelemetryLogAt, code)
	// Detach the live socket under the session mutex, then close it after
	// releasing the global lock: WebSocket close writes can block on network I/O.
	var revokedSession *agentWSConnection
	if session := a.agentWSConnections[code]; session != nil {
		delete(a.agentWSConnections, code)
		revokedSession = session
	}
	// Sequence state belongs to the binding, not only to a live socket.
	// Always clear it on revocation, including when the Agent is offline.
	delete(a.agentTelemetrySeq, code)
	a.agentWSMu.Unlock()
	if revokedSession != nil && revokedSession.conn != nil {
		closeAgentWebSocket(revokedSession.conn, "Agent authorization revoked")
	}

	// Publish only after revocation is committed and the Agent heartbeat lock is released.
	a.publishBrowserEvent(map[string]any{
		"type": "agent.binding.revoked", "machine_code": code, "at": time.Now().Unix(),
	})
	writeJSON(w, 200, map[string]string{"message": "已删除"})
}

// 返回所有已注册的机器码 -> Token 映射
// 依赖 store 里 settings 表的 agent_machine_<code> 键
func (a *App) handleGetAgents(w http.ResponseWriter, r *http.Request) {
	settings, err := a.store.GetSettings()
	if err != nil {
		writeErr(w, 500, "读取设置失败: "+err.Error())
		return
	}
	type AgentInfo struct {
		Note                  string            `json:"note"`
		Authorized            bool              `json:"authorized"`
		TokenConfigured       bool              `json:"token_configured"`
		LastSeen              int64             `json:"last_seen"`
		LastConfigRequestedAt int64             `json:"last_config_requested_at"`
		ServerTime            int64             `json:"server_time"`
		Status                map[string]any    `json:"status,omitempty"`
		HostEgressAckState string `json:"host_egress_ack_state"`
		HostEgressAcknowledged bool `json:"host_egress_acknowledged"`
		HostEgressGeneration uint64 `json:"host_egress_generation"`
		HostEgressExpiresAt int64 `json:"host_egress_expires_at"`
		CommandResult         map[string]any    `json:"command_result,omitempty"`
		PendingCommand        map[string]any    `json:"pending_command,omitempty"`
		DesiredConfigSHA256   string            `json:"desired_config_sha256,omitempty"`
		SmartDNSEnabled       *bool             `json:"smartdns_enabled,omitempty"`
	}
	result := make(map[string]AgentInfo)

	// 1. 收集所有出现过的机器码（来自 agent_machine_ 或 agent_lastseen_）
	codes := make(map[string]bool)
	for k := range settings {
		if strings.HasPrefix(k, "agent_machine_") {
			codes[strings.TrimPrefix(k, "agent_machine_")] = true
		}
		if strings.HasPrefix(k, "agent_lastseen_") {
			codes[strings.TrimPrefix(k, "agent_lastseen_")] = true
		}
	}

	// 2. 仅返回具有有效专属 Token 的设备。
	// 不使用全局 Token 回退，也不展示只有心跳记录的未授权设备。
	for code := range codes {
		token := settings["agent_machine_"+code]
		if strings.TrimSpace(token) == "" || token == settings["agent_token"] {
			continue
		}

		var lastSeen int64
		if tsStr := settings["agent_lastseen_"+code]; tsStr != "" {
			lastSeen, _ = strconv.ParseInt(tsStr, 10, 64)
		}

		var status map[string]any
		if raw := settings["agent_status_"+code]; raw != "" {
			_ = json.Unmarshal([]byte(raw), &status)
		}
		var commandResult map[string]any
		if raw := settings["agent_command_result_"+code]; raw != "" {
			_ = json.Unmarshal([]byte(raw), &commandResult)
		}
		var pendingCommand map[string]any
		if raw := settings["agent_command_"+code]; raw != "" {
			_ = json.Unmarshal([]byte(raw), &pendingCommand)
		}
		var lastConfigRequestedAt int64
		if tsStr := settings["agent_config_requested_at_"+code]; tsStr != "" {
			lastConfigRequestedAt, _ = strconv.ParseInt(tsStr, 10, 64)
		}
		info := AgentInfo{
			Note: strings.TrimSpace(settings["agent_note_"+code]),
			Authorized: true, TokenConfigured: true, LastSeen: lastSeen, LastConfigRequestedAt: lastConfigRequestedAt, ServerTime: time.Now().Unix(), Status: status,
			HostEgressAckState: settingsHostEgressState(settings, code),
			HostEgressAcknowledged: remoteAgentHostEgressAcknowledged(hostEgressTransaction(settings, code), time.Now()),
			HostEgressGeneration: hostEgressTransaction(settings, code).HostEgressGeneration,
			HostEgressExpiresAt: hostEgressTransaction(settings, code).HostEgressExpiresAt,
			CommandResult: commandResult, PendingCommand: pendingCommand,
		}
		if desired, ok := settings["smartdns_enabled_"+code]; ok {
			enabled := desired == "true"
			info.SmartDNSEnabled = &enabled
		}
		// This hashes the exact persisted node YAML. It is distinct from status.config_sha256,
		// which reports the final per-Agent payload after runtime generation and normalization.
		if nodeConfig, configErr := a.store.GetNodeConfig(code); configErr == nil && nodeConfig != nil && strings.TrimSpace(nodeConfig.YAML) != "" {
			sum := sha256.Sum256([]byte(nodeConfig.YAML))
			info.DesiredConfigSHA256 = fmt.Sprintf("%x", sum[:])
		}
		result[code] = info
	}

	writeJSON(w, 200, result)
}




