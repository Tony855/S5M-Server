package app

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

type agentWSBootstrapDNSPayload struct {
	SchemaVersion int `json:"schema_version"`
	Generation uint64 `json:"generation"`
	EndpointIP string `json:"endpoint_ip"`
	TLSServerName string `json:"tls_server_name"`
	Port int `json:"port"`
	Path string `json:"path"`
	SHA256 string `json:"sha256"`
}

// agentWSBootstrapDNSDigestFromPayload verifies the Bootstrap DNS digest using
// the same canonical field order as the Agent before binding it to ACK state.
func agentWSBootstrapDNSDigestFromPayload(payload []byte, generation uint64) (string, error) {
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(payload, &envelope); err != nil {
		return "", fmt.Errorf("解析 Bootstrap DNS 配置快照失败: %w", err)
	}
	for key := range envelope {
		switch key {
		case "type", "id", "sha256", "yaml", "config_generation", "bootstrap_dns":
		default:
			return "", fmt.Errorf("Bootstrap DNS 配置快照包含未知字段 %q", key)
		}
	}
	var payloadGeneration uint64
	if raw := envelope["config_generation"]; len(raw) == 0 || json.Unmarshal(raw, &payloadGeneration) != nil {
		return "", fmt.Errorf("Bootstrap DNS 快照缺少有效的 Mihomo generation")
	}
	rawConfig, exists := envelope["bootstrap_dns"]
	if !exists || bytes.Equal(bytes.TrimSpace(rawConfig), []byte("null")) {
		return "", nil
	}
	var config agentWSBootstrapDNSPayload
	decoder := json.NewDecoder(bytes.NewReader(rawConfig))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return "", fmt.Errorf("Bootstrap DNS 配置包含未知或无效字段: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return "", fmt.Errorf("Bootstrap DNS 配置包含尾随数据")
	}
	if config.SchemaVersion != 1 || config.Generation == 0 || config.Generation != generation ||
		payloadGeneration != generation || config.Port != 443 ||
		config.EndpointIP == "" || !validAgentBootstrapDNSTLSName(config.TLSServerName) ||
		config.Path == "" || !strings.HasPrefix(config.Path, "/") ||
		strings.ContainsAny(config.Path, "?#\r\n") || len(config.Path) > 256 {
		return "", fmt.Errorf("Bootstrap DNS snapshot fields or generation are invalid")
	}
	if net.ParseIP(config.EndpointIP) == nil {
		return "", fmt.Errorf("Bootstrap DNS endpoint must be a literal IP")
	}
	if len(config.SHA256) != 64 || config.SHA256 != strings.ToLower(config.SHA256) {
		return "", fmt.Errorf("Bootstrap DNS snapshot digest format is invalid")
	}
	decoded, err := hex.DecodeString(config.SHA256)
	if err != nil || len(decoded) != 32 {
		return "", fmt.Errorf("Bootstrap DNS snapshot digest format is invalid")
	}
	expected := config.SHA256
	config.SHA256 = ""
	canonical, err := json.Marshal(config)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	actual := hex.EncodeToString(sum[:])
	if actual != expected {
		return "", fmt.Errorf("Bootstrap DNS snapshot digest mismatch")
	}
	return expected, nil
}

// validAgentWSConfigSnapshot verifies the immutable payload before either
// replaying or advancing beyond a failed transaction.
func validAgentWSConfigSnapshot(existing agentWSConfigTransaction) bool {
	if len(existing.Payload) == 0 || len(existing.Payload) > 2<<20 {
		return false
	}
	var snapshot map[string]any
	if err := json.Unmarshal(existing.Payload, &snapshot); err != nil {
		return false
	}
	for _, retired := range []string{"smartdns_sha256", "smartdns_yaml", "ingress_contract"} {
		if _, exists := snapshot[retired]; exists {
			return false
		}
	}
	if existing.BaseGenerationKnown {
		if existing.BaseGeneration >= existing.Generation {
			return false
		}
	} else if existing.BaseGeneration != 0 {
		return false
	}
	yamlSnapshot, ok := snapshot["yaml"].(string)
	if !ok {
		return false
	}
	sum := sha256.Sum256([]byte(yamlSnapshot))
	actualSHA256 := hex.EncodeToString(sum[:])
	if actualSHA256 != existing.DesiredSHA256 {
		return false
	}
	bootstrapDigest, bootstrapErr := agentWSBootstrapDNSDigestFromPayload(existing.Payload, existing.Generation)
	if bootstrapErr != nil || bootstrapDigest != existing.BootstrapDNSSHA256 {
		return false
	}
	return snapshot["id"] == existing.ID &&
		snapshot["config_generation"] == float64(existing.Generation) &&
		snapshot["sha256"] == existing.DesiredSHA256
}


// failedAgentWSConfigCanBeSuperseded permits a new immutable snapshot only
// after the previous transaction has a verified rollback and the caller is
// back at its recorded base generation. Resolver health is not part of the
// Mihomo-only transaction contract.
func sameAgentWSBootstrapDNSSettings(payload []byte, desired *agentWSBootstrapDNSPayload) bool {
	var envelope struct {
		BootstrapDNS *agentWSBootstrapDNSPayload `json:"bootstrap_dns"`
	}
	if err := json.Unmarshal(payload, &envelope); err != nil {
		return false
	}
	if envelope.BootstrapDNS == nil || desired == nil {
		return envelope.BootstrapDNS == nil && desired == nil
	}
	current := envelope.BootstrapDNS
	return current.SchemaVersion == desired.SchemaVersion &&
		current.EndpointIP == desired.EndpointIP &&
		current.TLSServerName == desired.TLSServerName &&
		current.Port == desired.Port && current.Path == desired.Path
}

// failedAgentWSConfigCanBeSuperseded permits a new immutable snapshot only
// after the previous transaction has a verified rollback and the caller is
// back at its recorded base generation. Resolver health is not part of the
// Mihomo-only transaction contract.
func failedAgentWSConfigCanBeSuperseded(existing agentWSConfigTransaction, requestID string, activeGeneration uint64, runtimeMode, clientHash, desiredSHA256 string, desiredBootstrapDNS *agentWSBootstrapDNSPayload) bool {
	rollbackVerified := existing.RollbackState == "succeeded"
	recoveredFromPreparedJournal := existing.RollbackState == "failed" &&
		(runtimeMode == "managed" || runtimeMode == "bootstrap_direct")
	runtimeModeCompatible := runtimeMode == "" || runtimeMode == "managed" || runtimeMode == "bootstrap_direct"
	generationMatches := existing.BaseGenerationKnown && activeGeneration == existing.BaseGeneration
	// Legacy transactions did not persist their base generation. They may only
	// be superseded after a successful rollback when the restored Mihomo digest
	// exactly matches the durable failure receipt.
	legacyRollbackMatches := !existing.BaseGenerationKnown && rollbackVerified &&
		activeGeneration > 0 && activeGeneration < existing.Generation &&
		existing.AppliedSHA256 != "" && clientHash == existing.AppliedSHA256
	if existing.State != "failed" || existing.ID == requestID ||
		(!rollbackVerified && !recoveredFromPreparedJournal) || existing.Generation == 0 ||
		!validAgentWSConfigSnapshot(existing) ||
		(!generationMatches && !legacyRollbackMatches) || !runtimeModeCompatible {
		return false
	}
	return desiredSHA256 != existing.DesiredSHA256 ||
		!sameAgentWSBootstrapDNSSettings(existing.Payload, desiredBootstrapDNS)
}

func (a *App) sendAgentWSConfig(conn *websocket.Conn, machineCode, requestID, clientHash string, clientGeneration uint64, runtimeMode string) error {
	// Mihomo is the only managed runtime. The immutable transaction snapshot,
	// generation, ACK and Activated receipt remain the recovery boundary.
	persisted, err := a.store.GetSettings()
	if err != nil {
		return fmt.Errorf("读取 Agent 待恢复事务失败: %w", err)
	}
	transactionKey := "agent_config_transaction_" + machineCode
	var failedTransaction *agentWSConfigTransaction
	if raw := strings.TrimSpace(persisted[transactionKey]); raw != "" {
		var existing agentWSConfigTransaction
		if err := json.Unmarshal([]byte(raw), &existing); err != nil {
			return fmt.Errorf("Agent 配置事务记录损坏，拒绝覆盖: %w", err)
		}
		if existing.State == "failed" && existing.ID != requestID {
			rollbackVerified := existing.RollbackState == "succeeded"
			recoveredFromPreparedJournal := existing.RollbackState == "failed" &&
				(runtimeMode == "managed" || runtimeMode == "bootstrap_direct")
			runtimeModeCompatible := runtimeMode == "" || runtimeMode == "managed" || runtimeMode == "bootstrap_direct"
			if (!rollbackVerified && !recoveredFromPreparedJournal) || !runtimeModeCompatible ||
				existing.Generation == 0 || !validAgentWSConfigSnapshot(existing) {
				return fmt.Errorf("Agent 失败配置事务尚未验证恢复 request_id=%q generation=%d rollback_state=%q runtime_mode=%q；拒绝新请求 %q",
					existing.ID, existing.Generation, existing.RollbackState, runtimeMode, requestID)
			}
			copy := existing
			failedTransaction = &copy
		}
		// Reconnects replay the exact persisted snapshot; mutable config is never
		// substituted into an in-flight transaction.
		if existing.State == "pending" || existing.State == "applied" ||
			(existing.State == "failed" && existing.ID == requestID) {
			if existing.ID != requestID {
				return fmt.Errorf("Agent 存在未完成配置事务 request_id=%q generation=%d state=%q；拒绝新请求 %q 覆盖",
					existing.ID, existing.Generation, existing.State, requestID)
			}
			if !validAgentWSConfigSnapshot(existing) {
				return fmt.Errorf("Agent 待恢复配置事务缺少有效的不可变配置快照")
			}
			var snapshot map[string]any
			if err := json.Unmarshal(existing.Payload, &snapshot); err != nil {
				return fmt.Errorf("解析 Agent 待恢复配置快照失败: %w", err)
			}
			if existing.State == "pending" {
				return writeAgentWSJSON(conn, machineCode, snapshot)
			}
			receiptType := "config.acknowledged"
			if existing.State == "failed" {
				receiptType = "config.failed"
			}
			receipt := map[string]any{
				"type": receiptType, "id": existing.ID,
				"config_generation": existing.Generation,
				"sha256": existing.DesiredSHA256,
				"apply_state": "acknowledged",
				"applied_sha256": existing.AppliedSHA256,
				"rollback_state": existing.RollbackState,
				"message": existing.Message, "ok": true,
			}
			if existing.State == "failed" {
				receipt["apply_state"] = "failed"
			}
			return writeAgentWSJSON(conn, machineCode, receipt)
		}
	}

	nodeConfig, err := a.store.GetNodeConfig(machineCode)
	if err != nil {
		return err
	}
	sourceYAML := ""
	if nodeConfig != nil {
		sourceYAML = nodeConfig.YAML
	}
	if strings.TrimSpace(sourceYAML) == "" {
		sourceYAML, err = a.BuildConfigForMachine(machineCode)
		if err != nil {
			return err
		}
	}
	normalized, err := normalizeAgentProxyConfig(sourceYAML)
	if err != nil {
		return err
	}
	if normalized != sourceYAML {
		updated, saveErr := a.store.SaveNodeConfigIfUnchanged(machineCode, sourceYAML, normalized)
		if saveErr != nil {
			return saveErr
		}
		if updated {
			sourceYAML = normalized
		} else {
			latest, readErr := a.store.GetNodeConfig(machineCode)
			if readErr != nil {
				return readErr
			}
			if latest == nil || strings.TrimSpace(latest.YAML) == "" {
				return fmt.Errorf("并发更新后节点配置不存在")
			}
			latestNormalized, normalizeErr := normalizeAgentProxyConfig(latest.YAML)
			if normalizeErr != nil {
				return fmt.Errorf("并发更新后的节点配置规范化失败: %w", normalizeErr)
			}
			if latestNormalized != latest.YAML {
				return fmt.Errorf("节点配置在规范化期间发生并发更新；为避免下发未规范化配置，请重试同步")
			}
			sourceYAML = latest.YAML
		}
	}
	// Runtime DNS projection is Mihomo-native and independent of resolver
	// health reports. Preserve the operator's upstreams and routing policy.
	yaml, err := applyAgentNativeDNSPolicy(sourceYAML, false)
	if err != nil {
		return err
	}
	runtimeSettings, err := a.store.GetSettings()
	if err != nil {
		return fmt.Errorf("读取 Agent 运行能力失败: %w", err)
	}
	runtimeStatus, err := decodeAgentRuntimeCapabilitySnapshot(runtimeSettings["agent_status_"+machineCode])
	if err != nil {
		return fmt.Errorf("Agent 运行能力快照无效，拒绝下发配置: %w", err)
	}
	yaml, err = applyAgentRuntimeCapabilities(yaml, runtimeStatus)
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(yaml))
	hash := hex.EncodeToString(sum[:])
	sourceHash := agentConfigSourceHash(sourceYAML)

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
	bootstrapSourceHash, err := agentBootstrapDNSSourceHash(generationSettings[agentBootstrapDNSSettingsKey(machineCode)])
	if err != nil {
		return fmt.Errorf("当前设备 Bootstrap DNS 设置无效，拒绝授权或下发配置: %w", err)
	}
	var currentBootstrapDNS *agentWSBootstrapDNSPayload
	if currentGeneration > 0 {
		currentBootstrapDNS, err = buildAgentBootstrapDNSConfig(generationSettings[agentBootstrapDNSSettingsKey(machineCode)], currentGeneration)
		if err != nil {
			return fmt.Errorf("当前设备 Bootstrap DNS 设置无效，拒绝创建配置事务: %w", err)
		}
	}
	currentBootstrapDigest := ""
	if currentBootstrapDNS != nil {
		currentBootstrapDigest = currentBootstrapDNS.SHA256
	}
	var active agentWSConfigTransaction
	activeRaw := strings.TrimSpace(generationSettings[transactionKey])
	activeValid := activeRaw != "" &&
		json.Unmarshal([]byte(activeRaw), &active) == nil &&
		active.State == "activated" && active.ApplyState == "applied" &&
		active.Generation == currentGeneration &&
		active.DesiredSHA256 == hash && active.AppliedSHA256 == hash &&
		active.SourceYAMLSHA256 == sourceHash &&
		active.BootstrapDNSSHA256 == currentBootstrapDigest &&
		validAgentWSConfigSnapshot(active)
	if currentGeneration > 0 && clientGeneration == currentGeneration &&
		activeValid && clientHash == hash {
		return writeAgentWSJSON(conn, machineCode, map[string]any{
			"type": "config.unchanged", "id": requestID,
			"sha256": hash, "config_generation": currentGeneration,
		})
	}

	authorizationValid := validAgentConfigApplyAuthorization(
		generationSettings[agentConfigApplyAuthorizationKey(machineCode)], sourceYAML, currentGeneration, bootstrapSourceHash,
	)
	bootstrap := currentGeneration == 0 && activeRaw == ""
	policyReview, err := a.store.AgentPolicyReview(machineCode)
	if err != nil {
		return fmt.Errorf("读取 Agent 策略复核状态失败: %w", err)
	}
	if !bootstrap && strings.TrimSpace(policyReview) != "" {
		if err := writeAgentWSJSON(conn, machineCode, map[string]any{
			"type": "config.failed.wait", "id": requestID,
			"config_generation": clientGeneration,
			"message": "节点策略输入在显式 Apply 后发生变化，当前批准快照已失效；请复核并保存完整节点 YAML 后重新点击“校验并应用配置”。",
		}); err != nil {
			return fmt.Errorf("发送策略复核等待状态失败: %w", err)
		}
		return nil
	}
	if !authorizationValid && !bootstrap {
		if err := writeAgentWSJSON(conn, machineCode, map[string]any{
			"type": "config.failed.wait", "id": requestID,
			"config_generation": clientGeneration,
			"message": "当前配置与已授权快照不同，或 Agent 已丢失已激活代次；普通 config.request 不会创建新 generation。请在节点设备详情点击“校验并应用配置”。",
		}); err != nil {
			return fmt.Errorf("发送显式 Apply 等待状态失败: %w", err)
		}
		return nil
	}
	if failedTransaction != nil && !failedAgentWSConfigCanBeSuperseded(
		*failedTransaction, requestID, clientGeneration, runtimeMode,
		clientHash, hash, currentBootstrapDNS,
	) {
		if err := writeAgentWSJSON(conn, machineCode, map[string]any{
			"type": "config.failed.wait", "id": requestID,
			"config_generation": clientGeneration,
			"message": "上一配置事务已失败并完成回滚；当前配置未变化，保持 fail-closed，等待配置变化后再重试",
		}); err != nil {
			return fmt.Errorf("发送失败事务等待状态失败: %w", err)
		}
		return nil
	}
	if currentGeneration == ^uint64(0) {
		return fmt.Errorf("Agent 配置 generation 已耗尽")
	}
	configGeneration := currentGeneration + 1
	bootstrapDNS, err := buildAgentBootstrapDNSConfig(generationSettings[agentBootstrapDNSSettingsKey(machineCode)], configGeneration)
	if err != nil {
		return fmt.Errorf("生成 Bootstrap DNS 不可变快照失败: %w", err)
	}
	payload := map[string]any{
		"type": "config.sync", "id": requestID,
		"sha256": hash, "yaml": yaml,
		"config_generation": configGeneration,
	}
	if bootstrapDNS != nil {
		payload["bootstrap_dns"] = bootstrapDNS
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("序列化 Agent 配置快照失败: %w", err)
	}
	if len(payloadJSON) > 2<<20 {
		return fmt.Errorf("Agent 配置事务快照超过 2 MiB 限制")
	}
	bootstrapDigest, bootstrapErr := agentWSBootstrapDNSDigestFromPayload(payloadJSON, configGeneration)
	if bootstrapErr != nil {
		return fmt.Errorf("验证 Bootstrap DNS 不可变快照失败: %w", bootstrapErr)
	}
	pending := agentWSConfigTransaction{
		ID: requestID, Generation: configGeneration,
		BaseGeneration: clientGeneration, BaseGenerationKnown: true,
		DesiredSHA256: hash, BootstrapDNSSHA256: bootstrapDigest, State: "pending",
		SourceYAMLSHA256: sourceHash,
		IssuedAt: time.Now().Unix(),
		Payload: json.RawMessage(payloadJSON),
	}
	pendingJSON, err := json.Marshal(pending)
	if err != nil {
		return err
	}
	if err := a.store.UpdateSettings(map[string]string{
		generationKey: strconv.FormatUint(configGeneration, 10),
		transactionKey: string(pendingJSON),
		agentConfigApplyAuthorizationKey(machineCode): "",
	}); err != nil {
		return fmt.Errorf("持久化 Agent 配置事务失败: %w", err)
	}
	if err := writeAgentWSJSON(conn, machineCode, payload); err != nil {
		return fmt.Errorf("发送配置失败: %w", err)
	}
	slog.Info("Agent Mihomo-only 配置下发成功，等待应用回执",
		"machine_code", machineCode, "request_id", requestID,
		"generation", configGeneration, "bytes", len(yaml), "sha256", hash)
	return nil
}
