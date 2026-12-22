package app

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"
)

type agentWSConfigTransaction struct {
	Payload json.RawMessage `json:"payload,omitempty"`
	IssuedAt int64 `json:"issued_at,omitempty"`
	ID             string `json:"id"`
	Generation     uint64 `json:"generation"`
	BaseGeneration uint64 `json:"base_generation,omitempty"`
	BaseGenerationKnown bool `json:"base_generation_known,omitempty"`
	DesiredSHA256  string `json:"desired_sha256"`
	SmartDNSSHA256 string `json:"smartdns_sha256,omitempty"`
	State          string `json:"state"`
	ApplyState     string `json:"apply_state,omitempty"`
	RollbackState  string `json:"rollback_state,omitempty"`
	AppliedSHA256  string `json:"applied_sha256,omitempty"`
	SmartDNSAppliedSHA256 string `json:"smartdns_applied_sha256,omitempty"`
	SmartDNSHealthKnownAtFailure bool `json:"smartdns_health_known_at_failure,omitempty"`
	SmartDNSHealthyAtFailure bool `json:"smartdns_healthy_at_failure,omitempty"`
	SourceYAMLSHA256 string `json:"source_yaml_sha256,omitempty"`
	SmartDNSSourceSHA256 string `json:"smartdns_source_sha256,omitempty"`
	SmartDNSRoutingSHA256 string `json:"smartdns_routing_sha256,omitempty"`
	SmartDNSHealthKnown bool `json:"smartdns_health_known,omitempty"`
	SmartDNSHealthy bool `json:"smartdns_healthy,omitempty"`
	SmartDNSDomesticKnown bool `json:"smartdns_domestic_known,omitempty"`
	SmartDNSDomesticListener bool `json:"smartdns_domestic_listener,omitempty"`
	Message        string `json:"message,omitempty"`
	ServerReceivedAt int64 `json:"server_received_at,omitempty"`
	ActivatedAt int64 `json:"activated_at,omitempty"`
	HostEgressTransactionID string `json:"host_egress_transaction_id,omitempty"`
	HostEgressGeneration uint64 `json:"host_egress_generation,omitempty"`
	PlanGeneration uint64 `json:"plan_generation,omitempty"`
	PlanSHA256 string `json:"plan_sha256,omitempty"`
	PolicySHA256 string `json:"policy_sha256,omitempty"`
	HostEgressState string `json:"host_egress_state,omitempty"`
	HostAttestationSHA256 string `json:"host_attestation_sha256,omitempty"`
	NetworkIdentitySHA256 string `json:"network_identity_sha256,omitempty"`
	RuntimeConfigSHA256 string `json:"runtime_config_sha256,omitempty"`
	NFTExpectedSHA256 string `json:"nft_expected_sha256,omitempty"`
	NFTReadbackSHA256 string `json:"nft_readback_sha256,omitempty"`
	HostEgressObservedAt int64 `json:"host_egress_observed_at,omitempty"`
	HostEgressExpiresAt int64 `json:"host_egress_expires_at,omitempty"`
	HostEgressReceivedAt int64 `json:"host_egress_received_at,omitempty"`
}

func clearLegacyAgentWSConfigSmartDNSState(transaction *agentWSConfigTransaction) {
	transaction.SmartDNSSHA256 = ""
	transaction.SmartDNSAppliedSHA256 = ""
	transaction.SmartDNSHealthKnownAtFailure = false
	transaction.SmartDNSHealthyAtFailure = false
	transaction.SmartDNSSourceSHA256 = ""
	transaction.SmartDNSRoutingSHA256 = ""
	transaction.SmartDNSHealthKnown = false
	transaction.SmartDNSHealthy = false
	transaction.SmartDNSDomesticKnown = false
	transaction.SmartDNSDomesticListener = false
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
	if !validHash(msg.AppliedSHA256, msg.ApplyState == "failed") || len(msg.Message) > 2048 {
		return fmt.Errorf("配置事务 ACK 摘要或消息无效")
	}
	settings, err := a.store.GetSettings()
	if err != nil { return err }
	key := "agent_config_transaction_" + machineCode
	var transaction agentWSConfigTransaction
	if err := json.Unmarshal([]byte(settings[key]), &transaction); err != nil {
		return fmt.Errorf("当前 Agent 没有有效的待确认配置事务")
	}
	// config.unchanged acknowledges the already-applied snapshot, not a
	// newly allocated Apply transaction. Its request ID is fresh, while its
	// generation and digest pair must match the persisted applied transaction.
	if msg.ApplyState == "unchanged" {
		if transaction.Generation != msg.ConfigGeneration ||
			(transaction.State != "applied" && transaction.State != "activated") ||
			transaction.ApplyState != "applied" ||
			transaction.AppliedSHA256 != transaction.DesiredSHA256 ||
			msg.AppliedSHA256 != transaction.DesiredSHA256 ||
			msg.RollbackState != "none" {
			return fmt.Errorf("配置未变更确认与当前已应用 generation 或摘要不匹配")
		}
		clearLegacyAgentWSConfigSmartDNSState(&transaction)
		encoded, err := json.Marshal(transaction)
		if err != nil { return err }
		if err := a.store.UpdateSettings(map[string]string{key: string(encoded)}); err != nil {
			return fmt.Errorf("清理旧版配置事务状态失败: %w", err)
		}
		return nil
	}
	if transaction.ID != msg.ID || transaction.Generation != msg.ConfigGeneration {
		return fmt.Errorf("配置事务 ACK 已过期或不匹配")
	}
	if transaction.State == "applied" || transaction.State == "activated" || transaction.State == "failed" {
		if transaction.ApplyState == msg.ApplyState && transaction.RollbackState == msg.RollbackState &&
			transaction.AppliedSHA256 == msg.AppliedSHA256 {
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
		
	}
	transaction.State = "applied"
	if msg.ApplyState == "failed" {
		transaction.State = "failed"
	}
	transaction.ApplyState = msg.ApplyState
	transaction.RollbackState = msg.RollbackState
	transaction.AppliedSHA256 = msg.AppliedSHA256
	// Legacy SmartDNS receipt fields remain readable during rolling upgrades,
	// but are cleared from all newly persisted Mihomo-only state.
	clearLegacyAgentWSConfigSmartDNSState(&transaction)
	transaction.Message = sanitizeAgentWebSocketText(msg.Message)
	transaction.ServerReceivedAt = time.Now().Unix()
	encoded, err := json.Marshal(transaction)
	if err != nil { return err }
	if err := a.store.UpdateSettings(map[string]string{key: string(encoded)}); err != nil {
		return fmt.Errorf("持久化配置事务 ACK 失败: %w", err)
	}
	if msg.ApplyState == "failed" {
		slog.Warn("Agent 配置应用失败", "machine_code", machineCode, "request_id", transaction.ID,
			"generation", transaction.Generation, "apply_state", transaction.ApplyState, "rollback_state", transaction.RollbackState,
			"desired_sha256", transaction.DesiredSHA256, "applied_sha256", transaction.AppliedSHA256,
			"message", transaction.Message)
	} else {
		slog.Info("Agent 已确认配置应用", "machine_code", machineCode, "request_id", transaction.ID,
			"generation", transaction.Generation, "apply_state", transaction.ApplyState, "rollback_state", transaction.RollbackState,
			"desired_sha256", transaction.DesiredSHA256, "applied_sha256", transaction.AppliedSHA256)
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
	if !validHash(msg.AppliedSHA256, false) {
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
		transaction.DesiredSHA256 != msg.AppliedSHA256 ||
		transaction.ApplyState != "applied" || transaction.AppliedSHA256 != msg.AppliedSHA256 {
		return fmt.Errorf("Activated receipt 与已确认 Apply 快照不匹配")
	}
	if transaction.State == "activated" {
		clearLegacyAgentWSConfigSmartDNSState(&transaction)
		encoded, err := json.Marshal(transaction)
		if err != nil { return err }
		if err := a.store.UpdateSettings(map[string]string{key: string(encoded)}); err != nil {
			return fmt.Errorf("清理旧版 Activated 状态失败: %w", err)
		}
		return nil
	}
	if transaction.State != "applied" {
		return fmt.Errorf("只有 Applied 状态事务可以进入 Activated")
	}
	transaction.State = "activated"
	transaction.ActivatedAt = time.Now().Unix()
	clearLegacyAgentWSConfigSmartDNSState(&transaction)
	encoded, err := json.Marshal(transaction)
	if err != nil {
		return err
	}
	if err := a.store.UpdateSettings(map[string]string{key: string(encoded)}); err != nil {
		return fmt.Errorf("持久化 Activated 状态失败: %w", err)
	}
	slog.Info("Agent 配置已完成激活", "machine_code", machineCode, "request_id", transaction.ID,
		"generation", transaction.Generation, "desired_sha256", transaction.DesiredSHA256,
		"applied_sha256", transaction.AppliedSHA256, "activated_at", transaction.ActivatedAt)
	a.publishBrowserEvent(map[string]any{
		"type": "agent.config.updated", "machine_code": machineCode,
		"generation": transaction.Generation, "request_id": transaction.ID,
		"state": "activated", "desired_sha256": transaction.DesiredSHA256,
		"applied_sha256": transaction.AppliedSHA256, "activated_at": transaction.ActivatedAt,
	})
	return nil
}


func (a *App) ackAgentWSHostEgress(machineCode string, msg agentWSMessage) error {
	if strings.TrimSpace(msg.ID) == "" || msg.ConfigGeneration == 0 ||
		strings.TrimSpace(msg.HostEgressTransactionID) == "" || len(msg.HostEgressTransactionID) > 128 ||
		msg.HostEgressGeneration == 0 {
		return fmt.Errorf("Host Egress ACK 缺少事务 ID 或 generation")
	}
	if msg.HostEgressState != "acknowledged" && msg.HostEgressState != "recovery_required" &&
		msg.HostEgressState != "recovered" && msg.HostEgressState != "rejected" && msg.HostEgressState != "expired" {
		return fmt.Errorf("Host Egress ACK 状态无效")
	}
	settings, err := a.store.GetSettings()
	if err != nil { return err }
	key := "agent_config_transaction_" + machineCode
	generationKey := "host_egress_generation_" + machineCode
	lastGeneration := uint64(0)
	if rawGeneration := strings.TrimSpace(settings[generationKey]); rawGeneration != "" {
		parsed, parseErr := strconv.ParseUint(rawGeneration, 10, 64)
		if parseErr != nil { return fmt.Errorf("持久化 Host Egress generation 已损坏") }
		lastGeneration = parsed
	}
	var transaction agentWSConfigTransaction
	if err := json.Unmarshal([]byte(settings[key]), &transaction); err != nil {
		return fmt.Errorf("当前 Agent 没有有效的配置事务")
	}
	if transaction.ID != msg.ID || transaction.Generation != msg.ConfigGeneration ||
		transaction.State != "activated" || transaction.ApplyState != "applied" ||
		transaction.AppliedSHA256 != transaction.DesiredSHA256 {
		return fmt.Errorf("Host Egress ACK 与当前已激活配置事务不匹配")
	}
	// An exact ACK already persisted by the Server remains idempotent after
	// the short evidence freshness window. This is essential when the Server
	// committed the ACK but the WebSocket confirmation was lost.
	if msg.HostEgressGeneration == lastGeneration {
		if transaction.HostEgressGeneration == msg.HostEgressGeneration &&
			transaction.PlanGeneration == msg.PlanGeneration &&
			transaction.PlanSHA256 == msg.PlanSHA256 &&
			transaction.PolicySHA256 == msg.PolicySHA256 &&
			transaction.HostEgressTransactionID == msg.HostEgressTransactionID &&
			transaction.HostEgressState == msg.HostEgressState &&
			transaction.HostAttestationSHA256 == msg.HostAttestationSHA256 &&
			transaction.NetworkIdentitySHA256 == msg.NetworkIdentitySHA256 &&
			transaction.RuntimeConfigSHA256 == msg.RuntimeConfigSHA256 &&
			transaction.NFTExpectedSHA256 == msg.NFTExpectedSHA256 &&
			transaction.NFTReadbackSHA256 == msg.NFTReadbackSHA256 &&
			transaction.HostEgressObservedAt == msg.HostEgressObservedAt &&
			transaction.HostEgressExpiresAt == msg.HostEgressExpiresAt {
			return nil
		}
		return fmt.Errorf("同一 Host Egress generation 收到冲突的重复 ACK")
	}
	validHash := func(value string) bool {
		decoded, decodeErr := hex.DecodeString(value)
		return decodeErr == nil && len(decoded) == 32 && value == strings.ToLower(value)
	}
	if msg.HostEgressState == "acknowledged" {
		if !validHash(msg.HostAttestationSHA256) || !validHash(msg.NetworkIdentitySHA256) ||
			!validHash(msg.RuntimeConfigSHA256) || !validHash(msg.NFTExpectedSHA256) ||
			!validHash(msg.NFTReadbackSHA256) {
			return fmt.Errorf("Host Egress ACK 证据摘要无效")
		}
		if msg.RuntimeConfigSHA256 != transaction.AppliedSHA256 ||
			msg.NFTExpectedSHA256 != msg.NFTReadbackSHA256 {
			return fmt.Errorf("Host Egress ACK 配置摘要或 nft readback 不匹配")
		}
		if msg.PlanGeneration == 0 {
			if msg.PlanSHA256 != "" || msg.PolicySHA256 != "" { return fmt.Errorf("Plan v2 ACK 缺少 generation") }
		} else if !validHash(msg.PlanSHA256) || !validHash(msg.PolicySHA256) {
			return fmt.Errorf("Plan v2 ACK 摘要无效")
		}
		now := time.Now().Unix()
		if msg.HostEgressObservedAt <= 0 || msg.HostEgressExpiresAt <= msg.HostEgressObservedAt ||
			msg.HostEgressObservedAt > now || msg.HostEgressExpiresAt <= now ||
			msg.HostEgressExpiresAt-msg.HostEgressObservedAt > 300 || now-msg.HostEgressObservedAt > 120 {
			return fmt.Errorf("Host Egress ACK 证据已过期、未来时间或超出 freshness 窗口")
		}
	}
	if msg.HostEgressGeneration != lastGeneration+1 ||
		msg.HostEgressTransactionID == transaction.HostEgressTransactionID ||
		!strings.HasPrefix(msg.HostEgressTransactionID, fmt.Sprintf("heg-%d-", msg.HostEgressGeneration)) {
		return fmt.Errorf("Host Egress generation 非单调递增或事务 ID 未绑定 generation")
	}
	transaction.HostEgressTransactionID = msg.HostEgressTransactionID
	transaction.HostEgressGeneration = msg.HostEgressGeneration
	transaction.PlanGeneration = msg.PlanGeneration
	transaction.PlanSHA256 = msg.PlanSHA256
	transaction.PolicySHA256 = msg.PolicySHA256
	transaction.HostEgressState = msg.HostEgressState
	transaction.HostAttestationSHA256 = msg.HostAttestationSHA256
	transaction.NetworkIdentitySHA256 = msg.NetworkIdentitySHA256
	transaction.RuntimeConfigSHA256 = msg.RuntimeConfigSHA256
	transaction.NFTExpectedSHA256 = msg.NFTExpectedSHA256
	transaction.NFTReadbackSHA256 = msg.NFTReadbackSHA256
	transaction.HostEgressObservedAt = msg.HostEgressObservedAt
	transaction.HostEgressExpiresAt = msg.HostEgressExpiresAt
	transaction.HostEgressReceivedAt = time.Now().Unix()
	encoded, err := json.Marshal(transaction)
	if err != nil { return err }
	if err := a.store.UpdateSettings(map[string]string{
		key: string(encoded), generationKey: strconv.FormatUint(msg.HostEgressGeneration, 10),
	}); err != nil {
		return fmt.Errorf("持久化 Host Egress ACK 失败: %w", err)
	}
	a.publishBrowserEvent(map[string]any{
		"type": "agent.host_egress.updated", "machine_code": machineCode,
		"config_generation": transaction.Generation,
		"host_egress_generation": transaction.HostEgressGeneration,
		"transaction_id": transaction.HostEgressTransactionID,
		"state": transaction.HostEgressState,
		"received_at": transaction.HostEgressReceivedAt,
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
