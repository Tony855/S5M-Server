package app

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
)

type agentWSConfigTransaction struct {
	Payload json.RawMessage `json:"payload,omitempty"`
	IssuedAt int64 `json:"issued_at,omitempty"`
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
	// config.unchanged acknowledges the already-applied snapshot, not a
	// newly allocated Apply transaction. Its request ID is fresh, while its
	// generation and digest pair must match the persisted applied transaction.
	if msg.ApplyState == "unchanged" {
		if transaction.Generation != msg.ConfigGeneration ||
			(transaction.State != "applied" && transaction.State != "activated") ||
			transaction.ApplyState != "applied" ||
			transaction.AppliedSHA256 != transaction.DesiredSHA256 ||
			transaction.SmartDNSAppliedSHA256 != transaction.SmartDNSSHA256 ||
			msg.AppliedSHA256 != transaction.DesiredSHA256 ||
			msg.SmartDNSAppliedSHA256 != transaction.SmartDNSSHA256 ||
			msg.RollbackState != "none" {
			return fmt.Errorf("配置未变更确认与当前已应用 generation 或摘要不匹配")
		}
		return nil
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
