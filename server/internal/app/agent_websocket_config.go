package app

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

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
