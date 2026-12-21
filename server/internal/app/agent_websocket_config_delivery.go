package app

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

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
	snapshotSmartDNSHash, _ := snapshot["smartdns_sha256"].(string)
	if existing.BaseGenerationKnown {
		if existing.BaseGeneration >= existing.Generation {
			return false
		}
	} else if existing.BaseGeneration != 0 {
		return false
	}
	return snapshot["id"] == existing.ID &&
		snapshot["config_generation"] == float64(existing.Generation) &&
		snapshot["sha256"] == existing.DesiredSHA256 &&
		snapshotSmartDNSHash == existing.SmartDNSSHA256
}


// sameSmartDNSAgentIngressContract compares only stable ingress identity. The
// generation and content digests are assigned after the unchanged decision;
// including them here would make every per-client heartbeat look different.
func sameSmartDNSAgentIngressContract(previous, current *SmartDNSAgentIngressContract) bool {
	if previous == nil || current == nil {
		return previous == nil && current == nil
	}
	return previous.Version == current.Version &&
		previous.Ready == current.Ready &&
		previous.IPv4Address == current.IPv4Address &&
		previous.IPv6Address == current.IPv6Address &&
		reflect.DeepEqual(previous.ClientCIDRs, current.ClientCIDRs) &&
		reflect.DeepEqual(previous.Mappings, current.Mappings)
}

func activeTransactionIngressMatches(payload json.RawMessage, current *SmartDNSAgentIngressContract) bool {
	var snapshot struct {
		IngressContract *SmartDNSAgentIngressContract `json:"ingress_contract"`
	}
	if len(payload) == 0 || json.Unmarshal(payload, &snapshot) != nil {
		return false
	}
	return sameSmartDNSAgentIngressContract(snapshot.IngressContract, current)
}

// failedAgentWSConfigCanBeSuperseded requires both a verified local rollback
// and recovery of SmartDNS readiness since the failed receipt. A fresh request
// ID alone is not enough: while the resolver remains fail-closed/unhealthy,
// the Server sends a wait response instead of retrying the same failing Apply.
func failedAgentWSConfigCanBeSuperseded(existing agentWSConfigTransaction, requestID string, activeGeneration uint64, runtimeMode, clientHash, clientSmartDNSHash, desiredSHA256, smartDNSSHA256 string, smartDNSHealthy bool) bool {
	rollbackVerified := existing.RollbackState == "succeeded"
	recoveredFromPreparedJournal := existing.RollbackState == "failed" &&
		(runtimeMode == "managed" || runtimeMode == "bootstrap_direct")
	runtimeModeCompatible := runtimeMode == "" || runtimeMode == "managed" || runtimeMode == "bootstrap_direct"
	generationMatches := existing.BaseGenerationKnown && activeGeneration == existing.BaseGeneration
	// Legacy transactions did not persist their base generation. They may only
	// be superseded after a successful rollback when both restored file digests
	// exactly match the digests reported in the durable failure receipt.
	legacyRollbackMatches := !existing.BaseGenerationKnown && rollbackVerified &&
		activeGeneration > 0 && activeGeneration < existing.Generation &&
		existing.AppliedSHA256 != "" && clientHash == existing.AppliedSHA256 &&
		clientSmartDNSHash == existing.SmartDNSAppliedSHA256
	if existing.State != "failed" || existing.ID == requestID ||
		(!rollbackVerified && !recoveredFromPreparedJournal) || existing.Generation == 0 ||
		!validAgentWSConfigSnapshot(existing) ||
		(!generationMatches && !legacyRollbackMatches) || !runtimeModeCompatible {
		return false
	}
	desiredChanged := desiredSHA256 != existing.DesiredSHA256 || smartDNSSHA256 != existing.SmartDNSSHA256
	// Older persisted failed transactions predate the readiness snapshot.
	// Treat unknown-at-failure as not-ready so a later healthy heartbeat can
	// recover them once, without reopening a retry loop.
	smartDNSRecovered := (!existing.SmartDNSHealthKnownAtFailure || !existing.SmartDNSHealthyAtFailure) &&
		smartDNSHealthy
	return desiredChanged || smartDNSRecovered
}

func (a *App) sendAgentWSConfig(conn *websocket.Conn, machineCode, requestID, clientHash, clientSmartDNSHash string, clientGeneration uint64, runtimeMode string) error {
	// A pending transaction is an immutable recovery record. Never rebuild it
	// from mutable settings or replace it with a new request after reconnect.
	persisted, loadErr := a.store.GetSettings()
	if loadErr != nil {
		return fmt.Errorf("读取 Agent 待恢复事务失败: %w", loadErr)
	}
	transactionKey := "agent_config_transaction_" + machineCode
	currentSmartDNSHealthy := false
	var failedTransaction *agentWSConfigTransaction
	var currentStatus map[string]any
	if json.Unmarshal([]byte(persisted["agent_status_"+machineCode]), &currentStatus) == nil {
		currentSmartDNSHealthy, _ = currentStatus["smartdns_dns_healthy"].(bool)
	}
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
				return fmt.Errorf("Agent 失败配置事务尚未验证恢复 request_id=%q generation=%d rollback_state=%q runtime_mode=%q；拒绝新请求 %q", existing.ID, existing.Generation, existing.RollbackState, runtimeMode, requestID)
			}
			failedCopy := existing
			failedTransaction = &failedCopy
		}
		// Pending, Applied and same-ID Failed transactions are replayed only
		// from their exact immutable snapshot. A resolved failed transaction is
		// retried only after the recorded SmartDNS readiness failure has cleared.
		if existing.State == "pending" || existing.State == "applied" ||
			(existing.State == "failed" && existing.ID == requestID) {
			if existing.ID != requestID {
				return fmt.Errorf("Agent 存在未完成配置事务 request_id=%q generation=%d state=%q；拒绝新请求 %q 覆盖，请先恢复原事务", existing.ID, existing.Generation, existing.State, requestID)
			}
			if !validAgentWSConfigSnapshot(existing) {
				return fmt.Errorf("Agent 待恢复配置事务缺少有效的不可变配置快照")
			}
			var snapshot map[string]any
			if err := json.Unmarshal(existing.Payload, &snapshot); err != nil {
				return fmt.Errorf("解析 Agent 待恢复配置快照失败: %w", err)
			}
			if existing.State == "pending" {
				if err := writeAgentWSJSON(conn, machineCode, snapshot); err != nil {
					return fmt.Errorf("重放 Agent 原配置事务失败: %w", err)
				}
			} else {
				receiptType := "config.acknowledged"
				if existing.State == "failed" {
					receiptType = "config.failed"
				}
				receipt := map[string]any{
					"type": receiptType, "id": existing.ID,
					"config_generation": existing.Generation,
					"sha256": existing.DesiredSHA256,
					"smartdns_sha256": existing.SmartDNSSHA256,
					"apply_state": "acknowledged",
					"applied_sha256": existing.AppliedSHA256,
					"smartdns_applied_sha256": existing.SmartDNSAppliedSHA256,
					"rollback_state": existing.RollbackState,
					"message": existing.Message, "ok": true,
				}
				if existing.State == "failed" {
					receipt["apply_state"] = "failed"
				}
				if err := writeAgentWSJSON(conn, machineCode, receipt); err != nil {
					return fmt.Errorf("重放 Agent 持久化配置结果失败: %w", err)
				}
			}
			slog.Info("Agent 配置事务已重放", "machine_code", machineCode, "request_id", existing.ID, "generation", existing.Generation, "state", existing.State, "desired_sha256", existing.DesiredSHA256, "smartdns_sha256", existing.SmartDNSSHA256)
			return nil
		}
	}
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
	// Bind an explicit Apply authorization to the exact saved source document,
	// before runtime-only DNS and platform projections are added.
	sourceYAML := yml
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

	// The authorization must bind the post-normalization persisted source bytes.
	sourceYAML = yml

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
			if strings.TrimSpace(machineCode) != "" && owner == strings.TrimSpace(machineCode) {
				refs = append(refs, SmartDNSProxyRef{Name: proxy.Name, Enabled: proxy.Enabled})
			}
		}
		var mappings []SmartDNSClientRuntimeMapping
		yml, generatedPerClientSmartDNS, mappings, err = buildSmartDNSPerClientRuntimeConfigsWithIngress(yml, routing, refs, ingressContract.IPv4Address, ingressContract.IPv6Address)
		if err != nil {
			return fmt.Errorf("生成 per-client Mihomo/SmartDNS 联合运行配置失败: %w", err)
		}
		if len(mappings) != len(ingressContract.ClientCIDRs)*2 {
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
	smartDNSSourceYAML := smartDNSYAML
	smartDNSRoutingSourceYAML := persisted["smartdns_routing_config_"+machineCode]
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
	if smartDNSUnsupported {
		smartDNSYAML = ""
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
	if failedTransaction != nil && !failedAgentWSConfigCanBeSuperseded(
		*failedTransaction, requestID, clientGeneration, runtimeMode, clientHash, clientSmartDNSHash, hash, smartDNSHash, currentSmartDNSHealthy,
	) {
		slog.Warn("Agent 配置下发等待：上一失败事务尚未满足重试条件", "machine_code", machineCode, "request_id", requestID, "previous_request_id", failedTransaction.ID, "generation", failedTransaction.Generation, "rollback_state", failedTransaction.RollbackState)
		if err := writeAgentWSJSON(conn, machineCode, map[string]any{
			"type": "config.failed.wait", "id": requestID,
			"config_generation": clientGeneration,
			"message": "上一配置事务已失败并完成回滚；当前配置未变化且 SmartDNS 尚未恢复健康，保持 fail-closed，等待配置变化或代理出口和 DNS 健康检查恢复后再重试",
		}); err != nil {
			return fmt.Errorf("发送失败事务等待状态失败: %w", err)
		}
		return nil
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
	// An unchanged response acknowledges the already-active generation. It
	// must not allocate or persist a new transaction: the Agent lifecycle
	// accepts unchanged only for its exact durably activated generation.
	var activeTransaction agentWSConfigTransaction
	activeTransactionRaw := strings.TrimSpace(persisted[transactionKey])
	activeTransactionValid := activeTransactionRaw != "" &&
		json.Unmarshal([]byte(activeTransactionRaw), &activeTransaction) == nil &&
		activeTransaction.State == "activated" &&
		activeTransaction.ApplyState == "applied" &&
		activeTransaction.Generation == currentGeneration &&
		activeTransaction.DesiredSHA256 == hash &&
		activeTransaction.AppliedSHA256 == hash &&
		activeTransaction.SmartDNSSHA256 == smartDNSHash &&
		activeTransaction.SmartDNSAppliedSHA256 == smartDNSHash &&
		activeTransaction.SourceYAMLSHA256 == agentConfigSourceHash(sourceYAML) &&
		activeTransaction.SmartDNSSourceSHA256 == agentConfigSourceHash(smartDNSSourceYAML) &&
		activeTransaction.SmartDNSRoutingSHA256 == agentSmartDNSRoutingSourceHash(smartDNSRoutingSourceYAML) &&
		activeTransactionIngressMatches(activeTransaction.Payload, ingressContract)
	// A matching file hash is not proof that this Agent volume still owns the
	// activated generation. Reinstallation clears the local lifecycle state while
	// the controller retains its transaction; require the Agent to report the
	// exact durable Managed generation before returning config.unchanged.
	if currentGeneration > 0 && clientGeneration == currentGeneration &&
		activeTransactionValid && clientHash == hash &&
		clientSmartDNSHash == smartDNSHash {
		if err := writeAgentWSJSON(conn, machineCode, map[string]any{
			"type": "config.unchanged", "id": requestID, "sha256": hash,
			"smartdns_sha256": smartDNSHash, "config_generation": currentGeneration,
		}); err != nil {
			return fmt.Errorf("发送配置未变更确认失败: %w", err)
		}
		slog.Info("Agent 配置未变化，继续使用已激活代次", "machine_code", machineCode, "request_id", requestID, "generation", currentGeneration, "sha256", hash, "smartdns_sha256", smartDNSHash)
		return nil
	}
	// A regular config.request may recover an immutable transaction, confirm an
	// unchanged generation, or perform a narrowly-scoped SmartDNS health
	// transition. It may not publish changed operator configuration or recreate
	// a lost Agent generation without a one-shot explicit Apply authorization.
	authorizationValid := validAgentConfigApplyAuthorization(
		persisted[agentConfigApplyAuthorizationKey(machineCode)], sourceYAML, smartDNSSourceYAML, smartDNSRoutingSourceYAML, currentGeneration,
	)
	healthTransition := activeTransactionRaw != "" &&
		activeTransaction.State == "activated" &&
		activeTransaction.Generation == currentGeneration &&
		clientGeneration == currentGeneration &&
		activeTransaction.SourceYAMLSHA256 == agentConfigSourceHash(sourceYAML) &&
		activeTransaction.SmartDNSSourceSHA256 == agentConfigSourceHash(smartDNSSourceYAML) &&
		activeTransaction.SmartDNSRoutingSHA256 == agentSmartDNSRoutingSourceHash(smartDNSRoutingSourceYAML) &&
		((activeTransaction.SmartDNSHealthKnown && activeTransaction.SmartDNSHealthy != currentSmartDNSHealthy) ||
			(activeTransaction.SmartDNSDomesticKnown && domesticReported && activeTransaction.SmartDNSDomesticListener != domesticListener))
	bootstrap := currentGeneration == 0 && activeTransactionRaw == ""
	policyReview, reviewErr := a.store.AgentPolicyReview(machineCode)
	if reviewErr != nil {
		return fmt.Errorf("读取 Agent 策略复核状态失败: %w", reviewErr)
	}
	if !bootstrap && strings.TrimSpace(policyReview) != "" {
		slog.Warn("Agent 配置下发被策略复核门禁阻止", "machine_code", machineCode, "request_id", requestID, "generation", clientGeneration, "current_generation", currentGeneration)
		if err := writeAgentWSJSON(conn, machineCode, map[string]any{
			"type": "config.failed.wait", "id": requestID,
			"config_generation": clientGeneration,
			"message": "节点策略输入在显式 Apply 后发生变化，当前批准快照已失效；请复核并保存完整节点 YAML 后重新点击“校验并应用配置”。",
		}); err != nil {
			return fmt.Errorf("发送策略复核等待状态失败: %w", err)
		}
		return nil
	}
	if !authorizationValid && !healthTransition && !bootstrap {
		slog.Warn("Agent 配置下发被显式 Apply 授权门禁阻止", "machine_code", machineCode, "request_id", requestID, "client_generation", clientGeneration, "current_generation", currentGeneration, "authorization_valid", authorizationValid, "health_transition", healthTransition, "bootstrap", bootstrap)
		if err := writeAgentWSJSON(conn, machineCode, map[string]any{
			"type": "config.failed.wait", "id": requestID,
			"config_generation": clientGeneration,
			"message": "当前配置与已授权快照不同，或 Agent 已丢失已激活代次；普通 config.request 不会创建新 generation。请在节点设备详情点击“校验并应用配置”。",
		}); err != nil {
			return fmt.Errorf("发送显式 Apply 等待状态失败: %w", err)
		}
		return nil
	}
	if currentGeneration == ^uint64(0) {
		return fmt.Errorf("Agent 配置 generation 已耗尽")
	}
	configGeneration := currentGeneration + 1
	if ingressContract != nil {
		ingressContract.Generation = configGeneration
		ingressContract.MihomoSHA256 = hash
		ingressContract.SmartDNSSHA256 = smartDNSHash
		ingressContract.MappingSHA256, err = smartDNSIngressMappingDigest(ingressContract.Mappings)
		if err != nil { return fmt.Errorf("计算 per-client 稳定映射摘要失败: %w", err) }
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
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("序列化 Agent 配置快照失败: %w", err)
	}
	if len(payloadJSON) > 2<<20 {
		return fmt.Errorf("Agent 配置事务快照超过 2 MiB 限制")
	}
	pendingTransaction := map[string]any{
		"id": requestID, "generation": configGeneration, "base_generation": clientGeneration, "base_generation_known": true, "desired_sha256": hash,
		"smartdns_sha256": smartDNSHash, "source_yaml_sha256": agentConfigSourceHash(sourceYAML),
		"smartdns_source_sha256": agentConfigSourceHash(smartDNSSourceYAML),
		"smartdns_routing_sha256": agentSmartDNSRoutingSourceHash(smartDNSRoutingSourceYAML),
		"smartdns_health_known": runtimeStatus["smartdns_available"] == true,
		"smartdns_healthy": currentSmartDNSHealthy,
		"smartdns_domestic_known": domesticReported,
		"smartdns_domestic_listener": domesticListener,
		"state": "pending", "issued_at": time.Now().Unix(),
		"payload": json.RawMessage(payloadJSON),
	}
	pendingJSON, err := json.Marshal(pendingTransaction)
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
	slog.Info("Agent 配置下发成功，等待 Agent 应用回执", "machine_code", machineCode, "request_id", requestID, "generation", configGeneration, "mihomo_bytes", len(yml), "mihomo_sha256", hash, "smartdns_bytes", len(smartDNSYAML), "smartdns_sha256", smartDNSHash)
	return nil
}
