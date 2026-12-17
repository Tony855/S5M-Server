package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

func sendPendingHostEgressAck(conn *websocket.Conn, verified hostEgressVerifiedAttestation, verificationErr error) error {
	path := hostEgressAckPath()
	pending, err := readPendingHostEgressAck(path)
	if err != nil {
		return fmt.Errorf("读取持久化 Host Egress ACK 失败: %w", err)
	}
	if pending == nil {
		if verificationErr != nil {
			return nil
		}
		candidate := pendingHostEgressAckFromVerified(verified)
		last, err := readPendingHostEgressAck(lastHostEgressAckPath())
		if err != nil {
			return fmt.Errorf("读取最近一次已确认 Host Egress ACK 失败: %w", err)
		}
		if last != nil && *last == candidate {
			return nil
		}
		if err := persistPendingHostEgressAck(path, candidate); err != nil {
			return fmt.Errorf("持久化 Host Egress ACK 失败，拒绝发送: %w", err)
		}
		pending = &candidate
	}
	lifecycle, err := readAgentRuntimeLifecycleState()
	if err != nil {
		return fmt.Errorf("读取 Host Egress ACK 关联的 Agent 生命周期失败: %w", err)
	}
	if lifecycle.Mode != agentRuntimeManaged || !lifecycle.PolicyActivated ||
		pending.ID != lifecycle.LastActivatedRequestID ||
		pending.ConfigGeneration != lifecycle.ActivatedGeneration ||
		pending.RuntimeConfigSHA256 != lifecycle.PolicySHA256 ||
		pending.RuntimeConfigSHA256 != lifecycle.LastKnownGoodSHA256 {
		return fmt.Errorf("待确认 Host Egress ACK 与当前 Activated 配置代际不匹配；保留原记录并阻止发送")
	}
	if err := writeAgentWSJSON(conn, map[string]any{
		"type": "host_egress.ack",
		"id": pending.ID,
		"config_generation": pending.ConfigGeneration,
		"host_egress_transaction_id": pending.HostEgressTransactionID,
		"host_egress_generation": pending.HostEgressGeneration,
		"plan_generation": pending.PlanGeneration,
		"plan_sha256": pending.PlanSHA256,
		"policy_sha256": pending.PolicySHA256,
		"host_egress_state": pending.HostEgressState,
		"host_attestation_sha256": pending.HostAttestationSHA256,
		"network_identity_sha256": pending.NetworkIdentitySHA256,
		"runtime_config_sha256": pending.RuntimeConfigSHA256,
		"nft_expected_sha256": pending.NFTExpectedSHA256,
		"nft_readback_sha256": pending.NFTReadbackSHA256,
		"host_egress_observed_at": pending.HostEgressObservedAt,
		"host_egress_expires_at": pending.HostEgressExpiresAt,
	}); err != nil {
		return fmt.Errorf("发送 Host Egress ACK 失败，持久化记录保留用于精确重放: %w", err)
	}
	var ack struct {
		Type string `json:"type"`
		ID string `json:"id"`
		ConfigGeneration uint64 `json:"config_generation"`
		HostEgressGeneration uint64 `json:"host_egress_generation"`
		PlanGeneration uint64 `json:"plan_generation"`
		PlanSHA256 string `json:"plan_sha256"`
		PolicySHA256 string `json:"policy_sha256"`
		State string `json:"state"`
		OK bool `json:"ok"`
		Message string `json:"message"`
	}
	if err := readAgentWSJSONStrict(conn, &ack, 30*time.Second); err != nil {
		return fmt.Errorf("读取 Host Egress ACK 确认失败，持久化记录保留用于精确重放: %w", err)
	}
	if ack.Type != "host_egress.acknowledged" || ack.ID != pending.ID ||
		ack.ConfigGeneration != pending.ConfigGeneration ||
		ack.HostEgressGeneration != pending.HostEgressGeneration ||
		ack.PlanGeneration != pending.PlanGeneration ||
		ack.PlanSHA256 != pending.PlanSHA256 ||
		ack.PolicySHA256 != pending.PolicySHA256 ||
		ack.State != pending.HostEgressState || !ack.OK {
		return fmt.Errorf("主控端 Host Egress ACK 确认无效，持久化记录保留: %s", ack.Message)
	}
	if err := persistPendingHostEgressAck(lastHostEgressAckPath(), *pending); err != nil {
		return fmt.Errorf("主控端已确认 Host Egress ACK，但保存最近确认记录失败: %w", err)
	}
	if err := clearPendingHostEgressAck(path); err != nil {
		return fmt.Errorf("主控端已确认 Host Egress ACK，但清理本地待确认记录失败: %w", err)
	}
	return nil
}

// agentManagedSmartDNSTargetDigest binds only a controller-managed SmartDNS
// snapshot to the Managed policy generation. An Agent-local SmartDNS config is
// intentionally preserved when the controller omits the optional snapshot, but
// it is not part of the controller's desired digest and must not be ACKed as such.
func agentManagedSmartDNSTargetDigest(managedYAML, managedSHA256 string, featureSupported bool) string {
	if !featureSupported || strings.TrimSpace(managedYAML) == "" {
		return ""
	}
	return strings.TrimSpace(managedSHA256)
}

// agentManagedRollbackDigestsMatch verifies the active Mihomo LKG digest and,
// when one exists, the SmartDNS digest tracked by the Managed lifecycle. An
// empty SmartDNS LKG digest means SmartDNS is Agent-local/unmanaged and must not
// participate in the rollback comparison.
func agentManagedRollbackDigestsMatch(appliedHash, observedSmartDNSHash, lastKnownGoodHash, lastKnownGoodSmartDNSHash string) bool {
	if appliedHash != lastKnownGoodHash {
		return false
	}
	return lastKnownGoodSmartDNSHash == "" || observedSmartDNSHash == lastKnownGoodSmartDNSHash
}

func runAgentWebSocketSession(cfg Config, bindingGeneration uint64) error {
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
			return fmt.Errorf("WebSocket 握手失败：HTTP %d：%w", response.StatusCode, err)
		}
		return fmt.Errorf("WebSocket 连接失败：%w", err)
	}
	if !setAgentActiveWebSocket(conn, bindingGeneration) {
		_ = conn.WriteControl(websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseNormalClosure, "Agent binding changed during connect"),
			time.Now().Add(time.Second))
		_ = conn.Close()
		return fmt.Errorf("绑定凭证已更新，取消旧 WebSocket 会话")
	}
	defer clearAgentActiveWebSocket(conn)
	defer conn.Close()
	defer forgetAgentWSWriteLock(conn)
	conn.SetReadLimit(3 << 20)
	_ = conn.SetWriteDeadline(time.Now().Add(8 * time.Second))
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	var welcome struct {
		Type                 string `json:"type"`
		Protocol             int    `json:"protocol"`
		HeartbeatIntervalSec int    `json:"heartbeat_interval_sec"`
	}
	if err := conn.ReadJSON(&welcome); err != nil {
		return fmt.Errorf("读取 WebSocket 欢迎消息失败：%w", err)
	}
	if welcome.Type != "welcome" || welcome.Protocol != 1 {
		return fmt.Errorf("WebSocket 协议版本或欢迎消息无效")
	}
	// A rebind can close the socket while the welcome frame is being processed.
	// Publish connected only if this exact socket still owns the current binding.
	if !markAgentWebSocketConnected(conn, bindingGeneration) {
		return fmt.Errorf("绑定凭证已更新，拒绝激活旧 WebSocket 会话")
	}
	agentConnectionFailed.Store(false)

	heartbeatInterval := time.Duration(welcome.HeartbeatIntervalSec) * time.Second
	if heartbeatInterval < 5*time.Second || heartbeatInterval > 60*time.Second {
		heartbeatInterval = 30 * time.Second
	}
	// Telemetry and dynamic controller-route refresh run independently from
	// heartbeat/config/command exchanges so DNS or route operations cannot stall
	// the control-plane read/write cycle.
	telemetryCtx, stopTelemetry := context.WithCancel(context.Background())
	telemetryDone := make(chan struct{})
	go func() {
		defer close(telemetryDone)
		runAgentTelemetryPublisher(telemetryCtx, conn)
	}()
	// The per-connection write lock must remain registered until every
	// telemetry write has returned. Otherwise a reconnect teardown could
	// delete the lock while a writer is waiting on it, allowing a second
	// mutex to be created for the same live connection.
	routeRefreshDone := make(chan struct{})
	go func() {
		defer close(routeRefreshDone)
		runAgentRouteRefreshLoop(telemetryCtx, cfg.CentralURL, heartbeatInterval)
	}()
	// Join both per-session workers before the socket is torn down or a new
	// session starts. Route refresh can no longer outlive its binding session.
	defer func() {
		stopTelemetry()
		<-telemetryDone
		<-routeRefreshDone
	}()

	for {
		// 1. Status/heartbeat is WebSocket-only.
		status := collectMihomoStatus()
		var verifiedHostEgress hostEgressVerifiedAttestation
		var hostEgressVerifyErr error
		if !isRouterOSRuntime() {
			if hostEgressAttestationRuntimeEnabled() {
				verifiedHostEgress, hostEgressVerifyErr = applyHostEgressAttestationStatus(status, time.Now())
			} else {
				hostEgressVerifyErr = os.ErrNotExist
			}
		}
		configSyncError, routeSyncError := agentControlSyncErrors()
		controlError := configSyncError
		if routeSyncError != "" {
			if controlError != "" {
				controlError += "; "
			}
			controlError += routeSyncError
		}
		applyAgentControlError(status, controlError)
		heartbeatID := fmt.Sprintf("hb-%d", time.Now().UnixNano())
		if err := writeAgentWSJSON(conn, map[string]any{
			"type": "heartbeat", "id": heartbeatID, "status": status,
		}); err != nil {
			return fmt.Errorf("发送状态心跳失败：%w", err)
		}
		var heartbeatAck struct {
			Type    string `json:"type"`
			ID      string `json:"id"`
			OK      bool   `json:"ok"`
			Message string `json:"message"`
		}
		if err := readAgentWSJSON(conn, &heartbeatAck, 90*time.Second); err != nil {
			return fmt.Errorf("读取状态心跳确认失败：%w", err)
		}
		if heartbeatAck.Type != "heartbeat.ack" || heartbeatAck.ID != heartbeatID || !heartbeatAck.OK {
			return fmt.Errorf("主控端状态心跳确认无效: %s", heartbeatAck.Message)
		}
		if !isRouterOSRuntime() {
			if err := sendPendingHostEgressAck(conn, verifiedHostEgress, hostEgressVerifyErr); err != nil {
				return err
			}
		}

		// 2. Fetch config on the same socket. A hash prevents needless YAML transfers.
		localHash := ""
		if localData, readErr := configHashSource(); readErr == nil && len(localData) > 0 {
			localHash = controllerConfigHash(localData)
			// If TUN was previously disabled only in this container's runtime
			// copy, a newly available /dev/net/tun + CAP_NET_ADMIN must restore
			// the Master's original enable=true setting. Request the exact
			// controller snapshot again instead of treating its hash as unchanged.
			if runtimeData, runtimeErr := os.ReadFile(mihomoConfigPath()); runtimeErr == nil &&
				controllerTUNNeedsCapabilityResync(localData, runtimeData, tunRuntimeSupported()) {
				localHash = ""
			}
		}
		localSmartDNSHash := ""
		localSmartDNS, smartDNSReadErr := readSmartDNSFileNoFollow(smartDNSConfigPath, 8<<10)
		if smartDNSReadErr != nil && !os.IsNotExist(smartDNSReadErr) {
			return recordAgentConfigSyncFailure(fmt.Errorf("读取本地 SmartDNS 配置摘要失败：%w", smartDNSReadErr))
		}
		if len(localSmartDNS) > 0 {
			localSmartDNSHash = controllerConfigHash(localSmartDNS)
		}
		sendActivationReceipt := func(state agentRuntimeLifecycleState) error {
			if !state.ActivationReceiptPending { return nil }
			if (state.Mode != agentRuntimeManaged && state.Mode != agentRuntimeLocked) || state.ActivatedGeneration == 0 || state.LastActivatedRequestID == "" || state.PolicySHA256 == "" {
				return fmt.Errorf("本地 Activated receipt retry state 不完整")
			}
			if err := writeAgentWSJSON(conn, map[string]any{"type":"config.activated","id":state.LastActivatedRequestID,
				"config_generation":state.ActivatedGeneration,"applied_sha256":state.PolicySHA256,
				"smartdns_applied_sha256":state.LastKnownGoodSmartDNSSHA256}); err != nil { return fmt.Errorf("发送 Activated receipt 失败: %w",err) }
			var ack struct { Type string `json:"type"`; ID string `json:"id"`; ConfigGeneration uint64 `json:"config_generation"`; OK bool `json:"ok"`; Message string `json:"message"` }
			if err := readAgentWSJSONStrict(conn,&ack,30*time.Second); err != nil { return fmt.Errorf("读取 Activated receipt 确认失败: %w",err) }
			if ack.Type != "config.activated.acknowledged" || ack.ID != state.LastActivatedRequestID || ack.ConfigGeneration != state.ActivatedGeneration || !ack.OK {
				return fmt.Errorf("主控端 Activated receipt 确认无效: %s",ack.Message)
			}
			if err := acknowledgeAgentManagedActivationReceipt(state.ActivatedGeneration,state.LastActivatedRequestID,state.PolicySHA256,state.LastKnownGoodSmartDNSSHA256); err != nil {
				return fmt.Errorf("持久化 Activated receipt 确认失败: %w",err)
			}
			return nil
		}
		lifecycleState, stateErr := readAgentRuntimeLifecycleState()
		if stateErr != nil { return recordAgentConfigSyncFailure(fmt.Errorf("读取 Agent 生命周期状态以恢复待处理 Apply 失败: %w",stateErr)) }
		// Retry after reconnect before requesting another generation.
		if err := sendActivationReceipt(lifecycleState); err != nil { return recordAgentConfigSyncFailure(err) }
		lifecycleState, stateErr = readAgentRuntimeLifecycleState()
		if stateErr != nil { return recordAgentConfigSyncFailure(stateErr) }
		configRequestID := fmt.Sprintf("cfg-%d", time.Now().UnixNano())
		if lifecycleState.Mode == agentRuntimeManagedPending && lifecycleState.PendingRequestID != "" { configRequestID = lifecycleState.PendingRequestID }
		if err := writeAgentWSJSON(conn, map[string]any{
			"type": "config.request", "id": configRequestID,
			"config_sha256": localHash, "smartdns_config_sha256": localSmartDNSHash,
			"active_config_generation": activatedRuntimeConfigGeneration(lifecycleState),
			"runtime_mode": string(lifecycleState.Mode),
		}); err != nil {
			return recordAgentConfigSyncFailure(fmt.Errorf("请求配置失败：%w", err))
		}
		var configResponse struct {
			Type    string `json:"type"`
			ID      string `json:"id"`
			SHA256         string `json:"sha256"`
			YAML           string `json:"yaml"`
			SmartDNSSHA256 string `json:"smartdns_sha256"`
			SmartDNSYAML   string `json:"smartdns_yaml"`
			IngressContract *smartDNSPerClientIngressContract `json:"ingress_contract,omitempty"`
			ConfigGeneration uint64 `json:"config_generation"`
			ApplyState string `json:"apply_state"`
			AppliedSHA256 string `json:"applied_sha256"`
			SmartDNSAppliedSHA256 string `json:"smartdns_applied_sha256"`
			RollbackState string `json:"rollback_state"`
			Message        string `json:"message"`
		}
		if err := readAgentWSJSONStrict(conn, &configResponse, 90*time.Second); err != nil {
			return recordAgentConfigSyncFailure(fmt.Errorf("读取配置响应失败：%w", err))
		}
		if configResponse.ID != configRequestID {
			return recordAgentConfigSyncFailure(fmt.Errorf("WebSocket 配置响应 ID 不匹配"))
		}
		if configResponse.Type == "error" {
			return recordAgentConfigSyncFailure(controllerWebSocketResponseError("配置请求", configResponse.Message))
		}
		if err := validateAgentConfigGenerationForLifecycle(configResponse.ConfigGeneration); err != nil {
			return recordAgentConfigSyncFailure(err)
		}

		sendConfigACK := func(applyState, appliedHash, smartDNSAppliedHash, rollbackState, message string) error {
			if configResponse.ConfigGeneration == 0 {
				return nil // Compatibility with legacy controllers that do not issue generations.
			}
			if err := writeAgentWSJSON(conn, map[string]any{
				"type": "config.ack", "id": configRequestID,
				"config_generation": configResponse.ConfigGeneration,
				"apply_state": applyState, "applied_sha256": appliedHash,
				"smartdns_applied_sha256": smartDNSAppliedHash,
				"rollback_state": rollbackState, "message": message,
			}); err != nil {
				return fmt.Errorf("发送配置事务 ACK 失败: %w", err)
			}
			var ack struct {
				Type string `json:"type"`
				ID string `json:"id"`
				ConfigGeneration uint64 `json:"config_generation"`
				OK bool `json:"ok"`
				Message string `json:"message"`
			}
			if err := readAgentWSJSONStrict(conn, &ack, 30*time.Second); err != nil {
				return fmt.Errorf("读取配置事务 ACK 确认失败: %w", err)
			}
			if ack.Type != "config.acknowledged" || ack.ID != configRequestID ||
				ack.ConfigGeneration != configResponse.ConfigGeneration || !ack.OK {
				return fmt.Errorf("主控端配置事务 ACK 确认无效: %s", ack.Message)
			}
			return nil
		}
		switch configResponse.Type {
		case "config.acknowledged":
			lifecycleState, stateErr := readAgentRuntimeLifecycleState()
			if stateErr != nil || lifecycleState.Mode != agentRuntimeManagedPending ||
				lifecycleState.Generation != configResponse.ConfigGeneration ||
				lifecycleState.PendingRequestID != configRequestID ||
				lifecycleState.PendingPolicySHA256 != configResponse.SHA256 ||
				lifecycleState.PendingSmartDNSSHA256 != configResponse.SmartDNSSHA256 ||
				configResponse.ApplyState != "acknowledged" ||
				lifecycleState.AppliedGeneration != configResponse.ConfigGeneration ||
				lifecycleState.AppliedSHA256 != configResponse.SHA256 ||
				lifecycleState.AppliedSmartDNSSHA256 != configResponse.SmartDNSSHA256 ||
				configResponse.AppliedSHA256 != configResponse.SHA256 ||
				configResponse.SmartDNSAppliedSHA256 != configResponse.SmartDNSSHA256 {
				_ = lockAgentRuntimeLifecycle("Master reports durable ACK but local pending Applied snapshot does not match")
				return recordAgentConfigSyncFailure(fmt.Errorf("主控端已持久化 ACK，但本地 Pending/Applied 摘要不匹配，Agent 已锁定"))
			}
			currentConfig, readErr := configHashSource()
			if readErr != nil || controllerConfigHash(currentConfig) != configResponse.SHA256 {
				_ = lockAgentRuntimeLifecycle("Master ACK recovery found active Mihomo bytes do not match")
				return recordAgentConfigSyncFailure(fmt.Errorf("恢复主控 ACK 时本地 Mihomo 配置摘要不匹配，Agent 已锁定"))
			}
			if configResponse.SmartDNSSHA256 != "" {
				currentSmartDNS, smartErr := readSmartDNSFileNoFollow(smartDNSConfigPath, 8<<10)
				if smartErr != nil || controllerConfigHash(currentSmartDNS) != configResponse.SmartDNSSHA256 {
					_ = lockAgentRuntimeLifecycle("Master ACK recovery found active SmartDNS bytes do not match")
					return recordAgentConfigSyncFailure(fmt.Errorf("恢复主控 ACK 时本地 SmartDNS 摘要不匹配，Agent 已锁定"))
				}
			}
			if err := acknowledgeAgentManagedPolicy(configResponse.ConfigGeneration, configRequestID, configResponse.SHA256); err != nil {
				_ = lockAgentRuntimeLifecycle("cannot persist recovered Master acknowledgement")
				return recordAgentConfigSyncFailure(fmt.Errorf("恢复主控 ACK 持久化失败，Agent 已锁定: %w", err))
			}
			if err := activateAgentManagedPolicy(configResponse.ConfigGeneration, configRequestID, configResponse.SHA256); err != nil {
				_ = lockAgentRuntimeLifecycle("recovered acknowledged policy failed activation gate")
				return recordAgentConfigSyncFailure(fmt.Errorf("恢复 Managed 激活失败，Agent 已锁定: %w", err))
			}
			activatedState, stateErr := readAgentRuntimeLifecycleState()
			if stateErr != nil { return recordAgentConfigSyncFailure(stateErr) }
			if err := sendActivationReceipt(activatedState); err != nil { return recordAgentConfigSyncFailure(err) }
		case "config.failed.wait":
			// Master has durably recorded the previous failed Apply and rollback.
			// Keep the Agent in its prior lifecycle mode and expose the warning,
			// but do not replay the same unhealthy SmartDNS transaction in a loop.
			setAgentConfigSyncError("主控端暂缓重试配置事务: " + safeMihomoValidationDiagnostic([]byte(configResponse.Message)))
		case "config.failed":
			lifecycleState, stateErr := readAgentRuntimeLifecycleState()
			if stateErr != nil || lifecycleState.Mode != agentRuntimeManagedPending ||
				lifecycleState.Generation != configResponse.ConfigGeneration ||
				lifecycleState.PendingRequestID != configRequestID ||
				lifecycleState.PendingPolicySHA256 != configResponse.SHA256 ||
				lifecycleState.PendingSmartDNSSHA256 != configResponse.SmartDNSSHA256 ||
				configResponse.ApplyState != "failed" {
				_ = lockAgentRuntimeLifecycle("Master failed receipt does not match local pending transaction")
				return recordAgentConfigSyncFailure(fmt.Errorf("主控端失败结果与本地 Pending 事务不匹配，Agent 已锁定"))
			}
			rollbackVerified := configResponse.RollbackState == "succeeded"
			restoredDigest := ""
			if rollbackVerified && lifecycleState.PendingFrom == agentRuntimeManaged {
				currentConfig, readErr := configHashSource()
				currentSmartDNSHash := ""
				var smartErr error
				if lifecycleState.LastKnownGoodSmartDNSSHA256 != "" {
					var currentSmartDNS []byte
					currentSmartDNS, smartErr = readSmartDNSFileNoFollow(smartDNSConfigPath, 8<<10)
					if smartErr == nil { currentSmartDNSHash = controllerConfigHash(currentSmartDNS) }
				}
				if readErr != nil || smartErr != nil ||
					controllerConfigHash(currentConfig) != lifecycleState.LastKnownGoodSHA256 ||
					currentSmartDNSHash != lifecycleState.LastKnownGoodSmartDNSSHA256 {
					rollbackVerified = false
				} else {
					restoredDigest = lifecycleState.LastKnownGoodSHA256
				}
			}
			if err := abortAgentManagedPolicyApply(rollbackVerified, restoredDigest); err != nil {
				_ = lockAgentRuntimeLifecycle("cannot persist recovered failed Apply rollback state")
				return recordAgentConfigSyncFailure(fmt.Errorf("恢复失败事务回滚状态失败，Agent 已锁定: %w", err))
			}
		case "config.unchanged":
			if err := validateAgentUnchangedConfigForLifecycle(configResponse.ConfigGeneration, configResponse.SHA256, configResponse.SmartDNSSHA256); err != nil {
				return recordAgentConfigSyncFailure(err)
			}
			clearAgentConfigSyncError()
			if err := sendConfigACK("unchanged", configResponse.SHA256, configResponse.SmartDNSSHA256, "none", "本地配置摘要与主控期望一致"); err != nil {
				return recordAgentConfigSyncFailure(err)
			}
		case "config.sync":
			if strings.TrimSpace(configResponse.YAML) == "" {
				return recordAgentConfigSyncFailure(fmt.Errorf("主控端返回空配置"))
			}
			configHash := controllerConfigHash([]byte(configResponse.YAML))
			if !strings.EqualFold(configHash, strings.TrimSpace(configResponse.SHA256)) {
				// Keep strict verification, and expose hashes/size rather than the YAML
				// body so operators can diagnose stale Agent builds or payload mutation.
				return recordAgentConfigSyncFailure(fmt.Errorf("WebSocket 配置 SHA-256 不匹配，拒绝应用（收到=%s，计算=%s，字节数=%d）", strings.TrimSpace(configResponse.SHA256), configHash, len(configResponse.YAML)))
			}
			if err := validateAgentSmartDNSSnapshotPair(configResponse.SmartDNSYAML, configResponse.SmartDNSSHA256); err != nil {
				return recordAgentConfigSyncFailure(err)
			}
			smartDNSConfig := localSmartDNS
			updateSmartDNS := false
			if configResponse.SmartDNSYAML != "" {
				if len(configResponse.SmartDNSYAML) > 8<<10 {
					return recordAgentConfigSyncFailure(fmt.Errorf("主控端 SmartDNS 配置超过 8 KiB 限制，拒绝应用"))
				}
				smartDNSHash := controllerConfigHash([]byte(configResponse.SmartDNSYAML))
				if !strings.EqualFold(smartDNSHash, strings.TrimSpace(configResponse.SmartDNSSHA256)) {
					return recordAgentConfigSyncFailure(fmt.Errorf("WebSocket SmartDNS 配置 SHA-256 校验失败，拒绝联合应用"))
				}
				smartDNSConfig = []byte(configResponse.SmartDNSYAML)
				updateSmartDNS = true
			}
			// Only the optional SmartDNS snapshot delivered by Master belongs to
			// this Managed generation. Preserve Agent-local bytes without claiming
			// that Master requested or owns their digest.
			smartDNSTargetHash := agentManagedSmartDNSTargetDigest(
				configResponse.SmartDNSYAML, configResponse.SmartDNSSHA256, smartDNSFeatureSupported(),
			)
			if hasPerClientSmartDNSDirectives(smartDNSConfig) {
				if configResponse.IngressContract == nil {
					return recordAgentConfigSyncFailure(fmt.Errorf("per-client SmartDNS config lacks generation-bound mapping artifact"))
				}
				if err := validateSmartDNSPerClientGenerationArtifact(*configResponse.IngressContract, configResponse.ConfigGeneration, configHash, smartDNSTargetHash); err != nil {
					return recordAgentConfigSyncFailure(err)
				}
			}
			if configResponse.ConfigGeneration > 0 {
				if err := beginAgentManagedPolicyApply(configResponse.ConfigGeneration, configRequestID, configHash, smartDNSTargetHash); err != nil {
					return recordAgentConfigSyncFailure(err)
				}
			}

			var applyErr error
			if hasPerClientSmartDNSDirectives(smartDNSConfig) {
				if configResponse.IngressContract == nil {
					applyErr = fmt.Errorf("per-client SmartDNS 配置缺少 ingress contract，拒绝联合应用")
				} else {
					applyErr = applyAgentConfigTransactionWithIngress([]byte(configResponse.YAML), smartDNSConfig, updateSmartDNS, cfg.CentralURL, *configResponse.IngressContract)
				}
			} else if configResponse.IngressContract != nil {
				applyErr = fmt.Errorf("shared SmartDNS 配置不应携带 per-client ingress contract")
			} else {
				applyErr = applyAgentConfigTransaction([]byte(configResponse.YAML), smartDNSConfig, updateSmartDNS, cfg.CentralURL)
			}
			if applyErr != nil {
				setAgentConfigSyncError("Mihomo/SmartDNS 联合配置事务失败: " + applyErr.Error())
				fmt.Printf("WebSocket 联合配置应用失败: %s\n", safeMihomoValidationDiagnostic([]byte(applyErr.Error())))
				appliedHash := ""
				if currentConfig, readErr := configHashSource(); readErr == nil && len(currentConfig) > 0 {
					appliedHash = controllerConfigHash(currentConfig)
				}
				smartDNSObservedHash := ""
				if currentSmartDNS, readErr := readSmartDNSFileNoFollow(smartDNSConfigPath, 8<<10); readErr == nil && len(currentSmartDNS) > 0 {
					smartDNSObservedHash = controllerConfigHash(currentSmartDNS)
				}
				// The failure ACK reports a SmartDNS digest only when this transaction
				// attempted to apply a controller-managed SmartDNS snapshot. LKG
				// verification still observes the untouched local file independently.
				smartDNSAppliedHash := ""
				if updateSmartDNS {
					smartDNSAppliedHash = smartDNSObservedHash
				}
				rollbackState := configTransactionRollbackState(applyErr)
				rollbackVerified := rollbackState == "succeeded"
				restoredDigest := ""
				if configResponse.ConfigGeneration > 0 && rollbackVerified {
					lifecycleState, stateErr := readAgentRuntimeLifecycleState()
					if stateErr != nil {
						rollbackVerified = false
					} else if lifecycleState.PendingFrom == agentRuntimeManaged {
						if !agentManagedRollbackDigestsMatch(appliedHash, smartDNSObservedHash, lifecycleState.LastKnownGoodSHA256, lifecycleState.LastKnownGoodSmartDNSSHA256) {
							rollbackVerified = false
						} else {
							restoredDigest = appliedHash
						}
					}
				}
				// Do not tell Master that rollback succeeded unless the Agent also
				// verified the restored lifecycle snapshot. Otherwise Master could
				// advance to a new generation while this Agent has entered Locked.
				if rollbackState == "succeeded" && !rollbackVerified {
					rollbackState = "failed"
				}
				// Persist the failed receipt at Master before clearing local Pending.
				// If the socket drops, the durable request ID remains available and
				// the exact snapshot is redelivered; the same generation is never lost.
				if err := sendConfigACK("failed", appliedHash, smartDNSAppliedHash, rollbackState, safeMihomoValidationDiagnostic([]byte(applyErr.Error()))); err != nil {
					return recordAgentConfigSyncFailure(err)
				}
				if configResponse.ConfigGeneration > 0 {
					if err := abortAgentManagedPolicyApply(rollbackVerified, restoredDigest); err != nil {
						_ = lockAgentRuntimeLifecycle("failed config apply rollback state could not be persisted after durable Master receipt")
						return recordAgentConfigSyncFailure(fmt.Errorf("主控端已持久化失败结果，但 Agent 无法持久化生命周期回滚状态，Agent 已锁定: %w", err))
					}
				}
				break
			}
			if configResponse.ConfigGeneration > 0 {
				if err := markAgentManagedPolicyApplied(configResponse.ConfigGeneration, configRequestID, configHash, smartDNSTargetHash); err != nil {
					_ = lockAgentRuntimeLifecycle("successful runtime apply could not be durably recorded as Applied")
					return recordAgentConfigSyncFailure(fmt.Errorf("配置已应用但无法持久化 Applied 状态，Agent 已锁定: %w", err))
				}
			}
			clearAgentConfigSyncError()
			if err := sendConfigACK("applied", configHash, smartDNSTargetHash, "none", "Mihomo/SmartDNS 联合配置事务已完成健康检查并提交"); err != nil {
				// Keep the durable Pending/Applied state. A reconnect must not silently
				// issue another generation or claim Managed before Master ACK.
				return recordAgentConfigSyncFailure(err)
			}
			if configResponse.ConfigGeneration > 0 {
				if err := acknowledgeAgentManagedPolicy(configResponse.ConfigGeneration, configRequestID, configHash); err != nil {
					_ = lockAgentRuntimeLifecycle("Master acknowledged apply but Agent could not persist acknowledgement")
					return recordAgentConfigSyncFailure(fmt.Errorf("主控端已确认但 Agent 无法持久化 ACK，Agent 已锁定: %w", err))
				}
				if err := activateAgentManagedPolicy(configResponse.ConfigGeneration, configRequestID, configHash); err != nil {
					_ = lockAgentRuntimeLifecycle("acknowledged policy failed Managed activation gate")
					return recordAgentConfigSyncFailure(fmt.Errorf("配置已确认但 Managed 激活失败，Agent 已锁定: %w", err))
				}
				activatedState, stateErr := readAgentRuntimeLifecycleState()
				if stateErr != nil { return recordAgentConfigSyncFailure(stateErr) }
				if err := sendActivationReceipt(activatedState); err != nil { return recordAgentConfigSyncFailure(err) }
			}
			fmt.Println("WebSocket 下发的 Mihomo 配置已完成联合健康检查并提交")
		default:
			return recordAgentConfigSyncFailure(fmt.Errorf("未知的 WebSocket 配置响应类型: %s", configResponse.Type))
		}

		// 3. Fetch and acknowledge commands over this same persistent socket.
		commandRequestID := fmt.Sprintf("cmd-%d", time.Now().UnixNano())
		if err := writeAgentWSJSON(conn, map[string]string{
			"type": "command.request", "id": commandRequestID,
		}); err != nil {
			return fmt.Errorf("请求待执行命令失败：%w", err)
		}
		var commandEnvelope struct {
			Type    string        `json:"type"`
			ID      string        `json:"id"`
			Command *agentCommand `json:"command"`
			Message string        `json:"message"`
		}
		if err := readAgentWSJSONStrict(conn, &commandEnvelope, 90*time.Second); err != nil {
			return fmt.Errorf("读取命令响应失败：%w", err)
		}
		if commandEnvelope.ID != commandRequestID {
			return fmt.Errorf("WebSocket 命令响应 ID 不匹配")
		}
		if commandEnvelope.Type == "error" {
			return controllerWebSocketResponseError("命令请求", commandEnvelope.Message)
		}
		switch commandEnvelope.Type {
		case "command.none":
		case "command.deliver":
			if commandEnvelope.Command == nil || strings.TrimSpace(commandEnvelope.Command.ID) == "" {
				return fmt.Errorf("WebSocket 命令缺少有效 ID")
			}
			cmd := *commandEnvelope.Command
			commandStatus, message, commandConfig, journalErr := executeAgentCommandWithJournal(cmd, func() (string, string, error) {
				var commandErr error
				message := ""
				commandConfig := ""
				switch cmd.Type {
				case "update_mihomo":
					message, commandErr = updateMihomoKernel(cmd)
				case "read_smartdns_config":
					if !smartDNSFeatureSupported() {
						commandErr = fmt.Errorf("当前 Agent 镜像不包含 SmartDNS")
					} else {
						var smartDNSConfig []byte
						smartDNSConfig, commandErr = readSmartDNSConfig()
						if commandErr == nil {
							commandConfig = string(smartDNSConfig)
							message = "已读取 Agent 当前 SmartDNS 配置"
						}
					}
				case "configure_smartdns":
					if !smartDNSFeatureSupported() {
						commandErr = fmt.Errorf("当前 Agent 镜像不包含 SmartDNS")
						break
					}
					var mihomoConfig []byte
					mihomoConfig, commandErr = configHashSource()
					if commandErr == nil {
						if hasPerClientSmartDNSDirectives([]byte(cmd.Config)) {
							if cmd.IngressContract == nil {
								commandErr = fmt.Errorf("per-client SmartDNS 命令缺少 ingress contract，拒绝应用")
							} else {
								commandErr = applyAgentConfigTransactionWithIngress(mihomoConfig, []byte(cmd.Config), true, cfg.CentralURL, *cmd.IngressContract)
							}
						} else if cmd.IngressContract != nil {
							commandErr = fmt.Errorf("shared SmartDNS 命令不应携带 per-client ingress contract")
						} else {
							commandErr = applyAgentConfigTransaction(mihomoConfig, []byte(cmd.Config), true, cfg.CentralURL)
						}
					}
					if commandErr == nil {
						sum := sha256.Sum256([]byte(cmd.Config))
						message = "SmartDNS/Mihomo 联合配置已应用并通过健康检查，SmartDNS SHA-256: " + hex.EncodeToString(sum[:])
					}
				case "set_smartdns_enabled":
					if !smartDNSFeatureSupported() {
						commandErr = fmt.Errorf("当前 Agent 镜像不包含 SmartDNS")
					} else if cmd.Enabled == nil {
						commandErr = fmt.Errorf("SmartDNS 启停命令缺少明确的 enabled 布尔值")
					} else {
						if hasPerClientSmartDNSDirectives([]byte(cmd.Config)) {
							if !*cmd.Enabled {
								// Disabling must remain possible when ingress readiness is lost.
								commandErr = applyAgentSmartDNSEnabled(false, []byte(cmd.MihomoConfig), []byte(cmd.Config), cfg.CentralURL)
							} else if cmd.IngressContract == nil {
								commandErr = fmt.Errorf("per-client SmartDNS 启用命令缺少 ingress contract，拒绝操作")
							} else {
								commandErr = applyAgentSmartDNSEnabledWithIngress(true, []byte(cmd.MihomoConfig), []byte(cmd.Config), cfg.CentralURL, *cmd.IngressContract)
							}
						} else if cmd.IngressContract != nil {
							commandErr = fmt.Errorf("shared SmartDNS 启停命令不应携带 per-client ingress contract")
						} else {
							commandErr = applyAgentSmartDNSEnabled(*cmd.Enabled, []byte(cmd.MihomoConfig), []byte(cmd.Config), cfg.CentralURL)
						}
						if commandErr == nil {
							if *cmd.Enabled {
								message = "SmartDNS 已启动，DNS 健康检查通过，Mihomo 已切换到 SmartDNS"
							} else {
								message = "Mihomo 已切换并验证备用 DNS，SmartDNS 进程已停止"
							}
						}
					}
				default:
					commandErr = fmt.Errorf("不支持的 Agent 命令类型: %s", cmd.Type)
				}
				return message, commandConfig, commandErr
			})
			if journalErr != nil {
				// A journal error is not an executed command result. ACKing it as
				// "failed" would make the controller delete the pending command,
				// even when intent/result persistence failed before or after the
				// side effect. Keep the command pending and reconnect so the same
				// command ID can be safely replayed from the durable journal.
				diagnostic := safeMihomoValidationDiagnostic([]byte(journalErr.Error()))
				return fmt.Errorf("Agent 命令执行记录无法可靠持久化，未发送 ACK，等待主控重投: %s", diagnostic)
			}
			message = safeMihomoValidationDiagnostic([]byte(message))
			if len(message) > 2048 {
				message = message[:2048]
			}
			ackPayload := map[string]any{
				"type": "command.ack", "id": cmd.ID,
				"command_status": commandStatus, "message": message,
			}
			if cmd.Type == "read_smartdns_config" && commandStatus == "success" {
				ackPayload["config"] = commandConfig
			}
			if err := writeAgentWSJSON(conn, ackPayload); err != nil {
				return fmt.Errorf("命令已执行但 ACK 发送失败（服务端将按命令 ID 幂等重投）: %w", err)
			}
			var ack struct {
				Type    string `json:"type"`
				ID      string `json:"id"`
				OK      bool   `json:"ok"`
				Message string `json:"message"`
			}
			if err := readAgentWSJSON(conn, &ack, 30*time.Second); err != nil {
				return fmt.Errorf("读取命令 ACK 确认失败：%w", err)
			}
			if ack.Type != "command.acknowledged" || ack.ID != cmd.ID || !ack.OK {
				return fmt.Errorf("主控端命令 ACK 确认无效: %s", ack.Message)
			}
			if commandStatus != "success" {
				fmt.Printf("Agent 命令 %s 执行失败: %s\n", cmd.ID, message)
			}
		default:
			return fmt.Errorf("未知的 WebSocket 命令响应类型: %s", commandEnvelope.Type)
		}

		// Heartbeats on every cycle keep the socket alive; no HTTP status/config/command fallback.
		time.Sleep(heartbeatInterval)
	}
}
