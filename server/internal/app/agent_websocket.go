package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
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
	ActiveConfigGeneration uint64         `json:"active_config_generation"`
	RuntimeMode             string         `json:"runtime_mode,omitempty"`
	SmartDNSHash            string         `json:"smartdns_config_sha256,omitempty"`
	CommandStatus           string         `json:"command_status,omitempty"`
	Message                 string         `json:"message,omitempty"`
	Config                  string         `json:"config,omitempty"`
	ConfigGeneration        uint64         `json:"config_generation,omitempty"`
	AppliedSHA256           string         `json:"applied_sha256,omitempty"`
	SmartDNSAppliedSHA256   string         `json:"smartdns_applied_sha256,omitempty"`
	ApplyState              string         `json:"apply_state,omitempty"`
	RollbackState           string         `json:"rollback_state,omitempty"`
	HostEgressTransactionID string         `json:"host_egress_transaction_id,omitempty"`
	HostEgressGeneration    uint64         `json:"host_egress_generation,omitempty"`
	PlanGeneration          uint64         `json:"plan_generation,omitempty"`
	PlanSHA256              string         `json:"plan_sha256,omitempty"`
	PolicySHA256            string         `json:"policy_sha256,omitempty"`
	HostEgressState         string         `json:"host_egress_state,omitempty"`
	HostAttestationSHA256   string         `json:"host_attestation_sha256,omitempty"`
	NetworkIdentitySHA256   string         `json:"network_identity_sha256,omitempty"`
	RuntimeConfigSHA256     string         `json:"runtime_config_sha256,omitempty"`
	NFTExpectedSHA256       string         `json:"nft_expected_sha256,omitempty"`
	NFTReadbackSHA256       string         `json:"nft_readback_sha256,omitempty"`
	HostEgressObservedAt    int64          `json:"host_egress_observed_at,omitempty"`
	HostEgressExpiresAt     int64          `json:"host_egress_expires_at,omitempty"`
}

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



// sanitizeAgentStatusDiagnostics prevents Agent-provided error details from
// leaking credentials or local paths into persisted status, logs, and browser events.




// shouldLogAgentTelemetry rate-limits successful receive diagnostics per Agent.
// It is independent from persistence throttling and never affects telemetry delivery.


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
		if msg.Type == "config.request" || msg.Type == "config.ack" || msg.Type == "config.activated" || msg.Type == "host_egress.ack" || msg.Type == "command.request" || msg.Type == "command.ack" {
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
				// Keep request receipt time independent from heartbeat last-seen.
				// Persist before serving the request so dashboard freshness and
				// operational audit remain durable across reconnects.
				err = a.store.UpdateSettings(map[string]string{
					"agent_config_requested_at_" + machineCode: strconv.FormatInt(time.Now().UnixMilli(), 10),
				})
				if err == nil {
					err = a.sendAgentWSConfig(conn, machineCode, msg.ID, msg.ConfigHash, msg.SmartDNSHash, msg.ActiveConfigGeneration, msg.RuntimeMode)
				}
			case "config.ack":
				err = a.ackAgentWSConfig(machineCode, msg)
			case "config.activated":
				err = a.ackAgentWSActivated(machineCode, msg)
			case "host_egress.ack":
				err = a.ackAgentWSHostEgress(machineCode, msg)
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
			if msg.Type == "host_egress.ack" {
				if err := writeAgentWSJSON(conn, machineCode, map[string]any{
					"type":"host_egress.acknowledged", "id":msg.ID,
					"config_generation":msg.ConfigGeneration,
					"host_egress_generation":msg.HostEgressGeneration,
					"plan_generation":msg.PlanGeneration, "plan_sha256":msg.PlanSHA256,
					"policy_sha256":msg.PolicySHA256,
					"state":msg.HostEgressState, "ok":true,
				}); err != nil { return }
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







// ackAgentWSCommand persists an ACK only for the currently pending command.
// Duplicate ACKs are accepted only when the prior result has the same command ID.

