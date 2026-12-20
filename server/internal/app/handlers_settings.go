package app

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

func isInternalSettingKey(key string) bool {
	for _, prefix := range []string{
		"agent_machine_", "agent_note_", "agent_mihomo_secret_", "agent_secret_", "agent_command_",
		"agent_command_result_", "smartdns_config_", "smartdns_enabled_", "agent_lastseen_", "agent_config_requested_at_", "agent_status_", "mihomo_secret_",
	} {
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	return key == "agent_token" || key == "sub_token" || strings.HasPrefix(key, "sub_token_hash_") || key == "tun_enable" || key == "smartdns_routing_config" || strings.HasPrefix(key, "smartdns_routing_config_") || key == "smartdns_routing_migrated_v1"
}

const subscriptionTokenHashPrefix = "sub_token_hash_"

func subscriptionTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func validSubscriptionMachineCode(code string) bool {
	return code != "" && code != "__GLOBAL__" && len(code) <= 64 && regexp.MustCompile("^[A-Za-z0-9_-]+$").MatchString(code)
}

// Generic settings never issue or reveal subscription bearer credentials.
func (a *App) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	settings, err := a.store.GetSettings()
	if err != nil { writeErr(w, http.StatusInternalServerError, "读取设置失败"); return }
	// The legacy global bearer is no longer accepted; remove it from storage.
	if _, exists := settings["sub_token"]; exists {
		if err := a.store.DeleteSettings([]string{"sub_token"}); err != nil {
			writeErr(w, http.StatusInternalServerError, "撤销旧版全局订阅凭据失败"); return
		}
		delete(settings, "sub_token")
	}
	publicSettings := make(map[string]string, len(settings))
	for key, value := range settings { if !isInternalSettingKey(key) { publicSettings[key] = value } }
	writeJSON(w, http.StatusOK, publicSettings)
}

// The raw token is returned once; only its SHA-256 hash is persisted.
func (a *App) handleGenerateMachineSubscriptionToken(w http.ResponseWriter, r *http.Request) {
	code := strings.TrimSpace(r.PathValue("code"))
	if !validSubscriptionMachineCode(code) { writeErr(w, http.StatusBadRequest, "设备机器码无效"); return }
	agentTokenGenerateMu.Lock()
	defer agentTokenGenerateMu.Unlock()
	settings, err := a.store.GetSettings()
	if err != nil { writeErr(w, http.StatusInternalServerError, "读取设备授权失败"); return }
	machineToken := strings.TrimSpace(settings["agent_machine_"+code])
	if machineToken == "" || machineToken == strings.TrimSpace(settings["agent_token"]) {
		writeErr(w, http.StatusNotFound, "设备不存在或未授权"); return
	}
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil { writeErr(w, http.StatusInternalServerError, "生成设备订阅凭据失败"); return }
	token := base64.RawURLEncoding.EncodeToString(random)
	w.Header().Set("Cache-Control", "no-store")
	if err := a.store.UpdateSettings(map[string]string{subscriptionTokenHashPrefix + code: subscriptionTokenHash(token)}); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存设备订阅凭据失败"); return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"machine_code": code,
		"subscribe_url": "/api/v1/subscribe?token=" + token + "&machine_code=" + code,
		"message": "设备订阅凭据已生成；旧链接已立即失效，请妥善保存",
	})
}

func (a *App) handleRevokeMachineSubscriptionToken(w http.ResponseWriter, r *http.Request) {
	code := strings.TrimSpace(r.PathValue("code"))
	if !validSubscriptionMachineCode(code) { writeErr(w, http.StatusBadRequest, "设备机器码无效"); return }
	agentTokenGenerateMu.Lock()
	defer agentTokenGenerateMu.Unlock()
	settings, err := a.store.GetSettings()
	if err != nil { writeErr(w, http.StatusInternalServerError, "读取设备授权失败"); return }
	machineToken := strings.TrimSpace(settings["agent_machine_"+code])
	if machineToken == "" || machineToken == strings.TrimSpace(settings["agent_token"]) {
		writeErr(w, http.StatusNotFound, "设备不存在或未授权"); return
	}
	if err := a.store.DeleteSettings([]string{subscriptionTokenHashPrefix + code}); err != nil {
		writeErr(w, http.StatusInternalServerError, "撤销设备订阅凭据失败"); return
	}
	writeJSON(w, http.StatusOK, map[string]string{"machine_code": code, "message": "当前设备订阅凭据已撤销"})
}

func (a *App) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var in map[string]string
	if err := decode(r, &in); err != nil || in == nil {
		writeErr(w, http.StatusBadRequest, "参数错误")
		return
	}
	for key := range in {
		if isInternalSettingKey(key) {
			writeErr(w, http.StatusBadRequest, "禁止通过通用设置接口修改内部授权、密钥或 Agent 命令字段")
			return
		}
	}
	if mode, ok := in["proxy_routing_mode"]; ok {
		switch strings.TrimSpace(mode) {
		case "global", "split", "rule", "return", "game":
		default:
			writeErr(w, http.StatusBadRequest, "代理模式必须是 global、split、rule、return 或 game")
			return
		}
	}
	
	if err := a.store.UpdateSettings(in); err != nil {
		writeErr(w, http.StatusInternalServerError, "设置保存失败")
		return
	}
	// Routing and other shared settings affect generated Agent YAML. Refresh
	// every authorized node's cached configuration before reporting success.
	// A failure is explicit: the setting is persisted, but one or more node
	// configurations may still be stale and require a retry.
	if err := a.syncAuthorizedNodeConfigs(); err != nil {
		writeErr(w, http.StatusInternalServerError, "设置已保存，但节点配置同步失败；请重试同步: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": "设置已保存，已重新生成并保存已授权节点配置；在线 Agent 将在下次拉取时应用"})
}

func validateSmartDNSRoutingConfig(raw string, proxies []Proxy, machineCode string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" { return "", fmt.Errorf("必须分别指定 IPv4 DoT 和 IPv6 DoT 出口节点；不允许使用共享出口回退") }
	var cfg SmartDNSRoutingConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil { return "", fmt.Errorf("SmartDNS 路由设置必须是有效 JSON: %w", err) }
	if cfg.Mode != SmartDNSProxyModeShared && cfg.Mode != SmartDNSProxyModePerClient {
		return "", fmt.Errorf("SmartDNS 模式必须是 shared 或 per_client；留空可恢复旧行为")
	}
	if cfg.Strategy == "" { cfg.Strategy = SmartDNSDefaultStrategy }
	cfg.IPv4ProxyName = strings.TrimSpace(cfg.IPv4ProxyName)
	cfg.IPv6ProxyName = strings.TrimSpace(cfg.IPv6ProxyName)
	if cfg.Mode == SmartDNSProxyModeShared && cfg.IPv4ProxyName == "" {
		return "", fmt.Errorf("必须指定 IPv4 DoT 专用代理节点")
	}
	if cfg.Mode == SmartDNSProxyModeShared && cfg.IPv6ProxyName == "" {
		return "", fmt.Errorf("必须指定 IPv6 DoT 专用代理节点")
	}
	// Per-client route publication remains guarded separately by the fresh
	// host-ingress attestation and the joint Master/Agent mapping-v2 contract.
	// Accepting a saved policy here never authorizes an unproven runtime bind.
	if cfg.Strategy != SmartDNSStrategyFallback && cfg.Strategy != SmartDNSStrategyURLTest && cfg.Strategy != SmartDNSStrategySelect {
		return "", fmt.Errorf("SmartDNS 策略必须是 fallback、url-test 或 select")
	}
	refs := make([]SmartDNSProxyRef, 0, len(proxies))
	for _, p := range proxies {
		machine := strings.TrimSpace(p.MachineCode)
		if machineCode != "" && machine == strings.TrimSpace(machineCode) {
			refs = append(refs, SmartDNSProxyRef{Name:p.Name, Enabled:p.Enabled})
		}
	}
	plan, err := BuildSmartDNSRoutingPlan(cfg, refs)
	if err != nil { return "", fmt.Errorf("SmartDNS 路由计划无效: %w", err) }
	if cfg.Mode == SmartDNSProxyModePerClient {
		cfg.Clients = plan.Clients
	}
	normalized, err := json.Marshal(cfg)
	if err != nil { return "", err }
	return string(normalized), nil
}

func (a *App) handleGetMachineSmartDNSRouting(w http.ResponseWriter, r *http.Request) {
	code := strings.TrimSpace(r.PathValue("code"))
	if code == "" || code == "__GLOBAL__" || len(code) > 64 || !regexp.MustCompile("^[A-Za-z0-9_-]+$").MatchString(code) {
		writeErr(w, http.StatusBadRequest, "机器码格式无效"); return
	}
	settings, err := a.store.GetSettings()
	if err != nil { writeErr(w, http.StatusInternalServerError, "读取节点授权失败"); return }
	token := strings.TrimSpace(settings["agent_machine_"+code])
	if token == "" || token == strings.TrimSpace(settings["agent_token"]) {
		writeErr(w, http.StatusNotFound, "节点不存在或未授权"); return
	}
	key := "smartdns_routing_config_"+code
	raw, exists := settings[key]
	strategy := SmartDNSDefaultStrategy
	if exists && strings.TrimSpace(raw) == "" {
		strategy = "legacy"
	} else if strings.TrimSpace(raw) != "" {
		var cfg SmartDNSRoutingConfig
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil { writeErr(w, http.StatusInternalServerError, "节点 SmartDNS 策略数据无效"); return }
		strategy = cfg.Strategy
	}
	writeJSON(w, http.StatusOK, map[string]string{"machine_code":code,"config":raw,"strategy":strategy})
}

func (a *App) handleSetMachineSmartDNSRouting(w http.ResponseWriter, r *http.Request) {
	code := strings.TrimSpace(r.PathValue("code"))
	if code == "" || code == "__GLOBAL__" || len(code) > 64 || !regexp.MustCompile("^[A-Za-z0-9_-]+$").MatchString(code) {
		writeErr(w, http.StatusBadRequest, "机器码格式无效")
		return
	}
	// Fence policy edits against Apply authorization and Agent config delivery for this device.
	unlockNode := a.lockAgentWSCommand(code)
	defer unlockNode()
	settings, err := a.store.GetSettings()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取节点授权失败")
		return
	}
	token := strings.TrimSpace(settings["agent_machine_"+code])
	if token == "" || token == strings.TrimSpace(settings["agent_token"]) {
		writeErr(w, http.StatusNotFound, "节点不存在或未授权")
		return
	}
	var in struct {
		Config string `json:"config"`
	}
	if err := decodeLimited(r, 8<<10, "8 KiB", &in); err != nil {
		writeErr(w, http.StatusBadRequest, "参数错误")
		return
	}
	proxies, err := a.store.ListProxies()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取代理列表失败")
		return
	}
	normalized, err := validateSmartDNSRoutingConfig(in.Config, proxies, code)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	// This endpoint stores only the SmartDNS policy draft. It must never
	// regenerate or overwrite the administrator-approved node YAML. The
	// shared review pass validates the resulting candidate and marks the
	// affected Agent for explicit review before a full YAML save and Apply.
	key := "smartdns_routing_config_" + code
	old, oldErr := a.store.GetSetting(key)
	if oldErr != nil && oldErr != sql.ErrNoRows {
		writeErr(w, http.StatusInternalServerError, "读取原节点策略失败")
		return
	}
	if err := a.store.UpdateSettings(map[string]string{key: normalized}); err != nil {
		writeErr(w, http.StatusInternalServerError, "节点策略草稿保存失败")
		return
	}
	if err := a.syncAuthorizedNodeConfigs(); err != nil {
		var rollbackErr error
		if oldErr == sql.ErrNoRows {
			rollbackErr = a.store.DeleteSettings([]string{key})
		} else {
			rollbackErr = a.store.UpdateSettings(map[string]string{key: old})
		}
		resyncErr := a.syncAuthorizedNodeConfigs()
		if rollbackErr != nil || resyncErr != nil {
			writeErr(w, http.StatusInternalServerError, fmt.Sprintf("策略候选校验失败；回滚错误=%v；恢复复核状态错误=%v；原始错误=%v", rollbackErr, resyncErr, err))
			return
		}
		writeErr(w, http.StatusBadRequest, "策略候选校验失败，已回滚草稿且未修改批准配置: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"machine_code": code,
		"config": normalized,
		"message": "SmartDNS 策略草稿已保存；原批准 YAML 未修改；请复核候选配置并显式保存完整 YAML 后再 Apply",
	})
}
