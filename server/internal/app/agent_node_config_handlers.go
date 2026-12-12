package app

import (
	"crypto/sha256"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

func (a *App) handleAgentConfig(w http.ResponseWriter, r *http.Request) {
	machineCode, authErr := a.agentMachineFromRequest(r)
	if authErr != nil {
		status := http.StatusUnauthorized
		if strings.HasPrefix(authErr.Error(), "读取 Agent 授权失败:") {
			status = http.StatusInternalServerError
		}
		writeErr(w, status, authErr.Error())
		return
	}

	// Serialize this node's config fetch with revocation, without blocking
	// unrelated Agents on the process-wide session mutex during database work.
	unlockNode := a.lockAgentWSCommand(machineCode)
	defer unlockNode()
	currentCode, currentAuthErr := a.agentMachineFromRequest(r)
	if currentAuthErr != nil || currentCode != machineCode {
		writeErr(w, http.StatusUnauthorized, "Agent 授权已失效")
		return
	}

	now := fmt.Sprintf("%d", time.Now().Unix())
	if err := a.store.UpdateSettings(map[string]string{
		"agent_lastseen_" + machineCode: now,
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, "更新设备心跳失败")
		return
	}

	nodeConfig, err := a.store.GetNodeConfig(machineCode)
	if err != nil {
		slog.Error("读取节点配置失败", "machine_code", machineCode, "error", err)
		writeErr(w, http.StatusInternalServerError, "读取节点配置失败")
		return
	}
	yml := ""
	if nodeConfig != nil {
		// Preserve exact stored bytes so the optimistic compare matches the DB snapshot.
		yml = nodeConfig.YAML
	}
	if strings.TrimSpace(yml) == "" {
		yml, err = a.BuildConfigForMachine(machineCode)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "生成节点配置失败: "+err.Error())
			return
		}
	}
	// Normalize legacy node YAML before delivery so no explicit proxy listener is exposed.
	normalized, normalizeErr := normalizeAgentProxyConfig(yml)
	if normalizeErr != nil {
		writeErr(w, http.StatusInternalServerError, "透明代理配置校正失败")
		return
	}
	if normalized != yml {
		updated, saveErr := a.store.SaveNodeConfigIfUnchanged(machineCode, yml, normalized)
		if saveErr != nil {
			writeErr(w, http.StatusInternalServerError, "保存校正后的节点配置失败")
			return
		}
		if updated {
			yml = normalized
		} else {
			// Do not send a stale config after a concurrent manual save.
			latest, readErr := a.store.GetNodeConfig(machineCode)
			if readErr != nil || latest == nil {
				writeErr(w, http.StatusInternalServerError, "重新读取并发更新后的节点配置失败")
				return
			}
			yml = latest.YAML
		}
	}
	sum := sha256.Sum256([]byte(yml))
	etag := fmt.Sprintf("\"%x\"", sum[:])
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "no-cache")
	if agentIfNoneMatch(r.Header.Values("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(yml))
}

func (a *App) handleGetNodeConfig(w http.ResponseWriter, r *http.Request) {
	code := strings.TrimSpace(r.PathValue("code"))
	if code == "" { writeErr(w, 400, "机器码不能为空"); return }
	settings, err := a.store.GetSettings()
	if err != nil { writeErr(w, 500, "读取授权状态失败"); return }
	mt := settings["agent_machine_"+code]
	if strings.TrimSpace(mt) == "" || mt == settings["agent_token"] { writeErr(w, 404, "节点未授权"); return }
	cfg, err := a.store.GetNodeConfig(code)
	if err != nil { writeErr(w, 500, "读取节点配置失败"); return }
	initialPolicyMissing := cfg == nil || strings.TrimSpace(cfg.YAML) == ""
	if initialPolicyMissing {
		yml, buildErr := a.BuildConfigForMachine(code)
		if buildErr != nil { writeErr(w, 500, "生成初始节点策略候选失败: "+buildErr.Error()); return }
		normalized, normalizeErr := normalizeAgentProxyConfig(yml)
		if normalizeErr != nil { writeErr(w, 500, "校验初始节点策略候选失败: "+normalizeErr.Error()); return }
		// GET returns an editable candidate only; it never persists or approves it.
		cfg = &NodeConfig{MachineCode:code,YAML:normalized}
	}
	reviewReason, reviewErr := a.store.AgentPolicyReview(code)
	if reviewErr != nil { writeErr(w, http.StatusInternalServerError, "读取节点策略复核状态失败"); return }
	if initialPolicyMissing && reviewReason == "" {
		reviewReason = "尚无管理员批准的 Agent YAML；当前显示的是初始候选配置，保存前不会下发 Apply"
	}
	// Do not rewrite approved YAML as a side effect of GET while policy inputs await review.
	if reviewReason == "" {
		normalized, normalizeErr := normalizeAgentProxyConfig(cfg.YAML)
		if normalizeErr != nil { writeErr(w, http.StatusInternalServerError, "节点配置端口校正失败: "+normalizeErr.Error()); return }
		if normalized != cfg.YAML {
			updated, saveErr := a.store.SaveNodeConfigIfUnchanged(code,cfg.YAML,normalized)
			if saveErr != nil { writeErr(w,http.StatusInternalServerError,"保存校正后的节点配置失败"); return }
			if updated { cfg.YAML = normalized } else {
				cfg,err = a.store.GetNodeConfig(code)
				if err != nil || cfg == nil { writeErr(w,http.StatusInternalServerError,"重新读取并发更新后的节点配置失败"); return }
			}
		}
	}
	cfg.NeedsReview = reviewReason != ""
	cfg.ReviewReason = reviewReason
	writeJSON(w,200,cfg)
}

func (a *App) handleSaveNodeConfig(w http.ResponseWriter, r *http.Request) {
	code := strings.TrimSpace(r.PathValue("code"))
	if code == "" {
		writeErr(w, 400, "机器码不能为空")
		return
	}
	settings, err := a.store.GetSettings()
	if err != nil {
		writeErr(w, 500, "读取授权状态失败")
		return
	}
	mt := settings["agent_machine_"+code]
	if strings.TrimSpace(mt) == "" || mt == settings["agent_token"] {
		writeErr(w, 404, "节点未授权")
		return
	}
	var in struct {
		YAML string `json:"config_yaml"`
	}
	if err := decodeLimited(r, 2<<20, "2 MiB", &in); err != nil {
		if strings.Contains(err.Error(), "2 MiB") {
			writeErr(w, http.StatusRequestEntityTooLarge, "节点配置请求超过 2 MiB 限制")
		} else {
			writeErr(w, http.StatusBadRequest, "请求 JSON 无效")
		}
		return
	}
	if strings.TrimSpace(in.YAML) == "" {
		writeErr(w, 400, "YAML 不能为空")
		return
	}
	var cfg map[string]any
	if err := yaml.Unmarshal([]byte(in.YAML), &cfg); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("Mihomo YAML 解析失败：%v", err))
		return
	}
	if len(cfg) == 0 {
		writeErr(w, http.StatusBadRequest, "Mihomo YAML 配置为空：至少需要一个顶层配置项")
		return
	}
	secret, _ := cfg["secret"].(string)
	if strings.TrimSpace(secret) == "" {
		writeErr(w, 400, "完整配置必须包含非空 secret")
		return
	}
	if _, ok := cfg["tun"]; !ok {
		writeErr(w, 400, "完整配置缺少 tun 配置块；关闭 TUN 时也应设置 tun.enable: false")
		return
	}
	if _, ok := cfg["dns"]; !ok {
		writeErr(w, 400, "完整配置缺少 dns 配置块")
		return
	}
	normalizedYAML, normalizeErr := normalizeAgentProxyConfig(in.YAML)
	if normalizeErr != nil {
		writeErr(w, http.StatusBadRequest, "透明代理配置校验失败: "+normalizeErr.Error())
		return
	}
	if err := a.store.SaveNodeConfig(code, normalizedYAML); err != nil {
		writeErr(w, 500, "保存节点配置失败")
		return
	}
	if err := a.store.SetAgentPolicyReview(code, ""); err != nil {
		writeErr(w, http.StatusInternalServerError, "配置已保存，但清除策略复核标记失败: "+err.Error())
		return
	}
	// Persist the exact normalized bytes that the Agent will receive and hash.
	_, _ = a.store.db.ExecBusiness(r.Context(), "INSERT INTO node_template_bindings(machine_code, template_version, config_sha256, source, updated_at) VALUES(?, 0, ?, 'independent', ?) ON CONFLICT(machine_code) DO UPDATE SET template_version=0, config_sha256=excluded.config_sha256, source='independent', updated_at=excluded.updated_at", code, hashConfig(normalizedYAML), time.Now().UTC().Format(time.RFC3339))
	writeJSON(w, 200, map[string]string{"message": "完整节点配置已保存为独立配置；Agent 将在下一次拉取时应用"})
}

// handleRetryNodeConfigSync regenerates cached node YAML for all authorized Agents.

func (a *App) handleRetryNodeConfigSync(w http.ResponseWriter, _ *http.Request) {
	if err := a.syncAuthorizedNodeConfigs(); err != nil {
		writeErr(w, http.StatusInternalServerError, "节点策略复核标记失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "已重新检查所有已授权 Agent 的候选配置；有变化的策略已标记待复核，未自动覆盖或 Apply",
	})
}


// agentIfNoneMatch implements the weak comparison required by If-None-Match

func agentIfNoneMatch(values []string, currentETag string) bool {
	for _, value := range values {
		for i := 0; i < len(value); {
			for i < len(value) && (value[i] == ' ' || value[i] == '\t' || value[i] == ',') {
				i++
			}
			if i >= len(value) {
				break
			}
			if value[i] == '*' {
				i++
				for i < len(value) && (value[i] == ' ' || value[i] == '\t') {
					i++
				}
				if i == len(value) || value[i] == ',' {
					return true
				}
				continue
			}

			weak := false
			if strings.HasPrefix(value[i:], "W/") {
				weak = true
				i += 2
			}
			if i >= len(value) || value[i] != '"' {
				for i < len(value) && value[i] != ',' {
					i++
				}
				continue
			}
			start := i
			i++
			for i < len(value) && value[i] != '"' {
				// entity-tag opaque characters exclude controls and DEL.
				if value[i] < 0x21 || value[i] == 0x7f {
					break
				}
				i++
			}
			if i >= len(value) || value[i] != '"' {
				for i < len(value) && value[i] != ',' {
					i++
				}
				continue
			}
			i++
			candidate := value[start:i]
			for i < len(value) && (value[i] == ' ' || value[i] == '\t') {
				i++
			}
			if (i == len(value) || value[i] == ',') && candidate == currentETag {
				_ = weak // GET If-None-Match uses weak comparison for both forms.
				return true
			}
		}
	}
	return false
}
