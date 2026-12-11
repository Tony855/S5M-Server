package app

import (
"database/sql"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

func (a *App) handleListMachineProxyModes(w http.ResponseWriter, r *http.Request) {
	modes, err := a.store.ListMachineProxyModes()
	if err != nil { writeErr(w, http.StatusInternalServerError, "读取机器代理模式列表失败"); return }
	writeJSON(w, http.StatusOK, modes)
}

func (a *App) handleGetMachineProxyMode(w http.ResponseWriter, r *http.Request) {
	code := strings.TrimSpace(r.PathValue("code"))
	if code == "" || code == "__GLOBAL__" { writeErr(w, http.StatusBadRequest, "机器码无效"); return }
	mode, err := a.store.GetMachineProxyMode(code)
	if err != nil { writeErr(w, http.StatusInternalServerError, "读取机器代理模式失败"); return }
	writeJSON(w, http.StatusOK, map[string]string{"machine_code": code, "routing_mode": mode})
}

func (a *App) handleSetMachineProxyMode(w http.ResponseWriter, r *http.Request) {
	code := strings.TrimSpace(r.PathValue("code"))
	if code == "" || code == "__GLOBAL__" { writeErr(w, http.StatusBadRequest, "机器码无效"); return }
	var in struct { RoutingMode string `json:"routing_mode"` }
	if err := decode(r, &in); err != nil { writeErr(w, http.StatusBadRequest, "参数错误"); return }
	if err := a.store.SetMachineProxyMode(code, in.RoutingMode); err != nil { writeErr(w, http.StatusBadRequest, err.Error()); return }
	if err := a.syncAuthorizedNodeConfigs(); err != nil { writeErr(w, http.StatusInternalServerError, "机器模式已保存，但策略复核标记失败: "+err.Error()); return }
	writeJSON(w, http.StatusOK, map[string]string{"machine_code": code, "routing_mode": strings.ToLower(strings.TrimSpace(in.RoutingMode)), "message": "机器代理模式已保存；受影响策略需要管理员复核"})
}

func (a *App) handleSetMachineSmartDNSEnabled(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	if user == nil || user.Role != "admin" {
		writeErr(w, http.StatusForbidden, "仅管理员可以启停节点 SmartDNS")
		return
	}
	code := strings.TrimSpace(r.PathValue("code"))
	if code == "" || code == "__GLOBAL__" || len(code) > 64 || !regexp.MustCompile("^[A-Za-z0-9_-]+$").MatchString(code) {
		writeErr(w, http.StatusBadRequest, "机器码格式无效")
		return
	}
	var in struct { Enabled *bool `json:"enabled"` }
	if err := decodeLimited(r, 8<<10, "8 KiB", &in); err != nil || in.Enabled == nil {
		writeErr(w, http.StatusBadRequest, "必须明确提供 enabled 布尔值")
		return
	}
	if err := a.queueAgentSmartDNSEnabled(code, *in.Enabled); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	state := "禁用"
	if *in.Enabled { state = "启用" }
	writeJSON(w, http.StatusAccepted, map[string]any{
		"machine_code": code, "enabled": *in.Enabled,
		"message": "SmartDNS " + state + "命令已排队，等待 Agent 执行并完成 DNS 健康验证",
	})
}

func (a *App) handleListProxies(w http.ResponseWriter, r *http.Request) {
	list, err := a.store.ListProxies()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取代理列表失败")
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (a *App) validateProxy(p *Proxy) string {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" { return "名称不能为空" }
	if len(p.Name) > 100 { return "代理名称不能超过 100 个字符" }
	if strings.Contains(p.Name, ",") || strings.IndexFunc(p.Name, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return "代理名称不能包含逗号或控制字符"
	}
	switch strings.ToUpper(p.Name) {
	case "PROXY", "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL":
		return "代理名称与 Mihomo 内置策略或托管分组名称冲突"
	}
	p.MachineCode = strings.TrimSpace(p.MachineCode)
	if p.MachineCode != "" && p.MachineCode != "__GLOBAL__" && (len(p.MachineCode) > 64 || !regexp.MustCompile("^[A-Za-z0-9_-]+$").MatchString(p.MachineCode)) {
		return "关联机器码格式错误；留空表示未绑定，或选择全局节点"
	}
	// Per-proxy routing mode is deprecated; routing is configured once per machine.
	p.Mode = "rule"
	p.Type = normalizeProxyType(p.Type)
	p.Server = strings.TrimSpace(p.Server)
	switch p.Type { case "socks5", "http", "ss", "vmess", "vless", "trojan": default: return "代理类型无效，必须是 socks5、http、ss、vmess、vless 或 trojan" }
	if p.Server == "" || strings.ContainsAny(p.Server, " \t\r\n") { return "代理必须填写有效的服务器地址和端口，服务器地址不能包含空白字符" }
	if p.Port < 1 || p.Port > 65535 { return "代理端口必须在 1-65535 之间" }
	p.SourceCIDR = strings.TrimSpace(p.SourceCIDR)
	if p.SourceCIDR == "" { p.SourceCIDR = "0.0.0.0/0" }
	if _, _, err := net.ParseCIDR(p.SourceCIDR); err != nil { return "源 IP 必须是合法 CIDR" }
	return ""
}

func (a *App) handleCreateProxy(w http.ResponseWriter, r *http.Request) {
	var p Proxy
	if err := decode(r, &p); err != nil {
		writeErr(w, 400, "参数错误")
		return
	}
	if msg := a.validateProxy(&p); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	if p.Extra == nil {
		p.Extra = map[string]any{}
	}
	if err := a.store.CreateProxy(&p); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	if err := a.syncAuthorizedNodeConfigs(); err != nil {
		writeErr(w, http.StatusInternalServerError, "代理已保存，但节点配置同步失败: "+err.Error())
		return
	}
	writeJSON(w, 200, p)
}

func (a *App) handleUpdateProxy(w http.ResponseWriter, r *http.Request) {
	rawID := strings.TrimSpace(r.PathValue("id"))
	id, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "代理 ID 无效")
		return
	}
	var p Proxy
	if err := decode(r, &p); err != nil {
		writeErr(w, 400, "参数错误")
		return
	}
	p.ID = id
	if msg := a.validateProxy(&p); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	if p.Extra == nil {
		p.Extra = map[string]any{}
	}
	if err := a.store.UpdateProxy(&p); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, http.StatusNotFound, "代理不存在")
		} else {
			writeErr(w, http.StatusConflict, "更新代理失败: "+err.Error())
		}
		return
	}
	if err := a.syncAuthorizedNodeConfigs(); err != nil {
		writeErr(w, http.StatusInternalServerError, "代理已更新，但节点配置同步失败: "+err.Error())
		return
	}
	writeJSON(w, 200, p)
}

func (a *App) handleDeleteProxy(w http.ResponseWriter, r *http.Request) {
	rawID := strings.TrimSpace(r.PathValue("id"))
	id, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "代理 ID 无效")
		return
	}

	if err := a.store.DeleteProxy(id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, http.StatusNotFound, "代理不存在")
		} else {
			writeErr(w, http.StatusInternalServerError, "删除代理失败: "+err.Error())
		}
		return
	}
	if err := a.syncAuthorizedNodeConfigs(); err != nil {
		writeErr(w, http.StatusInternalServerError, "代理已删除，但节点配置同步失败: "+err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"message": "已删除"})
}

func (a *App) handleBulkDeleteProxies(w http.ResponseWriter, r *http.Request) {
	var in struct { IDs []int64 `json:"ids"` }
	if err := decode(r, &in); err != nil { writeErr(w, http.StatusBadRequest, "参数错误"); return }
	if len(in.IDs) == 0 || len(in.IDs) > 500 { writeErr(w, http.StatusBadRequest, "请选择 1-500 个代理"); return }
	if err := a.store.DeleteProxies(in.IDs); err != nil { writeErr(w, http.StatusBadRequest, "批量删除失败: "+err.Error()); return }
	if err := a.syncAuthorizedNodeConfigs(); err != nil { writeErr(w, http.StatusInternalServerError, "代理已批量删除，但节点配置同步失败: "+err.Error()); return }
	writeJSON(w, http.StatusOK, map[string]any{"deleted": len(in.IDs), "message": "批量删除成功"})
}

func (a *App) handleBulkBindProxies(w http.ResponseWriter, r *http.Request) {
	var in struct {
		IDs []int64 `json:"ids"`
		MachineCode string `json:"machine_code"`
	}
	if err := decode(r, &in); err != nil { writeErr(w, http.StatusBadRequest, "参数错误"); return }
	in.MachineCode = strings.TrimSpace(in.MachineCode)
	if len(in.IDs) == 0 || len(in.IDs) > 500 { writeErr(w, http.StatusBadRequest, "请选择 1-500 个代理"); return }
	if in.MachineCode == "" || in.MachineCode == "__GLOBAL__" || len(in.MachineCode) > 64 || !regexp.MustCompile("^[A-Za-z0-9_-]+$").MatchString(in.MachineCode) {
		writeErr(w, http.StatusBadRequest, "请选择有效的节点实例")
		return
	}
	settings, err := a.store.GetSettings()
	if err != nil { writeErr(w, http.StatusInternalServerError, "读取实例授权失败"); return }
	if strings.TrimSpace(settings["agent_machine_"+in.MachineCode]) == "" {
		writeErr(w, http.StatusBadRequest, "所选实例尚未授权，不能关联代理")
		return
	}
	if err := a.store.BindProxiesToMachine(in.IDs, in.MachineCode); err != nil { writeErr(w, http.StatusBadRequest, "批量关联失败: "+err.Error()); return }
	if err := a.syncAuthorizedNodeConfigs(); err != nil { writeErr(w, http.StatusInternalServerError, "代理已关联，但策略复核标记失败: "+err.Error()); return }
	writeJSON(w, http.StatusOK, map[string]any{"updated": len(in.IDs), "machine_code": in.MachineCode, "message": "批量关联成功"})
}
