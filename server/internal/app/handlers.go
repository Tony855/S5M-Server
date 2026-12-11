package app

import (
	"math"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"
)

type mihomoReleaseAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int64  `json:"size"`
	Digest             string `json:"digest"`
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	slog.Error("API 报错", "code", code, "msg", msg)
	writeJSON(w, code, map[string]string{"error": msg})
}

const maxJSONRequestBody = 2 << 20

var errRequestBodyTooLarge = errors.New("请求体超过大小限制")

func decodeLimited(r *http.Request, maxBytes int64, sizeLabel string, v any) error {
	if maxBytes <= 0 {
		return errors.New("请求体大小限制无效")
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil {
		return err
	}
	if int64(len(body)) > maxBytes {
		return fmt.Errorf("%w: %s", errRequestBodyTooLarge, sizeLabel)
	}
	if err := json.Unmarshal(body, v); err != nil {
		return err
	}
	return nil
}

func decode(r *http.Request, v any) error {
	return decodeLimited(r, maxJSONRequestBody, "2 MiB", v)
}

func decodeErrorStatus(err error) int {
	if errors.Is(err, errRequestBodyTooLarge) {
		return http.StatusRequestEntityTooLarge
	}
	return http.StatusBadRequest
}

func (a *App) handleCreateBrowserEventsTicket(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	if u == nil || u.Role != "admin" {
		writeErr(w, http.StatusForbidden, "需要管理员权限")
		return
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		writeErr(w, http.StatusInternalServerError, "生成实时通道授权失败")
		return
	}
	ticket := hex.EncodeToString(buf)
	now := time.Now()
	a.browserTicketMu.Lock()
	if a.browserTickets == nil {
		a.browserTickets = make(map[string]browserWSTicket)
	}
	for key, value := range a.browserTickets {
		if !value.ExpiresAt.After(now) {
			delete(a.browserTickets, key)
		}
	}
	a.browserTickets[ticket] = browserWSTicket{Username: u.Username, AuthVersion: u.AuthVersion, ExpiresAt: now.Add(30 * time.Second)}
	a.browserTicketMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ticket": ticket, "expires_in": 30})
}

func (a *App) handleLogin(w http.ResponseWriter, r *http.Request) {
	clientKey := loginClientKey(r)
	if allowed, retryAfter := a.loginLimiter.allow(clientKey, time.Now()); !allowed {
		seconds := int(math.Ceil(retryAfter.Seconds()))
		if seconds < 1 {
			seconds = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
		writeErr(w, http.StatusTooManyRequests, "登录尝试过于频繁，请稍后重试")
		return
	}
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeLimited(r, 8<<10, "8 KiB", &in); err != nil {
		writeErr(w, decodeErrorStatus(err), "参数错误")
		return
	}
	u, err := a.store.UserByUsername(in.Username)
	if err != nil || u == nil || !u.Enabled {
		// Perform the same bcrypt work for unknown/disabled accounts to reduce
		// username-enumeration timing differences.
		_ = bcrypt.CompareHashAndPassword(dummyLoginPasswordHash, []byte(in.Password))
		writeErr(w, http.StatusUnauthorized, "账号或密码错误")
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(in.Password)) != nil {
		writeErr(w, http.StatusUnauthorized, "账号或密码错误")
		return
	}
	a.loginLimiter.reset(clientKey)
	tok, err := a.signToken(u)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "生成登录凭证失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": tok, "user": u})
}

func (a *App) handleMe(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, currentUser(r)) }

const (
	minimumPasswordRunes = 12
	maximumPasswordBytes = 72 // bcrypt silently truncates passwords beyond 72 bytes.
)

func validateNewPassword(password string) string {
	if utf8.RuneCountInString(password) < minimumPasswordRunes {
		return "新密码至少需要 12 个字符"
	}
	if len(password) > maximumPasswordBytes {
		return "新密码不能超过 72 个 UTF-8 字节"
	}
	return ""
}

func (a *App) handlePassword(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Old string `json:"old"`
		New string `json:"new"`
	}

	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "参数错误")
		return
	}
	if policyError := validateNewPassword(in.New); policyError != "" {
		writeErr(w, http.StatusBadRequest, policyError)
		return
	}

	cu := currentUser(r)
	if cu == nil {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}

	u, err := a.store.UserByUsername(cu.Username)
	if err != nil || u == nil || !u.Enabled {
		writeErr(w, http.StatusUnauthorized, "账号不存在或已禁用，请重新登录")
		return
	}

	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(in.Old)) != nil {
		writeErr(w, http.StatusUnauthorized, "原密码错误")
		return
	}

	h, err := bcrypt.GenerateFromPassword([]byte(in.New), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "密码处理失败")
		return
	}

	if err := a.store.UpdatePassword(u.ID, u.PasswordHash, string(h)); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, http.StatusConflict, "密码已在其他请求中更新，请重新登录")
			return
		}
		writeErr(w, http.StatusInternalServerError, "密码保存失败")
		return
	}

	a.revokeBrowserEventSessions(u.Username)
	writeJSON(w, http.StatusOK, map[string]string{"message": "密码已更新，所有旧登录凭证和实时管理连接已撤销，请使用新密码重新登录"})
}

func isInternalSettingKey(key string) bool {
	for _, prefix := range []string{
		"agent_machine_", "agent_mihomo_secret_", "agent_secret_", "agent_command_",
		"agent_command_result_", "smartdns_config_", "smartdns_enabled_", "agent_lastseen_", "agent_config_requested_at_", "agent_status_", "mihomo_secret_",
	} {
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	return key == "agent_token" || key == "tun_enable" || key == "smartdns_routing_config" || strings.HasPrefix(key, "smartdns_routing_config_") || key == "smartdns_routing_migrated_v1"
}

func (a *App) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	settings, err := a.store.GetSettings()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取设置失败")
		return
	}
	// Do not return credentials, queued commands, or runtime telemetry through the
	// generic settings endpoint. Dedicated Agent endpoints expose only necessary fields.
	publicSettings := make(map[string]string, len(settings))
	for key, value := range settings {
		if !isInternalSettingKey(key) {
			publicSettings[key] = value
		}
	}
	writeJSON(w, http.StatusOK, publicSettings)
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
	if raw == "" { return "", nil } // legacy mode for this node
	var cfg SmartDNSRoutingConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil { return "", fmt.Errorf("SmartDNS 路由设置必须是有效 JSON: %w", err) }
	if cfg.Mode == SmartDNSProxyModePerClient {
		return "", fmt.Errorf("按客户端独立出口尚未完成真实 LAN 源地址、SmartDNS 客户端识别及代理公网出口现场验收，当前保持关闭")
	}
	if cfg.Mode != SmartDNSProxyModeShared {
		return "", fmt.Errorf("SmartDNS 模式必须是 shared；留空可恢复旧行为")
	}
	if cfg.Strategy == "" { cfg.Strategy = SmartDNSDefaultStrategy }
	if cfg.Strategy != SmartDNSStrategyFallback && cfg.Strategy != SmartDNSStrategyURLTest && cfg.Strategy != SmartDNSStrategySelect {
		return "", fmt.Errorf("SmartDNS 策略必须是 fallback、url-test 或 select")
	}
	refs := make([]SmartDNSProxyRef, 0, len(proxies))
	for _, p := range proxies {
		machine := strings.TrimSpace(p.MachineCode)
		if machine == "__GLOBAL__" || machine == machineCode { refs = append(refs, SmartDNSProxyRef{Name:p.Name, Enabled:p.Enabled}) }
	}
	if _, err := BuildSmartDNSRoutingPlan(cfg, refs); err != nil { return "", fmt.Errorf("SmartDNS 路由计划无效: %w", err) }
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

func (a *App) handleListInstances(w http.ResponseWriter, r *http.Request) {
	list, err := a.store.ListInstances()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取实例列表失败")
		return
	}
	writeJSON(w, http.StatusOK, list)
}
func validateInstance(in *Instance) string {
	in.Name = strings.TrimSpace(in.Name)
	in.MachineCode = strings.TrimSpace(in.MachineCode)
	in.APIURL = strings.TrimSpace(in.APIURL)

	if in.Name == "" {
		return "实例名称不能为空"
	}
	if len(in.Name) > 100 {
		return "实例名称不能超过 100 个字符"
	}
	if len(in.MachineCode) > 128 {
		return "机器码不能超过 128 个字符"
	}
	if len(in.APIURL) > 2048 {
		return "API 地址不能超过 2048 个字符"
	}
	if in.APIURL != "" {
		parsed, err := url.ParseRequestURI(in.APIURL)
		if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.User != nil {
			return "API 地址必须是有效的 HTTP 或 HTTPS URL，且不能包含用户名或密码"
		}
	}
	return ""
}

func (a *App) handleCreateInstance(w http.ResponseWriter, r *http.Request) {
	var in Instance
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "参数错误")
		return
	}
	if msg := validateInstance(&in); msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	if err := a.store.CreateInstance(&in); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, in)
}
func (a *App) handleDeleteInstance(w http.ResponseWriter, r *http.Request) {
	rawID := strings.TrimSpace(r.PathValue("id"))
	id, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "实例 ID 无效")
		return
	}

	if err := a.store.DeleteInstance(id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, http.StatusNotFound, "实例不存在")
			return
		}
		writeErr(w, http.StatusInternalServerError, "删除实例失败")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"message": "已删除"})
}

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

func (a *App) handleOverview(w http.ResponseWriter, r *http.Request) {
	list, err := a.store.ListProxies()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取代理概览失败")
		return
	}

	enabled := 0
	for _, p := range list {
		if p.Enabled {
			enabled++
		}
	}

	// Server is control-plane only. Runtime and traffic telemetry come from Agent nodes.
	var downloadTotal uint64
	var uploadTotal uint64
	connections := []any{}

	// Remote Agent telemetry is stored separately from the controller's own Mihomo
	// overview. Include it explicitly because the dashboard renders remote_nodes.
	remoteNodes := make([]map[string]any, 0)
	settings, settingsErr := a.store.GetSettings()
	if settingsErr == nil {
		now := time.Now()
		for key := range settings {
			if !strings.HasPrefix(key, "agent_machine_") {
				continue
			}
			code := strings.TrimPrefix(key, "agent_machine_")
			if code == "" {
				continue
			}
			token := settings[key]
			if strings.TrimSpace(token) == "" || token == settings["agent_token"] {
				continue
			}
			lastSeen, _ := strconv.ParseInt(settings["agent_lastseen_"+code], 10, 64)
			status := map[string]any{}
			if raw := settings["agent_status_"+code]; raw != "" {
				_ = json.Unmarshal([]byte(raw), &status)
			}
			if lastSeen <= 0 {
				if receivedAt, ok := status["received_at"].(float64); ok && receivedAt > 0 && receivedAt <= 9.0e15 {
					lastSeen = int64(receivedAt)
				}
			}
			online := agentStatusIsOnline(lastSeen, now)
			healthy, _ := status["mihomo_api_healthy"].(bool)
			if _, exists := status["mihomo_api_healthy"]; !exists {
				// Backward compatibility for Agents that only report the legacy alias.
				healthy, _ = status["mihomo_healthy"].(bool)
			}
			apiOnline := healthy
			updatedAt := ""
			if lastSeen > 0 {
				updatedAt = time.Unix(lastSeen, 0).Format(time.RFC3339)
			}
			remoteNodes = append(remoteNodes, map[string]any{
				"machine_code":      code,
				"hostname":          status["hostname"],
				"online":            online,
				"healthy":           remoteAgentMihomoHealthy(online, healthy, status),
				"mihomo_api_online": online && apiOnline,
				"mihomo_runtime_rules_verified": status["mihomo_runtime_rules_verified"],
				"runtime_config_sha256": status["runtime_config_sha256"],
				"mihomo_version":    status["mihomo_version"],
				"connections":       status["connections"],
				"downloadSpeed":     status["download_speed"],
				"uploadSpeed":       status["upload_speed"],
				"downloadTotal":     status["download_total"],
				"uploadTotal":       status["upload_total"],
				"telemetryStale":    status["telemetry_stale"],
				"telemetrySampledAt": status["telemetry_sampled_at_ms"],
				"telemetryUpdatedAt": status["telemetry_received_at_ms"],
				"last_seen":         lastSeen,
				"updated_at":        updatedAt,
				"last_error":        status["last_error"],
			})
		}
	}
	for _, node := range remoteNodes {
		if online, _ := node["online"].(bool); !online { continue }
		if stale, _ := node["telemetryStale"].(bool); stale { continue }
		if value, ok := node["downloadTotal"].(float64); ok && value > 0 { downloadTotal += uint64(value) }
		if value, ok := node["uploadTotal"].(float64); ok && value > 0 { uploadTotal += uint64(value) }
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"server_time":    time.Now().Unix(),
		"mihomo":         map[string]any{"managed_by": "agent_nodes"},
		"total":          len(list),
		"enabled":        enabled,
		"proxy_total":    len(list),
		"proxy_enabled":  enabled,
		"downloadTotal":  downloadTotal,
		"uploadTotal":    uploadTotal,
		"connections":    connections,
		"remote_nodes":   remoteNodes,
		"agent_total":    len(remoteNodes),
		"agent_online":   countRemoteAgentOnline(remoteNodes),
		"mihomo_healthy": countRemoteMihomoHealthy(remoteNodes),
		// Keep dashboard counter names aligned with the frontend's overview contract.
		"remote_node_total":     len(remoteNodes),
		"remote_online":         countRemoteAgentOnline(remoteNodes),
		"remote_mihomo_healthy": countRemoteMihomoHealthy(remoteNodes),
	})
}

func countRemoteAgentOnline(nodes []map[string]any) int {
	count := 0
	for _, node := range nodes {
		if online, _ := node["online"].(bool); online {
			count++
		}
	}
	return count
}

// remoteAgentMihomoHealthy is a DNS-safety signal, not merely API liveness.
// Agents that do not report runtime rule verification remain online but are
// deliberately not counted healthy until their active rules have been read back.
func remoteAgentMihomoHealthy(online, apiHealthy bool, status map[string]any) bool {
	if !online || !apiHealthy {
		return false
	}
	verified, ok := status["mihomo_runtime_rules_verified"].(bool)
	if !ok || !verified {
		return false
	}
	// Runtime rule verification is only accepted when it is bound to the
	// exact on-disk config snapshot reported by the Agent. Older Agents and
	// partial heartbeats remain online but are not DNS-healthy.
	hash, ok := status["runtime_config_sha256"].(string)
	if !ok || len(hash) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(hash)
	return err == nil && len(decoded) == 32
}

func countRemoteMihomoHealthy(nodes []map[string]any) int {
	count := 0
	for _, node := range nodes {
		if healthy, _ := node["healthy"].(bool); healthy {
			count++
		}
	}
	return count
}

func (a *App) handleGetLogs(w http.ResponseWriter, r *http.Request) {
	// Support both the legacy s5m-next unit and the current s5m-server unit.
	cmd := exec.Command("journalctl", "-u", "s5m-server", "-u", "s5m-next", "-n", "100", "--no-pager", "-o", "short-iso", "--quiet")
	output, err := cmd.CombinedOutput()
	if err != nil {
		slog.Warn("读取 S5M systemd 日志失败", "error", err, "output", strings.TrimSpace(string(output)))
		writeJSON(w, http.StatusOK, map[string]string{
			"logs": "无法读取 S5M 服务日志。请确认服务账号具有 systemd-journal 组权限，并检查 s5m-server / s5m-next 服务是否存在。\n" + strings.TrimSpace(string(output)),
		})
		return
	}
	lines := strings.Split(string(output), "\n")
	var result []string
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		line = regexp.MustCompile(`\s+[a-zA-Z0-9.-]+\.bytevirt\.com\s+`).ReplaceAllString(line, " ")
		line = strings.ReplaceAll(line, " systemd[1]: ", " ")
		line = strings.ReplaceAll(line, "s5m-next.service:", "S5M:")
		line = regexp.MustCompile(`time=\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z?\s*`).ReplaceAllString(line, "")
		if len(line) >= 25 && line[10] == 'T' {
			line = strings.Replace(line[:19], "T", " ", 1) + " " + strings.TrimSpace(line[25:])
		}
		result = append(result, line)
	}
	writeJSON(w, 200, map[string]string{"logs": strings.Join(result, "\n")})
}

func (a *App) handleSubscribe(w http.ResponseWriter, r *http.Request) {
	s, err := a.store.GetSettings()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取订阅设置失败")
		return
	}
	if s["sub_token"] == "" || r.URL.Query().Get("token") != s["sub_token"] {
		writeErr(w, 403, "无效 token")
		return
	}
	proxies, err := a.store.ListProxies()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取订阅代理失败")
		return
	}
	var outs []proxyOut
	for _, p := range proxies {
		if !p.Enabled || p.Mode == "direct" || p.Mode == "reject" {
			continue
		}
		ex := map[string]any{}
		for k, v := range p.Extra {
			switch k {
			case "name", "type", "server", "port":
				continue
			}
			ex[k] = v
		}
		outs = append(outs, proxyOut{Name: p.Name, Type: p.Type, Server: p.Server, Port: p.Port, Extra: ex})
	}
	b, _ := yaml.Marshal(map[string]any{"proxies": outs, "rules": []string{"MATCH,DIRECT"}})
	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	w.Write(b)
}

func validateAgentRegistrationInput(machineCode, secret string) (string, string, string) {
	machineCode = strings.TrimSpace(machineCode)
	secret = strings.TrimSpace(secret)
	if len(machineCode) < 1 || len(machineCode) > 64 || !regexp.MustCompile("^[A-Za-z0-9_-]+$").MatchString(machineCode) {
		return machineCode, secret, "机器码格式错误"
	}
	if len(secret) < 1 || len(secret) > 256 {
		return machineCode, secret, "专属 Token 长度无效"
	}
	return machineCode, secret, ""
}

func constantTimeSecretEqual(left, right string) bool {
	return subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}

func (a *App) handleAgentRegister(w http.ResponseWriter, r *http.Request) {
	clientKey := "agent-register:" + loginClientKey(r)
	if allowed, retryAfter := agentRegistrationLimiter.allowWithLimit(clientKey, time.Now(), agentRegistrationAttemptLimit); !allowed {
		seconds := int(math.Ceil(retryAfter.Seconds()))
		if seconds < 1 {
			seconds = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
		writeErr(w, http.StatusTooManyRequests, "Agent 注册请求过于频繁，请稍后重试")
		return
	}
	var in struct {
		MachineCode string `json:"machine_code"`
		Secret      string `json:"secret"`
	}
	if err := decodeLimited(r, 8<<10, "8 KiB", &in); err != nil {
		writeErr(w, decodeErrorStatus(err), "参数错误")
		return
	}
	var validationError string
	in.MachineCode, in.Secret, validationError = validateAgentRegistrationInput(in.MachineCode, in.Secret)
	if validationError != "" {
		writeErr(w, http.StatusBadRequest, validationError)
		return
	}
	// Serialize registration with dedicated-token allocation and revocation.
	// Otherwise a registration racing with deletion could receive a freshly
	// minted JWT for a credential that was revoked while the request was in flight.
	agentTokenGenerateMu.Lock()
	defer agentTokenGenerateMu.Unlock()

	settings, err := a.store.GetSettings()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取 Agent 注册配置失败")
		return
	}
	expectedSecret := settings["agent_token"]
	if expectedSecret == "" {
		writeErr(w, 500, "主控台未初始化全局 Token")
		return
	}

	// 只允许预先分配的专属 Token 注册对应机器码。
	machineToken := settings["agent_machine_"+in.MachineCode]
	if strings.TrimSpace(machineToken) == "" ||
		constantTimeSecretEqual(machineToken, expectedSecret) ||
		constantTimeSecretEqual(in.Secret, expectedSecret) ||
		!constantTimeSecretEqual(in.Secret, machineToken) {
		writeErr(w, 403, "机器码或专属 Token 不匹配")
		return
	}

	version := fmt.Sprintf("%x", sha256.Sum256([]byte(machineToken)))
	claims := jwt.MapClaims{"sub": in.MachineCode, "role": "agent", "ver": version}
	token, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(a.jwtKey)
	writeJSON(w, 200, map[string]string{"message": "注册成功", "token": token})
}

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

// agentMachineFromRequest validates the per-machine JWT and confirms its dedicated token is still active.
func (a *App) agentMachineFromRequest(r *http.Request) (string, error) {
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") {
		return "", fmt.Errorf("缺少 Agent Token")
	}
	token, err := jwt.Parse(strings.TrimPrefix(header, "Bearer "), func(t *jwt.Token) (interface{}, error) {
		if t.Method.Alg() != jwt.SigningMethodHS256.Alg() {
			return nil, fmt.Errorf("不支持的 JWT 签名算法")
		}
		return a.jwtKey, nil
	}, jwt.WithValidMethods([]string{"HS256"}))
	if err != nil || token == nil || !token.Valid {
		return "", fmt.Errorf("无效或已过期的 Agent Token")
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return "", fmt.Errorf("Agent Token claims 无效")
	}
	code, codeOK := claims["sub"].(string)
	role, roleOK := claims["role"].(string)
	version, versionOK := claims["ver"].(string)
	if !codeOK || code == "" || !roleOK || role != "agent" || !versionOK || version == "" {
		return "", fmt.Errorf("Agent 身份无效")
	}
	settings, err := a.store.GetSettings()
	if err != nil {
		return "", fmt.Errorf("读取 Agent 授权失败: %w", err)
	}
	machineToken := settings["agent_machine_"+code]
	// A whitespace-only per-Agent token is not an active credential. Keep the
	// exact token bytes for version verification; only use TrimSpace to reject
	// blank values so valid credentials are never silently rewritten.
	if strings.TrimSpace(machineToken) == "" || machineToken == settings["agent_token"] ||
		version != fmt.Sprintf("%x", sha256.Sum256([]byte(machineToken))) {
		return "", fmt.Errorf("Agent 未授权或授权已失效")
	}
	return code, nil
}

// handleAgentMihomoUpdateInfo resolves the official latest stable release for a
// registered Agent's architecture and calculates the checksum from the downloaded
// official release asset. The checksum is never accepted from browser input.
func (a *App) handleAgentMihomoUpdateInfo(w http.ResponseWriter, r *http.Request) {
	code := strings.TrimSpace(r.URL.Query().Get("machine_code"))
	if code == "" {
		writeErr(w, http.StatusBadRequest, "缺少目标机器码")
		return
	}
	settings, err := a.store.GetSettings()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取 Agent 设置失败")
		return
	}
	if strings.TrimSpace(settings["agent_machine_"+code]) == "" {
		writeErr(w, http.StatusNotFound, "目标 Agent 未注册")
		return
	}
	// Agent runtime telemetry is stored in settings as agent_status_<machine_code>.
	// The legacy agent_status table was removed with retired container-management
	// telemetry, so OS and architecture must be read from the authenticated heartbeat.
	var status map[string]any
	if raw := settings["agent_status_"+code]; raw != "" {
		if err := json.Unmarshal([]byte(raw), &status); err != nil {
			writeErr(w, http.StatusBadRequest, "Agent 状态数据格式无效，请等待节点重新上报心跳")
			return
		}
	}
	arch, _ := status["arch"].(string)
	arch = strings.ToLower(strings.TrimSpace(arch))
	var assetPattern string
	switch arch {
	case "amd64", "x86_64":
		assetPattern = "mihomo-linux-amd64-compatible-"
	case "arm64", "aarch64":
		assetPattern = "mihomo-linux-arm64-"
	default:
		writeErr(w, http.StatusBadRequest, "Agent 尚未上报受支持的架构，暂不能自动更新")
		return
	}
	client := &http.Client{Timeout: 45 * time.Second}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest", nil)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "创建官方 Release 请求失败")
		return
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "S5M-Master")
	resp, err := client.Do(req)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "查询 Mihomo 官方稳定版本失败: "+err.Error())
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("Mihomo 官方 Release 返回 HTTP %d", resp.StatusCode))
		return
	}
	var release struct {
		TagName string               `json:"tag_name"`
		Assets  []mihomoReleaseAsset `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&release); err != nil {
		writeErr(w, http.StatusBadGateway, "解析官方 Release 失败")
		return
	}
	if !regexp.MustCompile("^v[0-9]+\\.[0-9]+\\.[0-9]+$").MatchString(release.TagName) {
		writeErr(w, http.StatusBadGateway, "官方 Release 版本标签格式无效")
		return
	}
	assetURL, assetName := "", ""
	for _, asset := range release.Assets {
		if strings.HasPrefix(asset.Name, assetPattern) && strings.HasSuffix(asset.Name, ".gz") &&
			!strings.HasSuffix(asset.Name, ".tar.gz") && strings.HasPrefix(asset.BrowserDownloadURL, "https://github.com/MetaCubeX/mihomo/releases/download/") {
			assetURL, assetName = asset.BrowserDownloadURL, asset.Name
			break
		}
	}
	if assetURL == "" {
		writeErr(w, http.StatusBadGateway, "官方 Release 中没有找到匹配 Agent 架构的压缩包")
		return
	}
	assetReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, assetURL, nil)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "创建内核下载请求失败")
		return
	}
	assetReq.Header.Set("User-Agent", "S5M-Master")
	assetResp, err := client.Do(assetReq)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "下载官方内核以计算 SHA-256 失败: "+err.Error())
		return
	}
	defer assetResp.Body.Close()
	if assetResp.StatusCode != http.StatusOK {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("官方内核下载返回 HTTP %d", assetResp.StatusCode))
		return
	}
	hash := sha256.New()
	limited := io.LimitReader(assetResp.Body, 128<<20)
	n, err := io.Copy(hash, limited)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "读取官方内核文件失败")
		return
	}
	if n == 0 || n >= 128<<20 {
		writeErr(w, http.StatusBadGateway, "官方内核文件为空或超过 128 MiB 安全限制")
		return
	}
	currentVersion, _ := status["mihomo_version"].(string)
	writeJSON(w, http.StatusOK, map[string]any{
		"machine_code": code, "arch": arch, "current_version": currentVersion,
		"latest_version": release.TagName, "asset_name": assetName,
		"sha256": fmt.Sprintf("%x", hash.Sum(nil)),
	})
}

func (a *App) handleQueueMihomoUpdate(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	if u == nil || u.Role != "admin" {
		writeErr(w, http.StatusForbidden, "仅管理员可以更新 Agent Mihomo 内核")
		return
	}
	var in struct {
		MachineCode string `json:"machine_code"`
		Version     string `json:"version"`
		SHA256      string `json:"sha256"`
	}
	if err := decodeLimited(r, 8<<10, "8 KiB", &in); err != nil {
		writeErr(w, decodeErrorStatus(err), "请求 JSON 无效")
		return
	}
	if err := a.queueAgentMihomoUpdate(in.MachineCode, in.Version, in.SHA256); err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "未授权") {
			status = http.StatusNotFound
		}
		if strings.Contains(err.Error(), "已有待执行命令") {
			status = http.StatusConflict
		}
		if strings.Contains(err.Error(), "读取 Agent 授权") || strings.Contains(err.Error(), "保存内核更新命令") {
			status = http.StatusInternalServerError
		}
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"message": "更新命令已排队；Agent 在线时会下载、校验并应用指定内核版本"})
}

func (a *App) handleAgentCommand(w http.ResponseWriter, r *http.Request) {
	code, err := a.agentMachineFromRequest(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}

	// Serialize this node's command read with revocation, while allowing other
	// Agents to proceed during credential and settings lookups.
	unlockNode := a.lockAgentWSCommand(code)
	defer unlockNode()
	currentCode, authErr := a.agentMachineFromRequest(r)
	if authErr != nil || currentCode != code {
		writeErr(w, http.StatusUnauthorized, "Agent 授权已失效")
		return
	}
	settings, err := a.store.GetSettings()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取 Agent 命令失败")
		return
	}
	if raw := settings["agent_command_"+code]; raw != "" {
		var command map[string]string
		if err := json.Unmarshal([]byte(raw), &command); err != nil {
			writeErr(w, http.StatusInternalServerError, "待执行命令数据损坏")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"command": command})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"command": nil})
}

func (a *App) handleAgentCommandAck(w http.ResponseWriter, r *http.Request) {
	code, err := a.agentMachineFromRequest(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}
	var in struct {
		ID      string `json:"id"`
		Status  string `json:"status"`
		Message string `json:"message"`
	}
	if err := decodeLimited(r, 8<<10, "8 KiB", &in); err != nil {
		writeErr(w, decodeErrorStatus(err), "命令结果 JSON 无效")
		return
	}
	if strings.TrimSpace(in.ID) == "" || (in.Status != "success" && in.Status != "failed") || len(in.Message) > 2048 {
		writeErr(w, http.StatusBadRequest, "命令 ID、状态或结果消息无效")
		return
	}
	// Keep the legacy HTTP ACK path consistent with WebSocket ACK handling:
	// Agent diagnostics are untrusted and must not persist credentials or
	// machine-local filesystem paths in command history or browser events.
	in.Message = sanitizeAgentWebSocketText(in.Message)

	// Serialize ACK persistence with revocation using the per-node lock. Recheck
	// the credential after decoding the body, but keep PostgreSQL I/O outside the
	// process-wide session mutex.
	unlockNode := a.lockAgentWSCommand(code)
	defer unlockNode()
	currentCode, authErr := a.agentMachineFromRequest(r)
	if authErr != nil || currentCode != code {
		writeErr(w, http.StatusUnauthorized, "Agent 授权已失效")
		return
	}
	duplicate, matched, err := a.store.AckAgentCommand(code, in.ID, in.Status, in.Message, time.Now().Unix())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "原子保存命令结果失败")
		return
	}
	if !matched {
		writeErr(w, http.StatusConflict, "命令已被替换或不存在")
		return
	}
	if duplicate {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "duplicate": true})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleAgentHeartbeat stores authenticated per-Agent runtime telemetry.
func (a *App) handleAgentHeartbeat(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, (16<<10)+1))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "心跳 JSON 格式错误")
		return
	}
	if len(body) > 16<<10 {
		writeErr(w, http.StatusRequestEntityTooLarge, "心跳 JSON 超过 16 KiB 限制")
		return
	}
	if err := rejectDuplicateAgentJSONMembers(body); err != nil {
		writeErr(w, http.StatusBadRequest, "心跳 JSON 包含重复或非规范字段")
		return
	}
	var in map[string]any
	if err := json.Unmarshal(body, &in); err != nil || in == nil {
		writeErr(w, http.StatusBadRequest, "心跳 JSON 格式错误")
		return
	}
	if err := validateAgentWSStatus(in); err != nil {
		writeErr(w, http.StatusBadRequest, "心跳数据无效: "+err.Error())
		return
	}
	// HTTP is a fallback transport too; never persist or expose raw Agent diagnostics.
	sanitizeAgentStatusDiagnostics(in)
	code, authErr := a.agentMachineFromRequest(r)
	if authErr != nil {
		status := http.StatusUnauthorized
		if strings.HasPrefix(authErr.Error(), "读取 Agent 授权失败:") {
			status = http.StatusInternalServerError
		}
		writeErr(w, status, authErr.Error())
		return
	}
	receivedAt := time.Now()
	in["received_at"] = receivedAt.Unix()
	payload, err := json.Marshal(in)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "心跳字段无法序列化")
		return
	}
	// Serialize the fallback heartbeat with WebSocket heartbeats and revocation
	// for this node. Credential reads and PostgreSQL writes must not hold agentWSMu,
	// which protects every Agent's in-memory session state.
	unlockNode := a.lockAgentWSCommand(code)
	defer unlockNode()
	currentCode, currentAuthErr := a.agentMachineFromRequest(r)
	if currentAuthErr != nil || currentCode != code {
		writeErr(w, http.StatusUnauthorized, "Agent 授权已失效")
		return
	}
	a.agentWSMu.Lock()
	if a.agentHeartbeatAt == nil {
		a.agentHeartbeatAt = make(map[string]int64)
	}
	if receivedAt.UnixNano() < a.agentHeartbeatAt[code] {
		a.agentWSMu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "message": "已忽略较旧的 Agent 心跳"})
		return
	}
	a.agentWSMu.Unlock()
	if err := a.store.UpdateSettings(map[string]string{
		"agent_lastseen_" + code: strconv.FormatInt(receivedAt.Unix(), 10),
		"agent_status_" + code:   string(payload),
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存心跳数据失败")
		return
	}
	a.agentWSMu.Lock()
	a.agentHeartbeatAt[code] = receivedAt.UnixNano()
	a.agentWSMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "received_at": time.Now().Unix()})
}

// 删除指定的机器码
func (a *App) handleDeleteAgent(w http.ResponseWriter, r *http.Request) {
	code := r.URL.Query().Get("code")
	if code == "" {
		writeErr(w, 400, "机器码和密钥不能为空")
		return
	}
	// Serialize revocation with token allocation as well as command delivery/ACK.
	// Without the shared token lock, a concurrent generator could insert a new
	// credential after this delete commits, effectively resurrecting the binding.
	// The per-node command lock closes the gap between a WebSocket authorization
	// check and its subsequent DB read/write: revocation must not race a command
	// frame onto an already-revoked Agent connection.
	agentTokenGenerateMu.Lock()
	defer agentTokenGenerateMu.Unlock()
	unlockCommand := a.lockAgentWSCommand(code)
	defer unlockCommand()
	// The per-node lock fences concurrent heartbeats, commands, ACKs and
	// reconnects. Keep the global session mutex free while PostgreSQL revokes the
	// credential and removes its associated records.
	if err := a.store.DeleteAgentBinding(code); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, http.StatusNotFound, "Agent 绑定不存在")
			return
		}
		writeErr(w, http.StatusInternalServerError, "删除失败")
		return
	}
	a.agentWSMu.Lock()
	if a.agentWSGeneration == nil {
		a.agentWSGeneration = make(map[string]uint64)
	}
	// Force any existing WebSocket connection to fail its generation check
	// before it can persist another heartbeat.
	a.agentWSGeneration[code]++
	delete(a.agentHeartbeatAt, code)
	// Telemetry timestamps are per-Agent caches too; unlike the generation
	// counter, they have no ABA/revocation role and must be reclaimed on delete.
	delete(a.agentTelemetryPersistAt, code)
	delete(a.agentTelemetryLogAt, code)
	// Detach the live socket under the session mutex, then close it after
	// releasing the global lock: WebSocket close writes can block on network I/O.
	var revokedSession *agentWSConnection
	if session := a.agentWSConnections[code]; session != nil {
		delete(a.agentWSConnections, code)
		revokedSession = session
	}
	// Sequence state belongs to the binding, not only to a live socket.
	// Always clear it on revocation, including when the Agent is offline.
	delete(a.agentTelemetrySeq, code)
	a.agentWSMu.Unlock()
	if revokedSession != nil && revokedSession.conn != nil {
		closeAgentWebSocket(revokedSession.conn, "Agent authorization revoked")
	}

	// Publish only after revocation is committed and the Agent heartbeat lock is released.
	a.publishBrowserEvent(map[string]any{
		"type": "agent.binding.revoked", "machine_code": code, "at": time.Now().Unix(),
	})
	writeJSON(w, 200, map[string]string{"message": "已删除"})
}

// 返回所有已注册的机器码 -> Token 映射
// 依赖 store 里 settings 表的 agent_machine_<code> 键
func (a *App) handleGetAgents(w http.ResponseWriter, r *http.Request) {
	settings, err := a.store.GetSettings()
	if err != nil {
		writeErr(w, 500, "读取设置失败: "+err.Error())
		return
	}
	type AgentInfo struct {
		Authorized            bool              `json:"authorized"`
		TokenConfigured       bool              `json:"token_configured"`
		LastSeen              int64             `json:"last_seen"`
		LastConfigRequestedAt int64             `json:"last_config_requested_at"`
		ServerTime            int64             `json:"server_time"`
		Status                map[string]any    `json:"status,omitempty"`
		CommandResult         map[string]any    `json:"command_result,omitempty"`
		PendingCommand        map[string]any    `json:"pending_command,omitempty"`
		DesiredConfigSHA256   string            `json:"desired_config_sha256,omitempty"`
		SmartDNSEnabled       *bool             `json:"smartdns_enabled,omitempty"`
	}
	result := make(map[string]AgentInfo)

	// 1. 收集所有出现过的机器码（来自 agent_machine_ 或 agent_lastseen_）
	codes := make(map[string]bool)
	for k := range settings {
		if strings.HasPrefix(k, "agent_machine_") {
			codes[strings.TrimPrefix(k, "agent_machine_")] = true
		}
		if strings.HasPrefix(k, "agent_lastseen_") {
			codes[strings.TrimPrefix(k, "agent_lastseen_")] = true
		}
	}

	// 2. 仅返回具有有效专属 Token 的设备。
	// 不使用全局 Token 回退，也不展示只有心跳记录的未授权设备。
	for code := range codes {
		token := settings["agent_machine_"+code]
		if strings.TrimSpace(token) == "" || token == settings["agent_token"] {
			continue
		}

		var lastSeen int64
		if tsStr := settings["agent_lastseen_"+code]; tsStr != "" {
			lastSeen, _ = strconv.ParseInt(tsStr, 10, 64)
		}

		var status map[string]any
		if raw := settings["agent_status_"+code]; raw != "" {
			_ = json.Unmarshal([]byte(raw), &status)
		}
		var commandResult map[string]any
		if raw := settings["agent_command_result_"+code]; raw != "" {
			_ = json.Unmarshal([]byte(raw), &commandResult)
		}
		var pendingCommand map[string]any
		if raw := settings["agent_command_"+code]; raw != "" {
			_ = json.Unmarshal([]byte(raw), &pendingCommand)
		}
		var lastConfigRequestedAt int64
		if tsStr := settings["agent_config_requested_at_"+code]; tsStr != "" {
			lastConfigRequestedAt, _ = strconv.ParseInt(tsStr, 10, 64)
		}
		info := AgentInfo{
			Authorized: true, TokenConfigured: true, LastSeen: lastSeen, LastConfigRequestedAt: lastConfigRequestedAt, ServerTime: time.Now().Unix(), Status: status,
			CommandResult: commandResult, PendingCommand: pendingCommand,
		}
		if desired, ok := settings["smartdns_enabled_"+code]; ok {
			enabled := desired == "true"
			info.SmartDNSEnabled = &enabled
		}
		// This hashes the exact persisted node YAML. It is distinct from status.config_sha256,
		// which reports the final per-Agent payload after runtime generation and normalization.
		if nodeConfig, configErr := a.store.GetNodeConfig(code); configErr == nil && nodeConfig != nil && strings.TrimSpace(nodeConfig.YAML) != "" {
			sum := sha256.Sum256([]byte(nodeConfig.YAML))
			info.DesiredConfigSHA256 = fmt.Sprintf("%x", sum[:])
		}
		result[code] = info
	}

	writeJSON(w, 200, result)
}

// agentTokenGenerateMu 防止同一进程内并发请求重复分配同一机器码。
var agentTokenGenerateMu sync.Mutex

// 为指定机器码分配专属 Token。
// 已存在的 Token 不会被覆盖；需要更换时应走单独、明确授权的轮换流程。
func (a *App) handleGenerateAgentToken(w http.ResponseWriter, r *http.Request) {
	// 额外检查管理员角色，不能只依赖登录认证。
	u := currentUser(r)
	if u == nil || u.Role != "admin" {
		writeErr(w, http.StatusForbidden, "仅管理员可以生成机器 Token")
		return
	}

	var in struct {
		MachineCode string `json:"machine_code"`
	}

	// 限制请求体大小，避免异常大请求占用资源。
	if err := decodeLimited(r, 8<<10, "8 KiB", &in); err != nil {
		writeErr(w, decodeErrorStatus(err), "JSON 参数错误")
		return
	}

	in.MachineCode = strings.TrimSpace(in.MachineCode)

	// 保留旧机器码兼容性，同时禁止将任意内容拼接进 settings 键名。
	// 新节点仍应使用 11 位十六进制机器码。
	if len(in.MachineCode) < 1 || len(in.MachineCode) > 64 ||
		!regexp.MustCompile(`^[A-Za-z0-9_-]+$`).MatchString(in.MachineCode) {
		writeErr(w, http.StatusBadRequest, "机器码格式错误")
		return
	}

	agentTokenGenerateMu.Lock()
	defer agentTokenGenerateMu.Unlock()

	settings, err := a.store.GetSettings()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取机器码配置失败")
		return
	}

	globalToken := strings.TrimSpace(settings["agent_token"])
	key := "agent_machine_" + in.MachineCode

	// 不允许用生成接口覆盖已有绑定凭证。
	if existing := strings.TrimSpace(settings[key]); existing != "" {
		writeJSON(w, http.StatusConflict, map[string]string{
			"error":        "该机器码已经分配专属 Token，未进行覆盖",
			"machine_code": in.MachineCode,
		})
		return
	}

	// 防止生成结果与全局 Token 相同。
	var token string
	for attempt := 0; attempt < 3; attempt++ {
		buf := make([]byte, 16)
		if _, err := rand.Read(buf); err != nil {
			writeErr(w, http.StatusInternalServerError, "生成随机 Token 失败")
			return
		}
		token = fmt.Sprintf("s5m-%x", buf)
		if token != globalToken {
			break
		}
		token = ""
	}
	if token == "" {
		writeErr(w, http.StatusInternalServerError, "无法生成有效的专属 Token")
		return
	}

	// 原子创建绑定，绝不覆盖已存在的 Token。
	created, err := a.store.CreateSettingIfAbsent(key, token)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "保存 Token 失败")
		return
	}
	if !created {
		writeJSON(w, http.StatusConflict, map[string]string{
			"error":        "该机器码已经分配专属 Token，未进行覆盖",
			"machine_code": in.MachineCode,
		})
		return
	}

	// 回读验证，避免把未成功保存的凭证返回给调用方。
	saved, err := a.store.GetSettings()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Token 已提交保存，但回读验证失败")
		return
	}
	if saved[key] != token {
		writeErr(w, http.StatusInternalServerError, "Token 保存校验失败")
		return
	}

	a.publishBrowserEvent(map[string]any{
		"type": "agent.binding.updated", "machine_code": in.MachineCode,
		"authorized": true, "at": time.Now().Unix(),
	})
	writeJSON(w, http.StatusOK, map[string]string{
		"message":      "生成成功",
		"machine_code": in.MachineCode,
		"token":        token,
	})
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
// The Agent applies the refreshed config when it next polls the config endpoint.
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
// for GET requests. Commas inside a quoted opaque-tag are not list separators.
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
