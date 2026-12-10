package app

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// defaultMihomoTemplate is a fail-closed, no-SmartDNS starter. It does not
// assume that local SmartDNS listeners exist on every Agent lifecycle state.
// Add valid proxy nodes/groups and explicit routing rules before expecting
// general Internet traffic to resolve or pass.
const defaultMihomoTemplate = `# Fail-closed starter: no public proxy listener
allow-lan: false
mode: rule
log-level: info
find-process-mode: strict
ipv6: true
external-controller: 127.0.0.1:8088
secret: "REPLACE_WITH_A_UNIQUE_RANDOM_SECRET"
profile:
  store-selected: true
  store-fake-ip: true
dns:
  enable: true
  ipv6: true
  listen: 127.0.0.1:5353
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-range6: fdfe:dcba:9876::1/64
  fake-ip-filter-mode: blacklist
  fake-ip-filter:
    - "*.lan"
    - "*.local"
    - "v2net.cc"
    - "*.v2net.cc"
    - "+.v2net.cc"
    - "bind.v2net.cc"
    - "geosite:private"
  default-nameserver:
    - tls://223.5.5.5
    - tls://223.6.6.6
  proxy-server-nameserver:
    - tls://223.5.5.5
    - tls://223.6.6.6
  respect-rules: true
  nameserver:
    - https://dns.cloudflare.com/dns-query
    - https://dns.google/dns-query
  nameserver-policy:
    "+.v2net.cc":
      - tls://223.5.5.5
      - tls://223.6.6.6
    "geosite:cn":
      - tls://223.5.5.5
      - tls://223.6.6.6
  fallback:
    - https://dns.cloudflare.com/dns-query
    - https://dns.google/dns-query
  fallback-filter:
    geoip: true
    geoip-code: CN
proxies: []
proxy-groups: []
rules:
  # Keep only the exact controller endpoint and encrypted DoT bootstrap direct.
  - DOMAIN,bind.v2net.cc,DIRECT
  - IP-CIDR,223.5.5.5/32,DIRECT,no-resolve
  - IP-CIDR,223.6.6.6/32,DIRECT,no-resolve
  - MATCH,REJECT
tun:
  enable: true
  stack: system
  auto-route: true
  auto-detect-interface: true
  dns-hijack:
    - "any:53"
    - "tcp://any:53"
`

type mihomoTemplateVersion struct {
	Version   int    `json:"version"`
	SHA256    string `json:"sha256"`
	Note      string `json:"note"`
	CreatedAt string `json:"created_at"`
}

// normalizeTemplateHistorySource canonicalizes provenance when writing a new
// history row. Empty values retain the historical independent meaning; unknown
// non-empty values remain unknown so rollback cannot silently upgrade trust.
func normalizeTemplateHistorySource(source string) string {
	source = strings.ToLower(strings.TrimSpace(source))
	if source == "" {
		return "independent"
	}
	return source
}

func validateMihomoTemplate(yml string) error {
	if strings.TrimSpace(yml) == "" {
		return fmt.Errorf("模板 YAML 不能为空")
	}
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(yml), &document); err != nil {
		return fmt.Errorf("YAML 语法错误: %w", err)
	}
	if err := validateUniqueYAMLMappingKeys(&document); err != nil {
		return fmt.Errorf("YAML 配置存在重复或歧义键: %w", err)
	}
	var cfg map[string]any
	if err := document.Decode(&cfg); err != nil {
		return fmt.Errorf("YAML 配置结构无效: %w", err)
	}
	if len(cfg) == 0 {
		return fmt.Errorf("模板配置不能为空")
	}
	if secret, ok := cfg["secret"]; ok {
		if value, ok := secret.(string); !ok || strings.TrimSpace(value) == "" {
			return fmt.Errorf("secret 必须是非空字符串")
		}
	}
	if tun, ok := cfg["tun"]; ok {
		if _, ok := tun.(map[string]any); !ok {
			return fmt.Errorf("tun 必须是 YAML 配置块")
		}
	}
	if dns, ok := cfg["dns"]; ok {
		if _, ok := dns.(map[string]any); !ok {
			return fmt.Errorf("dns 必须是 YAML 配置块")
		}
	}
	if err := validateMihomoTemplateSecurity(cfg); err != nil {
		return err
	}
	if err := validateMihomoProxyGraph(yml, false); err != nil {
		return fmt.Errorf("模板代理图安全校验失败: %w", err)
	}
	return nil
}

// validateMihomoTemplateSecurity enforces the template's DNS and catch-all
// egress contract. It intentionally rejects implicit DIRECT fallback: a
// template may allow only the two documented encrypted DoT bootstrap IPs.
// Runtime packet-level egress enforcement remains a separate requirement.
func validateMihomoTemplateSecurity(cfg map[string]any) error {
	if allowLAN, exists := cfg["allow-lan"]; !exists || allowLAN != false {
		return fmt.Errorf("安全模板必须设置 allow-lan: false")
	}
	controller, ok := cfg["external-controller"].(string)
	if !ok || !(strings.HasPrefix(controller, "127.0.0.1:") || strings.HasPrefix(controller, "[::1]:")) {
		return fmt.Errorf("external-controller 必须只绑定 loopback")
	}
	dns, ok := cfg["dns"].(map[string]any)
	if !ok {
		return fmt.Errorf("安全模板必须包含 dns 配置块")
	}
	if enabled, ok := dns["enable"].(bool); !ok || !enabled {
		return fmt.Errorf("安全模板必须启用 Mihomo DNS")
	}
	if respect, ok := dns["respect-rules"].(bool); !ok || !respect {
		return fmt.Errorf("dns.respect-rules 必须为 true，防止 DNS 上游绕过代理规则")
	}
	listen, ok := dns["listen"].(string)
	if !ok {
		return fmt.Errorf("dns.listen 必须显式设置为 loopback 地址")
	}
	listenHost, _, err := net.SplitHostPort(listen)
	if err != nil || net.ParseIP(strings.Trim(listenHost, "[]")) == nil || !net.ParseIP(strings.Trim(listenHost, "[]")).IsLoopback() {
		return fmt.Errorf("dns.listen 必须只绑定 127.0.0.1 或 ::1")
	}
	for _, key := range []string{"nameserver", "fallback", "default-nameserver", "proxy-server-nameserver"} {
		if raw, exists := dns[key]; exists {
			items, ok := raw.([]any)
			if !ok {
				return fmt.Errorf("dns.%s 必须是数组", key)
			}
			for i, item := range items {
				endpoint, ok := item.(string)
				if !ok || !isEncryptedMihomoDNSEndpoint(endpoint) {
					return fmt.Errorf("dns.%s[%d] 必须使用 tls://、https:// 或 quic:// 加密 DNS", key, i)
				}
				if (key == "default-nameserver" || key == "proxy-server-nameserver") && !isLiteralEncryptedBootstrapDNSEndpoint(endpoint) {
					return fmt.Errorf("dns.%s[%d] 必须是字面 IP 的加密 bootstrap resolver", key, i)
				}
			}
		}
	}
	if raw, exists := dns["nameserver-policy"]; exists {
		policies, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("dns.nameserver-policy 必须是对象")
		}
		for policy, rawEndpoints := range policies {
			items, ok := rawEndpoints.([]any)
			if !ok {
				if endpoint, scalarOK := rawEndpoints.(string); scalarOK {
					items = []any{endpoint}
				} else {
					return fmt.Errorf("dns.nameserver-policy[%s] 必须是加密 DNS 地址或数组", policy)
				}
			}
			for i, item := range items {
				endpoint, ok := item.(string)
				if !ok || !isEncryptedMihomoDNSEndpoint(endpoint) {
					return fmt.Errorf("dns.nameserver-policy[%s][%d] 必须使用加密 DNS", policy, i)
				}
			}
		}
	}
	rules, ok := cfg["rules"].([]any)
	if !ok || len(rules) == 0 {
		return fmt.Errorf("安全模板必须包含非空 rules 数组")
	}
	last, ok := rules[len(rules)-1].(string)
	if !ok || strings.TrimSpace(last) != "MATCH,REJECT" {
		return fmt.Errorf("安全模板最后一条规则必须是 MATCH,REJECT，禁止隐式直连兜底")
	}
	for i, raw := range rules {
		rule, ok := raw.(string)
		if !ok {
			return fmt.Errorf("rules[%d] 必须是字符串", i)
		}
		if strings.EqualFold(strings.TrimSpace(rule), "MATCH,REJECT") {
			continue
		}
		parts := strings.Split(rule, ",")
		if len(parts) < 3 {
			return fmt.Errorf("rules[%d] 格式无效", i)
		}
		target := strings.TrimSpace(parts[2])
		if strings.EqualFold(target, "DIRECT") {
			allowedBootstrap := len(parts) == 4 && strings.EqualFold(strings.TrimSpace(parts[0]), "IP-CIDR") &&
				(strings.TrimSpace(parts[1]) == "223.5.5.5/32" || strings.TrimSpace(parts[1]) == "223.6.6.6/32") &&
				strings.EqualFold(strings.TrimSpace(parts[3]), "no-resolve")
			allowedController := len(parts) == 3 && strings.EqualFold(strings.TrimSpace(parts[0]), "DOMAIN") &&
				strings.EqualFold(strings.TrimSpace(parts[1]), "bind.v2net.cc")
			if !allowedBootstrap && !allowedController {
				return fmt.Errorf("rules[%d] 存在未授权 DIRECT；仅允许精确控制端域名和指定 DoT bootstrap IP 例外", i)
			}
		}
	}
	return nil
}

func isEncryptedMihomoDNSEndpoint(endpoint string) bool {
	value := strings.TrimSpace(strings.ToLower(endpoint))
	return strings.HasPrefix(value, "tls://") ||
		strings.HasPrefix(value, "https://") ||
		strings.HasPrefix(value, "quic://")
}

func isLiteralEncryptedBootstrapDNSEndpoint(endpoint string) bool {
	value := strings.TrimSpace(endpoint)
	if !strings.HasPrefix(strings.ToLower(value), "tls://") {
		return false
	}
	host := strings.TrimPrefix(value, "tls://")
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	host = strings.Trim(host, "[]")
	ip := net.ParseIP(host)
	return ip != nil && !ip.IsUnspecified() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast()
}

func hashConfig(yml string) string {
	sum := sha256.Sum256([]byte(yml))
	return hex.EncodeToString(sum[:])
}

func (a *App) handleGetMihomoTemplate(w http.ResponseWriter, r *http.Request) {
	draft, err := a.store.GetSetting("mihomo_template_draft")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取模板草稿失败")
		return
	}
	currentRaw, err := a.store.GetSetting("mihomo_template_current_version")
	if err != nil && err != sql.ErrNoRows {
		writeErr(w, http.StatusInternalServerError, "读取当前模板版本失败")
		return
	}
	current := 0
	if strings.TrimSpace(currentRaw) != "" {
		parsed, parseErr := strconv.Atoi(strings.TrimSpace(currentRaw))
		if parseErr != nil || parsed < 0 {
			writeErr(w, http.StatusInternalServerError, "当前模板版本记录无效")
			return
		}
		current = parsed
	}
	rows, err := a.store.db.Query("SELECT version, sha256, note, created_at FROM mihomo_template_versions ORDER BY version DESC")
	if err != nil {
		writeErr(w, 500, "读取模板版本失败")
		return
	}
	defer rows.Close()
	versions := make([]mihomoTemplateVersion, 0)
	for rows.Next() {
		var v mihomoTemplateVersion
		if err := rows.Scan(&v.Version, &v.SHA256, &v.Note, &v.CreatedAt); err != nil {
			writeErr(w, 500, "读取模板版本失败")
			return
		}
		versions = append(versions, v)
	}
	if err := rows.Err(); err != nil {
		writeErr(w, 500, "读取模板版本失败")
		return
	}
	if strings.TrimSpace(draft) == "" {
		// Do not persist the starter until the administrator explicitly saves it.
		draft = defaultMihomoTemplate
	}
	writeJSON(w, 200, map[string]any{"draft_yaml": draft, "current_version": current, "versions": versions})
}

func (a *App) handleSaveMihomoTemplateDraft(w http.ResponseWriter, r *http.Request) {
	var in struct {
		YAML string `json:"yaml"`
	}
	if err := decodeLimited(r, 2<<20, "2 MiB", &in); err != nil {
		writeErr(w, 400, "请求 JSON 无效或超过 2 MiB")
		return
	}
	if err := validateMihomoTemplate(in.YAML); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := a.store.UpdateSettings(map[string]string{"mihomo_template_draft": in.YAML}); err != nil {
		writeErr(w, 500, "保存模板草稿失败")
		return
	}
	writeJSON(w, 200, map[string]string{"message": "模板草稿已保存；尚未发布，也不会覆盖任何节点"})
}

func (a *App) handlePublishMihomoTemplate(w http.ResponseWriter, r *http.Request) {
	// Serialize template lifecycle mutations to prevent publish/delete/apply/rollback races.
	a.configPublishMu.Lock()
	defer a.configPublishMu.Unlock()
	var in struct {
		Note string `json:"note"`
	}
	if r.Body != nil {
		if err := decodeLimited(r, 16<<10, "16 KiB", &in); err != nil {
			writeErr(w, http.StatusBadRequest, "发布请求 JSON 无效或超过 16 KiB")
			return
		}
	}
	draft, err := a.store.GetSetting("mihomo_template_draft")
	if err != nil || strings.TrimSpace(draft) == "" {
		writeErr(w, 400, "请先保存模板草稿")
		return
	}
	if err := validateMihomoTemplate(draft); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	tx, _, err := a.store.db.BeginBusinessWrite(context.Background(), nil)
	if err != nil {
		writeErr(w, 500, "创建模板版本失败")
		return
	}
	defer tx.Rollback()
	var current int
	if err := tx.QueryRow("SELECT COALESCE(MAX(version),0) FROM mihomo_template_versions").Scan(&current); err != nil {
		writeErr(w, http.StatusInternalServerError, "读取当前模板版本失败")
		return
	}
	next := current + 1
	created := time.Now().UTC().Format(time.RFC3339)
	if _, err = tx.Exec("INSERT INTO mihomo_template_versions(version,yaml_text,sha256,note,created_at) VALUES(?,?,?,?,?)", next, draft, hashConfig(draft), strings.TrimSpace(in.Note), created); err != nil {
		writeErr(w, 500, "发布模板版本失败")
		return
	}
	if _, err = tx.Exec("INSERT INTO settings(key,value) VALUES('mihomo_template_current_version',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", fmt.Sprint(next)); err != nil {
		writeErr(w, 500, "更新当前模板版本失败")
		return
	}
	if err = tx.Commit(); err != nil {
		writeErr(w, 500, "提交模板版本失败")
		return
	}
	writeJSON(w, 200, map[string]any{"message": "模板已发布；已有节点不会自动更新", "version": next, "sha256": hashConfig(draft)})
}

// handleDeleteMihomoTemplateVersion removes only an unused historical template version.
func (a *App) handleDeleteMihomoTemplateVersion(w http.ResponseWriter, r *http.Request) {
	// Serialize template lifecycle mutations to prevent publish/delete/apply/rollback races.
	a.configPublishMu.Lock()
	defer a.configPublishMu.Unlock()
	version, err := strconv.Atoi(strings.TrimSpace(r.PathValue("version")))
	if err != nil || version < 1 {
		writeErr(w, http.StatusBadRequest, "模板版本号无效")
		return
	}

	// Load settings before opening the transaction. The PostgreSQL store may use
	// a single connection; calling Store.GetSettings while a transaction is
	// active can wait forever for that same connection.
	settings, settingsErr := a.store.GetSettings()
	if settingsErr != nil {
		writeErr(w, http.StatusInternalServerError, "读取节点授权状态失败")
		return
	}

	tx, _, err := a.store.db.BeginBusinessWrite(r.Context(), nil)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "开始删除模板版本事务失败")
		return
	}
	defer tx.Rollback()

	var currentRaw string
	if err := tx.QueryRowContext(r.Context(), "SELECT value FROM settings WHERE key='mihomo_template_current_version'").Scan(&currentRaw); err != nil {
		if err == sql.ErrNoRows {
			writeErr(w, http.StatusInternalServerError, "当前模板版本记录缺失，拒绝删除")
		} else {
			writeErr(w, http.StatusInternalServerError, "读取当前模板版本失败")
		}
		return
	}
	currentRaw = strings.TrimSpace(currentRaw)
	current, err := strconv.Atoi(currentRaw)
	if err != nil || current < 1 {
		writeErr(w, http.StatusInternalServerError, "当前模板版本记录无效，拒绝删除")
		return
	}
	if version == current {
		writeErr(w, http.StatusConflict, "不能删除当前发布版本；请先发布新版本")
		return
	}

	var exists int
	if err := tx.QueryRowContext(r.Context(), "SELECT COUNT(*) FROM mihomo_template_versions WHERE version=?", version).Scan(&exists); err != nil {
		writeErr(w, http.StatusInternalServerError, "检查模板版本失败")
		return
	}
	if exists == 0 {
		writeErr(w, http.StatusNotFound, "模板版本不存在")
		return
	}

	rows, err := tx.QueryContext(r.Context(),
		"SELECT machine_code FROM node_template_bindings WHERE source='template' AND template_version=? ORDER BY machine_code", version)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "检查节点模板绑定失败")
		return
	}
	boundNodes := make([]string, 0)
	orphanBindings := make([]string, 0)
	globalToken := strings.TrimSpace(settings["agent_token"])
	for rows.Next() {
		var machineCode string
		if err := rows.Scan(&machineCode); err != nil {
			rows.Close()
			writeErr(w, http.StatusInternalServerError, "读取节点模板绑定失败")
			return
		}
		// A binding is blocking deletion only while the machine has a valid
		// dedicated Agent credential. Deleted/revoked machines may leave legacy
		// rows behind from older versions; remove those orphan bindings safely.
		token := strings.TrimSpace(settings["agent_machine_"+machineCode])
		// Only infer a deleted/revoked machine when the server has a configured
		// global Agent token. In minimal test/legacy databases without that
		// setting, missing per-machine credentials are not enough to prove that
		// a binding is orphaned, so retain the safe blocking behavior.
		if globalToken != "" && (token == "" || token == globalToken) {
			orphanBindings = append(orphanBindings, machineCode)
			continue
		}
		boundNodes = append(boundNodes, machineCode)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		writeErr(w, http.StatusInternalServerError, "读取节点模板绑定失败")
		return
	}
	if err := rows.Close(); err != nil {
		writeErr(w, http.StatusInternalServerError, "关闭节点模板绑定游标失败")
		return
	}
	// Finish reading and close the cursor before modifying the table it queried.
	// This avoids depending on PostgreSQL behavior for writes while a read cursor on
	// the same table is still active inside the transaction.
	for _, machineCode := range orphanBindings {
		if _, err := tx.ExecContext(r.Context(),
			"DELETE FROM node_template_bindings WHERE machine_code=? AND source='template' AND template_version=?",
			machineCode, version); err != nil {
			writeErr(w, http.StatusInternalServerError, "清理已删除节点的遗留模板绑定失败")
			return
		}
	}
	if len(boundNodes) > 0 {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":       fmt.Sprintf("模板 v%d 仍被 %d 个节点绑定，不能删除", version, len(boundNodes)),
			"version":     version,
			"bound_nodes": boundNodes,
			"message":     "请先将这些节点迁移到其他模板版本或改为独立配置",
		})
		return
	}

	result, err := tx.ExecContext(r.Context(), "DELETE FROM mihomo_template_versions WHERE version=?", version)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "删除模板版本失败")
		return
	}
	affected, err := result.RowsAffected()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "确认模板版本删除结果失败")
		return
	}
	if affected == 0 {
		writeErr(w, http.StatusNotFound, "模板版本不存在")
		return
	}
	if err := tx.Commit(); err != nil {
		writeErr(w, http.StatusInternalServerError, "提交模板版本删除失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": fmt.Sprintf("模板历史版本 v%d 已删除", version), "version": version})
}

func (a *App) handleGetNodeTemplateStatus(w http.ResponseWriter, r *http.Request) {
	settings, err := a.store.GetSettings()
	if err != nil {
		writeErr(w, 500, "读取节点授权状态失败")
		return
	}
	current := 0
	if raw := strings.TrimSpace(settings["mihomo_template_current_version"]); raw != "" {
		parsed, parseErr := strconv.Atoi(raw)
		if parseErr != nil || parsed < 0 {
			writeErr(w, http.StatusInternalServerError, "当前模板版本记录无效")
			return
		}
		current = parsed
	}
	rows, err := a.store.db.Query("SELECT machine_code, template_version, config_sha256, source, updated_at FROM node_template_bindings")
	if err != nil {
		writeErr(w, 500, "读取节点模板状态失败")
		return
	}
	defer rows.Close()
	type state struct {
		MachineCode     string `json:"machine_code"`
		TemplateVersion int    `json:"template_version"`
		LatestVersion   int    `json:"latest_version"`
		ConfigSHA256    string `json:"config_sha256"`
		Source          string `json:"source"`
		Status          string `json:"status"`
		UpdatedAt       string `json:"updated_at"`
	}
	bindings := map[string]state{}
	for rows.Next() {
		var s state
		if err := rows.Scan(&s.MachineCode, &s.TemplateVersion, &s.ConfigSHA256, &s.Source, &s.UpdatedAt); err != nil {
			writeErr(w, 500, "读取节点模板状态失败")
			return
		}
		s.LatestVersion = current
		if s.Source == "independent" {
			s.Status = "independent"
		} else if s.TemplateVersion < current {
			s.Status = "outdated"
		} else {
			s.Status = "current"
		}
		bindings[s.MachineCode] = s
	}
	if err := rows.Err(); err != nil {
		writeErr(w, http.StatusInternalServerError, "读取节点模板状态失败")
		return
	}
	codes := make([]string, 0)
	for key, value := range settings {
		if strings.HasPrefix(key, "agent_machine_") && value != "" && value != settings["agent_token"] {
			codes = append(codes, strings.TrimPrefix(key, "agent_machine_"))
		}
	}
	sort.Strings(codes)
	out := make([]state, 0, len(codes))
	for _, code := range codes {
		s, ok := bindings[code]
		if !ok {
			s = state{MachineCode: code, LatestVersion: current, Source: "untracked", Status: "untracked"}
		}
		// Compare the stored configuration hash to identify manual edits after template application.
		if s.Source != "untracked" && s.Source != "independent" {
			cfg, configErr := a.store.GetNodeConfig(code)
			if configErr != nil {
				writeErr(w, http.StatusInternalServerError, "读取节点配置以检查模板偏差失败")
				return
			}
			if cfg == nil || hashConfig(cfg.YAML) != s.ConfigSHA256 {
				s.Status = "drifted"
			}
		}
		out = append(out, s)
	}
	writeJSON(w, 200, map[string]any{"current_version": current, "nodes": out})
}

func (a *App) handleApplyMihomoTemplate(w http.ResponseWriter, r *http.Request) {
	// Serialize template lifecycle mutations to prevent publish/delete/apply/rollback races.
	a.configPublishMu.Lock()
	defer a.configPublishMu.Unlock()
	var in struct {
		MachineCode string `json:"machine_code"`
		Version     int    `json:"version"`
		Confirm     bool   `json:"confirm"`
	}
	if err := decodeLimited(r, 16<<10, "16 KiB", &in); err != nil {
		writeErr(w, 400, "请求 JSON 无效")
		return
	}
	code := strings.TrimSpace(in.MachineCode)
	if code == "" || in.Version < 1 {
		writeErr(w, 400, "必须选择节点和有效模板版本")
		return
	}
	if !in.Confirm {
		writeErr(w, 400, "必须明确确认覆盖所选节点配置")
		return
	}
	settings, err := a.store.GetSettings()
	if err != nil {
		writeErr(w, 500, "读取节点授权状态失败")
		return
	}
	mt := settings["agent_machine_"+code]
	if mt == "" || mt == settings["agent_token"] {
		writeErr(w, 404, "节点未授权")
		return
	}
	tx, _, err := a.store.db.BeginBusinessWrite(context.Background(), nil)
	if err != nil {
		writeErr(w, 500, "开始应用模板事务失败")
		return
	}
	defer tx.Rollback()
	// Read the version inside the same transaction as the node write. This
	// prevents a concurrent version deletion from racing a successful apply.
	var template string
	if err := tx.QueryRow("SELECT yaml_text FROM mihomo_template_versions WHERE version=?", in.Version).Scan(&template); err != nil {
		if err == sql.ErrNoRows {
			writeErr(w, http.StatusNotFound, "模板版本不存在")
		} else {
			writeErr(w, http.StatusInternalServerError, "读取模板版本失败")
		}
		return
	}
	normalizedTemplate, normalizeErr := normalizeAgentProxyConfig(template)
	if normalizeErr != nil {
		writeErr(w, http.StatusBadRequest, "模板不能应用: "+normalizeErr.Error())
		return
	}
	template = normalizedTemplate
	if err := validateMihomoTemplate(template); err != nil {
		writeErr(w, http.StatusBadRequest, "模板不能应用: "+err.Error())
		return
	}
	var cfg map[string]any
	if err := yaml.Unmarshal([]byte(template), &cfg); err != nil {
		writeErr(w, http.StatusBadRequest, "模板 YAML 无效")
		return
	}
	if secret, ok := cfg["secret"].(string); !ok || strings.TrimSpace(secret) == "" {
		writeErr(w, http.StatusBadRequest, "应用到节点的完整配置必须包含非空 secret")
		return
	}
	if _, ok := cfg["tun"]; !ok {
		writeErr(w, http.StatusBadRequest, "应用到节点的完整配置必须包含 tun 配置块")
		return
	}
	if _, ok := cfg["dns"]; !ok {
		writeErr(w, http.StatusBadRequest, "应用到节点的完整配置必须包含 dns 配置块")
		return
	}
	var oldYAML string
	if err := tx.QueryRow("SELECT yaml_text FROM node_configs WHERE machine_code=?", code).Scan(&oldYAML); err != nil && err != sql.ErrNoRows {
		writeErr(w, http.StatusInternalServerError, "读取原节点配置失败")
		return
	}
	var oldVersion int
	var oldSource string
	if err := tx.QueryRow("SELECT template_version,source FROM node_template_bindings WHERE machine_code=?", code).Scan(&oldVersion, &oldSource); err != nil && err != sql.ErrNoRows {
		writeErr(w, http.StatusInternalServerError, "读取原节点模板版本信息失败")
		return
	}
	oldSource = normalizeTemplateHistorySource(oldSource)
	if strings.TrimSpace(oldYAML) != "" {
		if _, err = tx.Exec("INSERT INTO node_template_history(machine_code,previous_yaml,previous_template_version,previous_source,created_at) VALUES(?,?,?,?,?)", code, oldYAML, oldVersion, oldSource, time.Now().UTC().Format(time.RFC3339)); err != nil {
			writeErr(w, 500, "备份原节点配置失败")
			return
		}
		if _, err = tx.Exec("DELETE FROM node_template_history WHERE machine_code=? AND id NOT IN (SELECT id FROM node_template_history WHERE machine_code=? ORDER BY id DESC LIMIT 20)", code, code); err != nil {
			writeErr(w, 500, "清理旧节点配置备份失败")
			return
		}
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if _, err = tx.Exec("INSERT INTO node_configs(machine_code,yaml_text,updated_at) VALUES(?,?,?) ON CONFLICT(machine_code) DO UPDATE SET yaml_text=excluded.yaml_text,updated_at=excluded.updated_at", code, template, now); err != nil {
		writeErr(w, 500, "保存节点配置失败")
		return
	}
	if _, err = tx.Exec("INSERT INTO node_template_bindings(machine_code,template_version,config_sha256,source,updated_at) VALUES(?,?,?,?,?) ON CONFLICT(machine_code) DO UPDATE SET template_version=excluded.template_version,config_sha256=excluded.config_sha256,source=excluded.source,updated_at=excluded.updated_at", code, in.Version, hashConfig(template), "template", now); err != nil {
		writeErr(w, 500, "保存节点模板版本信息失败")
		return
	}
	if err = tx.Commit(); err != nil {
		writeErr(w, 500, "提交节点模板配置失败")
		return
	}
	writeJSON(w, 200, map[string]any{"message": "模板已应用到所选节点；原配置已备份，Agent 将在下一次拉取时获取配置", "machine_code": code, "template_version": in.Version})
}

// Ensure the file's JSON contract stays explicit for future API evolution.
var _ = json.Valid

func (a *App) handleRollbackNodeTemplate(w http.ResponseWriter, r *http.Request) {
	// Serialize template lifecycle mutations to prevent publish/delete/apply/rollback races.
	a.configPublishMu.Lock()
	defer a.configPublishMu.Unlock()
	var in struct {
		MachineCode string `json:"machine_code"`
		Confirm     bool   `json:"confirm"`
	}
	if err := decodeLimited(r, 16<<10, "16 KiB", &in); err != nil {
		writeErr(w, 400, "请求 JSON 无效")
		return
	}
	code := strings.TrimSpace(in.MachineCode)
	if code == "" || !in.Confirm {
		writeErr(w, 400, "必须选择节点并明确确认恢复")
		return
	}
	settings, err := a.store.GetSettings()
	if err != nil {
		writeErr(w, 500, "读取节点授权状态失败")
		return
	}
	mt := settings["agent_machine_"+code]
	if mt == "" || mt == settings["agent_token"] {
		writeErr(w, 404, "节点未授权")
		return
	}
	tx, _, err := a.store.db.BeginBusinessWrite(context.Background(), nil)
	if err != nil {
		writeErr(w, 500, "开始恢复事务失败")
		return
	}
	defer tx.Rollback()

	var historyID int64
	var previousYAML, previousSource string
	var previousVersion int
	err = tx.QueryRow("SELECT id, previous_yaml, previous_template_version, previous_source FROM node_template_history WHERE machine_code=? ORDER BY id DESC LIMIT 1", code).Scan(&historyID, &previousYAML, &previousVersion, &previousSource)
	if err != nil {
		if err == sql.ErrNoRows {
			writeErr(w, 404, "该节点没有可恢复的配置备份")
		} else {
			writeErr(w, 500, "读取节点配置备份失败")
		}
		return
	}
	previousSource = strings.ToLower(strings.TrimSpace(previousSource))
	switch previousSource {
	case "template":
		if err := validateMihomoTemplate(previousYAML); err != nil {
			writeErr(w, http.StatusConflict, "历史模板安全校验失败，拒绝恢复: "+err.Error())
			return
		}
	case "independent":
		if err := validateMihomoProxyGraph(previousYAML, false); err != nil {
			writeErr(w, http.StatusConflict, "历史独立配置代理图校验失败，拒绝恢复: "+err.Error())
			return
		}
	default:
		writeErr(w, http.StatusConflict, "历史配置来源未知，拒绝恢复")
		return
	}
	var currentYAML string
	if err := tx.QueryRow("SELECT yaml_text FROM node_configs WHERE machine_code=?", code).Scan(&currentYAML); err != nil {
		if err == sql.ErrNoRows {
			writeErr(w, 404, "节点当前配置不存在，无法安全恢复")
		} else {
			writeErr(w, 500, "读取节点当前配置失败")
		}
		return
	}
	var currentVersion int
	var currentSource string
	err = tx.QueryRow("SELECT template_version, source FROM node_template_bindings WHERE machine_code=?", code).Scan(&currentVersion, &currentSource)
	if err != nil && err != sql.ErrNoRows {
		writeErr(w, 500, "读取节点模板版本信息失败")
		return
	}
	currentSource = normalizeTemplateHistorySource(currentSource)
	now := time.Now().UTC().Format(time.RFC3339)
	if strings.TrimSpace(currentYAML) != "" {
		if _, err := tx.Exec("INSERT INTO node_template_history(machine_code,previous_yaml,previous_template_version,previous_source,created_at) VALUES(?,?,?,?,?)", code, currentYAML, currentVersion, currentSource, now); err != nil {
			writeErr(w, 500, "备份当前节点配置失败")
			return
		}
		if _, err := tx.Exec("DELETE FROM node_template_history WHERE machine_code=? AND id NOT IN (SELECT id FROM node_template_history WHERE machine_code=? ORDER BY id DESC LIMIT 20)", code, code); err != nil {
			writeErr(w, 500, "清理旧节点配置备份失败")
			return
		}
	}
	result, err := tx.Exec("UPDATE node_configs SET yaml_text=?, updated_at=? WHERE machine_code=?", previousYAML, now, code)
	if err != nil {
		writeErr(w, 500, "恢复节点配置失败")
		return
	}
	updated, err := result.RowsAffected()
	if err != nil {
		writeErr(w, 500, "确认节点配置恢复结果失败")
		return
	}
	if updated != 1 {
		writeErr(w, 409, "节点当前配置已变化，无法安全恢复")
		return
	}
	if _, err := tx.Exec("INSERT INTO node_template_bindings(machine_code,template_version,config_sha256,source,updated_at) VALUES(?,?,?,?,?) ON CONFLICT(machine_code) DO UPDATE SET template_version=excluded.template_version,config_sha256=excluded.config_sha256,source=excluded.source,updated_at=excluded.updated_at", code, previousVersion, hashConfig(previousYAML), previousSource, now); err != nil {
		writeErr(w, 500, "恢复节点模板版本信息失败")
		return
	}
	if err := tx.Commit(); err != nil {
		writeErr(w, 500, "提交节点配置恢复失败")
		return
	}
	writeJSON(w, 200, map[string]any{"message": "已恢复节点最近一次配置备份；恢复前配置也已备份，可再次恢复", "machine_code": code, "template_version": previousVersion, "history_id": historyID})
}

// handleValidateMihomoTemplate validates YAML structure first, then asks the
// installed Mihomo binary to parse the candidate without restarting the service.
// handleValidateMihomoTemplate performs controller-side structural validation only.
// The actual Mihomo parser/runtime validation is performed on the target Agent
// before that Agent applies the configuration.
func (a *App) handleValidateMihomoTemplate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		YAML string `json:"yaml"`
	}
	if err := decodeLimited(r, 2<<20, "2 MiB", &in); err != nil {
		writeErr(w, http.StatusBadRequest, "请求 JSON 无效或超过 2 MiB")
		return
	}
	if err := validateMihomoTemplate(in.YAML); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"message": "Server 静态结构校验通过；真实 Mihomo 内核校验将在目标 Agent 应用配置时执行",
		"validated_by": "server-static-validator",
		"runtime_validation": "agent-apply",
		"output": "",
	})
}
