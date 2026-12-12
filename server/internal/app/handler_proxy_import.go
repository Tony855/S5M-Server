package app

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)



// normalizeProxyType handles the socks5h URI alias without broadening the
// accepted protocol set of the proxy CRUD API. Mihomo's SOCKS5 outbound sends
// the original destination hostname in the SOCKS5 request whenever hostname
// metadata is available, so proxy-side DNS resolution needs no custom YAML key.






func (a *App) handleImportProxies(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Content string `json:"content"`
		MachineCode string `json:"machine_code"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := decode(r, &in); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeErr(w, http.StatusRequestEntityTooLarge, "代理导入请求超过 1 MiB 限制")
		} else {
			writeErr(w, http.StatusBadRequest, "参数错误")
		}
		return
	}
	in.MachineCode = strings.TrimSpace(in.MachineCode)
	if in.MachineCode != "" {
		if in.MachineCode == "__GLOBAL__" || len(in.MachineCode) > 64 || !regexp.MustCompile("^[A-Za-z0-9_-]+$").MatchString(in.MachineCode) {
			writeErr(w, http.StatusBadRequest, "导入关联的节点实例无效")
			return
		}
		settings, err := a.store.GetSettings()
		if err != nil { writeErr(w, http.StatusInternalServerError, "读取实例授权失败"); return }
		if strings.TrimSpace(settings["agent_machine_"+in.MachineCode]) == "" {
			writeErr(w, http.StatusBadRequest, "所选实例尚未授权，不能关联导入代理")
			return
		}
	}
	successCount := 0
	proxies, failReasons := parseProxyImportContent(in.Content)
	for _, p := range proxies { p.MachineCode = in.MachineCode }
	existing, err := a.store.ListProxies()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取现有代理列表失败，未执行导入")
		return
	}
	proxies, skippedCount := filterDuplicateProxyImports(existing, proxies)
	for _, p := range proxies {
		if err := a.store.CreateProxy(p); err != nil {
			p.Name = p.Name + "-" + strconv.FormatInt(time.Now().UnixNano(), 36)
			if err := a.store.CreateProxy(p); err != nil {
				failReasons = append(failReasons, fmt.Sprintf("节点 %q 存入失败", p.Name))
				continue
			}
		}
		successCount++
	}
	msg := "导入完成"
	if skippedCount > 0 {
		msg = fmt.Sprintf("已跳过 %d 条已存在的相同节点", skippedCount)
	}
	if len(failReasons) > 0 {
		msg = strings.Join(failReasons, "; ")
	}
	syncFailed := false
	if successCount > 0 {
		if err := a.syncAuthorizedNodeConfigs(); err != nil {
			syncFailed = true
			msg = strings.TrimSpace(msg + "; 已导入 " + strconv.Itoa(successCount) + " 条，但节点配置同步失败: " + err.Error())
		}
	}
	writeJSON(w, 200, map[string]any{
		"success":     successCount,
		"fail":        len(failReasons),
		"skipped":     skippedCount,
		"sync_failed": syncFailed,
		"message":     msg,
	})
}
