package app

import (
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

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

func (a *App) handleListInstances(w http.ResponseWriter, r *http.Request) {
	list, err := a.store.ListInstances()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取实例列表失败")
		return
	}
	writeJSON(w, http.StatusOK, list)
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
