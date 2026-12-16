package app

import (
	"net/http"
	"regexp"
	"strings"
	"unicode"
)

var agentNoteMachineCodePattern = regexp.MustCompile("^[A-Za-z0-9_-]{1,64}$")

func (a *App) handleUpdateAgentNote(w http.ResponseWriter, r *http.Request) {
	code := strings.TrimSpace(r.PathValue("code"))
	if !agentNoteMachineCodePattern.MatchString(code) {
		writeErr(w, http.StatusBadRequest, "机器码格式错误")
		return
	}
	var in struct {
		Note string `json:"note"`
	}
	if err := decodeLimited(r, 8<<10, "8 KiB", &in); err != nil {
		writeErr(w, decodeErrorStatus(err), "备注参数错误")
		return
	}
	note := strings.TrimSpace(in.Note)
	runes := []rune(note)
	if len(runes) > 80 {
		writeErr(w, http.StatusBadRequest, "设备备注名最多 80 个字符")
		return
	}
	for _, r := range runes {
		if unicode.IsControl(r) {
			writeErr(w, http.StatusBadRequest, "设备备注名不能包含控制字符")
			return
		}
	}
	settings, err := a.store.GetSettings()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取设备授权失败")
		return
	}
	token := strings.TrimSpace(settings["agent_machine_"+code])
	if token == "" || token == strings.TrimSpace(settings["agent_token"]) {
		writeErr(w, http.StatusNotFound, "目标节点设备未授权")
		return
	}
	if err := a.store.UpdateSettings(map[string]string{"agent_note_" + code: note}); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存设备备注名失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"machine_code": code, "note": note, "message": "设备备注名已保存"})
}
