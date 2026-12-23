package app

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
)

type agentBootstrapDNSSettings struct {
	EndpointIP    string `json:"endpoint_ip"`
	TLSServerName string `json:"tls_server_name"`
	Port          int    `json:"port"`
	Path          string `json:"path"`
}

func agentBootstrapDNSSettingsKey(machineCode string) string {
	return "agent_bootstrap_dns_" + machineCode
}

func validAgentBootstrapDNSTLSName(name string) bool {
	if name == "" || len(name) > 253 || strings.HasSuffix(name, ".") {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
				(c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

func validateAgentBootstrapDNSSettings(config agentBootstrapDNSSettings) error {
	if net.ParseIP(strings.TrimSpace(config.EndpointIP)) == nil {
		return fmt.Errorf("Bootstrap DoH endpoint_ip 必须是 IP 字面地址，不能填写域名")
	}
	config.EndpointIP = strings.TrimSpace(config.EndpointIP)
	if !validAgentBootstrapDNSTLSName(strings.TrimSpace(config.TLSServerName)) {
		return fmt.Errorf("Bootstrap DoH TLS 主机名无效")
	}
	if config.Port != 443 {
		return fmt.Errorf("Bootstrap DoH 仅允许 HTTPS/443")
	}
	if config.Path == "" || !strings.HasPrefix(config.Path, "/") ||
		strings.ContainsAny(config.Path, "?#\r\n") || len(config.Path) > 256 {
		return fmt.Errorf("Bootstrap DoH 路径无效")
	}
	return nil
}

func decodeAgentBootstrapDNSSettings(raw string) (agentBootstrapDNSSettings, error) {
	var config agentBootstrapDNSSettings
	decoder := json.NewDecoder(bytes.NewBufferString(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return config, fmt.Errorf("Bootstrap DNS 设置 JSON 无效: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return config, fmt.Errorf("Bootstrap DNS 设置包含尾随数据")
	}
	if err := validateAgentBootstrapDNSSettings(config); err != nil {
		return config, err
	}
	return config, nil
}

func agentBootstrapDNSSourceHash(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", nil
	}
	settings, err := decodeAgentBootstrapDNSSettings(raw)
	if err != nil {
		return "", err
	}
	canonical, err := json.Marshal(settings)
	if err != nil {
		return "", err
	}
	return agentConfigSourceHash(string(canonical)), nil
}

func buildAgentBootstrapDNSConfig(raw string, generation uint64) (*agentWSBootstrapDNSPayload, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	if generation == 0 {
		return nil, fmt.Errorf("Bootstrap DNS 必须绑定非零配置 generation")
	}
	settings, err := decodeAgentBootstrapDNSSettings(raw)
	if err != nil {
		return nil, err
	}
	config := &agentWSBootstrapDNSPayload{
		SchemaVersion: 1,
		Generation: generation,
		EndpointIP: strings.TrimSpace(settings.EndpointIP),
		TLSServerName: strings.TrimSpace(settings.TLSServerName),
		Port: settings.Port,
		Path: settings.Path,
	}
	canonical, err := json.Marshal(config)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(canonical)
	config.SHA256 = hex.EncodeToString(sum[:])
	return config, nil
}

func (a *App) authorizedMachineSettings(machineCode string) (map[string]string, error) {
	if !validSubscriptionMachineCode(machineCode) {
		return nil, fmt.Errorf("设备机器码无效")
	}
	settings, err := a.store.GetSettings()
	if err != nil {
		return nil, err
	}
	machineToken := strings.TrimSpace(settings["agent_machine_"+machineCode])
	if machineToken == "" || machineToken == strings.TrimSpace(settings["agent_token"]) {
		return nil, fmt.Errorf("设备不存在或未授权")
	}
	return settings, nil
}

func (a *App) handleGetAgentBootstrapDNSSettings(w http.ResponseWriter, r *http.Request) {
	code := strings.TrimSpace(r.PathValue("code"))
	settings, err := a.authorizedMachineSettings(code)
	if err != nil {
		status := http.StatusInternalServerError
		if strings.Contains(err.Error(), "机器码无效") {
			status = http.StatusBadRequest
		} else if strings.Contains(err.Error(), "不存在或未授权") {
			status = http.StatusNotFound
		}
		writeErr(w, status, err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	raw := strings.TrimSpace(settings[agentBootstrapDNSSettingsKey(code)])
	if raw == "" {
		writeJSON(w, http.StatusOK, map[string]any{"configured": false, "settings": agentBootstrapDNSSettings{
			EndpointIP: "1.1.1.1", TLSServerName: "cloudflare-dns.com", Port: 443, Path: "/dns-query",
		}})
		return
	}
	config, err := decodeAgentBootstrapDNSSettings(raw)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "已保存的 Bootstrap DNS 设置损坏: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"configured": true, "settings": config})
}

func (a *App) handleSaveAgentBootstrapDNSSettings(w http.ResponseWriter, r *http.Request) {
	code := strings.TrimSpace(r.PathValue("code"))
	if !validSubscriptionMachineCode(code) {
		writeErr(w, http.StatusBadRequest, "设备机器码无效")
		return
	}
	var config agentBootstrapDNSSettings
	if err := decodeLimited(r, 4096, "4 KiB", &config); err != nil {
		writeErr(w, http.StatusBadRequest, "Bootstrap DNS 设置请求无效")
		return
	}
	config.EndpointIP = strings.TrimSpace(config.EndpointIP)
	config.TLSServerName = strings.TrimSpace(config.TLSServerName)
	config.Path = strings.TrimSpace(config.Path)
	if err := validateAgentBootstrapDNSSettings(config); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	unlockNode := a.lockAgentWSCommand(code)
	defer unlockNode()
	_, err := a.authorizedMachineSettings(code)
	if err != nil {
		status := http.StatusInternalServerError
		if strings.Contains(err.Error(), "不存在或未授权") {
			status = http.StatusNotFound
		}
		writeErr(w, status, err.Error())
		return
	}
	encoded, err := json.Marshal(config)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "序列化 Bootstrap DNS 设置失败")
		return
	}
	updates := map[string]string{
		agentBootstrapDNSSettingsKey(code): string(encoded),
		agentConfigApplyAuthorizationKey(code): "",
	}
	if err := a.store.UpdateSettings(updates); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存 Bootstrap DNS 设置失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"message": "本设备 Bootstrap DNS 已保存；请在 Mihomo 配置页点击“校验并应用配置”后才会下发。",
	})
}
