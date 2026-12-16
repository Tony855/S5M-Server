package main

import (
	cryptorand "crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Machine identity persistence and local identity endpoints.
func normalizeMachineID(data []byte) string {
	id := strings.ToLower(strings.TrimSpace(string(data)))
	if len(id) < 11 || len(id) > 32 {
		return ""
	}
	for _, ch := range id {
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
			return ""
		}
	}
	if strings.Trim(id, "0") == "" {
		return ""
	}
	return id
}

func machineIDPath() string {
	return filepath.Join(mihomoHome(), "machine-id")
}

func validStoredFallbackMachineID(data []byte) string {
	id := strings.ToLower(strings.TrimSpace(string(data)))
	if len(id) != 16 && len(id) != 32 {
		return ""
	}
	for _, ch := range id {
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
			return ""
		}
	}
	if strings.Trim(id, "0") == "" {
		return ""
	}
	return id
}

func readSystemMachineID(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	id := normalizeMachineID(data)
	if id == "" {
		return "", fmt.Errorf("系统机器标识文件为空或格式无效")
	}
	if len(id) > 16 { id = id[:16] }
	return id, nil
}

var machineIDPersistenceMu sync.Mutex

// loadOrCreateMachineID creates a per-install random machine code and persists
// it under /data. It deliberately avoids cloned /etc/machine-id values, which
// can cause two cloned hosts to register as the same device. Storage errors are never ignored.
func loadOrCreateMachineID(systemPath, storagePath string) (string, error) {
	// Startup registration, the machine-id endpoint, and the public bind
	// handler can race. Serialize fallback creation so every caller observes
	// the same persisted identity rather than returning competing random IDs.
	machineIDPersistenceMu.Lock()
	defer machineIDPersistenceMu.Unlock()

	_ = systemPath // System machine IDs may be cloned with VM/container images; use a per-install random identity instead.
	if err := os.MkdirAll(filepath.Dir(storagePath), 0700); err != nil {
		return "", fmt.Errorf("创建机器标识持久化目录失败")
	}
	if data, err := readTransactionFileNoFollow(storagePath, 128); err == nil {
		if id := validStoredFallbackMachineID(data); id != "" {
			// Also complete a directory sync after a prior startup may have
			// observed the file following an interrupted durability commit.
			if err := syncDirectoryForFile(storagePath); err != nil {
				return "", fmt.Errorf("同步备用机器标识目录失败: %w", err)
			}
			return id[:16], nil
		}
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("读取备用机器标识失败: %w", err)
	}
	randomID := make([]byte, 8)
	if _, err := cryptorand.Read(randomID); err != nil {
		return "", fmt.Errorf("生成备用机器标识失败: %w", err)
	}
	fullID := hex.EncodeToString(randomID)
	tmp, err := os.CreateTemp(filepath.Dir(storagePath), ".machine-id-*")
	if err != nil {
		return "", fmt.Errorf("创建机器标识临时文件失败")
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("设置机器标识文件权限失败")
	}
	if _, err := tmp.WriteString(fullID + "\n"); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("写入备用机器标识失败: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("同步备用机器标识失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("关闭机器标识临时文件失败: %w", err)
	}
	if err := os.Rename(tmpPath, storagePath); err != nil {
		if data, readErr := readTransactionFileNoFollow(storagePath, 128); readErr == nil {
			if id := validStoredFallbackMachineID(data); id != "" {
				if syncErr := syncDirectoryForFile(storagePath); syncErr == nil {
					return id[:16], nil
				}
			}
		}
		return "", fmt.Errorf("持久化备用机器标识失败: %w", err)
	}
	if err := syncDirectoryForFile(storagePath); err != nil {
		return "", fmt.Errorf("同步备用机器标识目录失败: %w", err)
	}
	return fullID[:16], nil
}

func configuredAgentMachineID(path string) string {
	data, err := readTransactionFileNoFollow(path, 16<<10)
	if err != nil {
		return ""
	}
	var cfg struct {
		Token string `json:"token"`
	}
	if json.Unmarshal(data, &cfg) != nil {
		return ""
	}
	parts := strings.Split(cfg.Token, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Subject string `json:"sub"`
		Role string `json:"role"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims.Role != "agent" {
		return ""
	}
	code := strings.TrimSpace(claims.Subject)
	if len(code) < 1 || len(code) > 64 {
		return ""
	}
	for _, ch := range code {
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-') {
			return ""
		}
	}
	return code
}

func getMachineID() (string, error) {
	// Preserve the machine code already bound to the controller across upgrades.
	if code := configuredAgentMachineID(filepath.Join(mihomoHome(), "agent.json")); code != "" {
		return code, nil
	}
	// New/unbound installs receive an independent random identity persisted in /data.
	return loadOrCreateMachineID("", machineIDPath())
}

func agentHostname() (string, error) {
	// Docker containers normally have their own hostname (often the container ID).
	// Deployments should pass the host OS hostname via S5M_HOSTNAME.
	if hostname := strings.TrimSpace(os.Getenv("S5M_HOSTNAME")); hostname != "" {
		return hostname, nil
	}
	hostname, err := os.Hostname()
	if err != nil {
		return "", err
	}
	hostname = strings.TrimSpace(hostname)
	if hostname == "" {
		return "", fmt.Errorf("hostname is empty")
	}
	return hostname, nil
}

func hostnameHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "仅允许 GET", http.StatusMethodNotAllowed)
		return
	}
	hostname, err := agentHostname()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err != nil {
		http.Error(w, "无法读取主机名", http.StatusInternalServerError)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]string{"hostname": hostname})
}

func machineIDHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "仅允许 GET", http.StatusMethodNotAllowed)
		return
	}
	id, err := getMachineID()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error": "无法生成或读取机器标识: " + err.Error(),
		})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]string{"machine_id": id})
}
