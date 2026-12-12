package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

func mihomoBinaryPath() string {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("S5M_ROUTEROS")), "1") {
		return filepath.Join(mihomoHome(), "bin", "mihomo")
	}
	return "/usr/local/bin/mihomo"
}

func mihomoConfigPath() string {
	return mihomoHome() + "/config.yaml"
}

// 独立的重载函数，防止变量冲突

// preserveMihomoSecret keeps the local external-controller credential stable.
// Mihomo may continue authenticating with its startup secret after a config reload,
// so accepting a controller-provided replacement can lock the Agent out of its API.
func preserveMihomoSecret(current, incoming map[string]interface{}) error {
	secret, ok := current["secret"].(string)
	secret = strings.TrimSpace(secret)
	if !ok || secret == "" {
		return fmt.Errorf("本地 Mihomo 配置缺少有效 secret，拒绝热更新以避免 API 鉴权失联")
	}
	incoming["secret"] = secret
	return nil
}

// safeMihomoValidationDiagnostic keeps useful error context without exposing local paths or secrets.
func safeMihomoValidationDiagnostic(output []byte) string {
	message := strings.TrimSpace(string(output))
	if message == "" {
		return "Mihomo 未提供详细错误输出"
	}
	lines := strings.Split(message, "\n")
	if len(lines) > 6 {
		lines = lines[len(lines)-6:]
	}
	message = strings.Join(lines, " | ")
	message = regexp.MustCompile(`(?i)(["']?(?:secret|token|password|api[_-]?key)["']?\s*[:=]\s*)("[^"\\]*(?:\\.[^"\\]*)*"|'[^'\\]*(?:\\.[^'\\]*)*'|[^"'[:space:],;}{]+)`).ReplaceAllString(message, "$1\"[已隐藏]\"")
	message = regexp.MustCompile(`(?i)(authorization\s*[:=]\s*bearer\s+)[A-Za-z0-9._~+/=-]+`).ReplaceAllString(message, "$1[已隐藏]")
	message = regexp.MustCompile(`([A-Za-z]:)?[/\\][^[:space:]\"']+`).ReplaceAllString(message, "[路径已隐藏]")
	message = strings.Join(strings.Fields(message), " ")
	if len(message) > 700 {
		message = message[:700] + "…"
	}
	return message
}

// mergeConfig applies the complete controller-generated Mihomo YAML.
// The previous config is kept until Mihomo successfully reloads.
func validateMihomoConfigYAML(data []byte) (map[string]interface{}, error) {
	if len(data) == 0 || len(data) > 2*1024*1024 {
		return nil, fmt.Errorf("主控端配置为空或超过 2 MiB")
	}
	var cfg map[string]interface{}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("主控端 Mihomo YAML 无效: %w", err)
	}
	if len(cfg) == 0 {
		return nil, fmt.Errorf("主控端 Mihomo 配置为空")
	}
	secret, ok := cfg["secret"].(string)
	if !ok || strings.TrimSpace(secret) == "" {
		return nil, fmt.Errorf("主控端配置缺少有效的 Mihomo secret，拒绝覆盖本地配置")
	}
	if _, ok := cfg["tun"].(map[string]interface{}); !ok {
		return nil, fmt.Errorf("主控端配置缺少有效的 tun 配置块")
	}
	if _, ok := cfg["dns"].(map[string]interface{}); !ok {
		return nil, fmt.Errorf("主控端配置缺少有效的 dns 配置块")
	}
	return cfg, nil
}

// controllerConfigPath stores the exact controller YAML separately from the
// Agent runtime config, which may contain dynamically resolved TUN exclusions.
func controllerConfigPath() string {
	return filepath.Join(mihomoHome(), "controller-config.yaml")
}

func configHashSource() ([]byte, error) {
	if data, err := os.ReadFile(controllerConfigPath()); err == nil && len(data) > 0 {
		return data, nil
	}
	return os.ReadFile(mihomoConfigPath())
}

// controllerConfigHash follows the WebSocket contract: hash exact payload bytes.
// Do not trim whitespace or re-serialize YAML before hashing.
// controllerConfigNeedsApply reports whether the exact controller payload has
// been committed as the last successfully reloaded configuration. A mismatch
// requires a reload even when config.yaml already contains identical YAML:
// the Agent may have restarted after the file rename but before Mihomo reload.
func controllerConfigNeedsApply(config []byte) bool {
	current, err := os.ReadFile(controllerConfigPath())
	return err != nil || len(current) == 0 || string(current) != string(config)
}

func controllerConfigHash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// atomicWriteFile writes a complete file beside its destination, fsyncs it,
// atomically renames it into place, then fsyncs the containing directory.
func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".s5m-atomic-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func writeControllerConfig(data []byte) error {
	return atomicWriteFile(controllerConfigPath(), data, 0600)
}

func mergeConfig(agentYml []byte) (bool, error) {
	return mergeConfigWithCentralURL(agentYml, "")
}

func mergeConfigWithCentralURL(agentYml []byte, centralURL string) (bool, error) {
	mihomoConfigApplyMu.Lock()
	defer mihomoConfigApplyMu.Unlock()
	return mergeConfigWithCentralURLLocked(agentYml, centralURL)
}

// mergeConfigWithCentralURLLocked applies the controller configuration while
// the caller holds mihomoConfigApplyMu. The public wrapper above preserves the
// original serialization contract; coordinated transactions acquire both
// configuration locks first and call this lock-held variant directly.
func mergeConfigWithCentralURLLocked(agentYml []byte, centralURL string) (bool, error) {
	mainPath := mihomoConfigPath()
	previousPath := mainPath + ".previous"
	nextCfg, err := validateMihomoConfigYAML(agentYml)
	if err != nil {
		return false, err
	}
	oldData, err := os.ReadFile(mainPath)
	if err != nil {
		return false, fmt.Errorf("读取本地 Mihomo 配置失败")
	}
	var oldCfg map[string]interface{}
	if err := yaml.Unmarshal(oldData, &oldCfg); err != nil {
		return false, fmt.Errorf("本地 Mihomo YAML 无效: %w", err)
	}

	// Mihomo's external-controller authentication is established at core startup.
	// A normal /configs reload must not rotate the API secret behind the Agent's
	// back: keep the currently configured secret stable across controller updates.
	if err := preserveMihomoSecret(oldCfg, nextCfg); err != nil {
		return false, err
	}
	var managedCentralCIDRs []string
	if strings.TrimSpace(centralURL) != "" {
		var routeErr error
		managedCentralCIDRs, _, routeErr = setCentralRouteExclusions(nextCfg, centralURL)
		if routeErr != nil {
			return false, fmt.Errorf("更新主控直连路由排除地址失败，拒绝应用配置: %w", routeErr)
		}
	}

	oldNorm, err := yaml.Marshal(oldCfg)
	if err != nil {
		return false, err
	}
	newNorm, err := yaml.Marshal(nextCfg)
	if err != nil {
		return false, err
	}
	if string(oldNorm) == string(newNorm) {
		// A matching runtime YAML may still need a reload after an interrupted
		// apply. In that case create a fresh rollback point before returning
		// changed=true; never let the caller restore a stale .previous file.
		needsApply := controllerConfigNeedsApply(agentYml)
		if needsApply {
			if err := atomicWriteFile(previousPath, oldData, 0600); err != nil {
				return false, fmt.Errorf("备份待重载的 Mihomo 配置失败: %w", err)
			}
		}
		if strings.TrimSpace(centralURL) != "" && len(managedCentralCIDRs) > 0 {
			if err := writeManagedRouteCIDRs(managedCentralCIDRs); err != nil {
				return false, fmt.Errorf("保存动态主控地址记录失败: %w", err)
			}
		}
		// The controller hash is committed only after Mihomo reload succeeds.
		return needsApply, nil
	}
	if err := atomicWriteFile(previousPath, oldData, 0600); err != nil {
		return false, fmt.Errorf("备份旧 Mihomo 配置失败")
	}
	tmpPath := mainPath + ".tmp"
	// Write the normalized configuration so the preserved local secret is
	// actually persisted; writing agentYml here would undo the protection above.
	if err := atomicWriteFile(tmpPath, newNorm, 0600); err != nil {
		return false, err
	}
	validationOutput, validationErr := exec.Command(mihomoBinaryPath(), "-t", "-d", mihomoHome(), "-f", tmpPath).CombinedOutput()
	if validationErr != nil {
		// Do not retry with GeoIP filtering disabled: that would validate a
		// different policy from the one being committed and can hide a broken
		// MMDB bootstrap path. GeoIP initialization failures remain explicit
		// validation failures until the independent, integrity-checked MMDB
		// bootstrap is available.
		_ = os.Remove(tmpPath)
		return false, fmt.Errorf("新配置未通过 Mihomo 校验：%s", safeMihomoValidationDiagnostic(validationOutput))
	}
	if err := atomicWriteFile(mainPath, newNorm, 0600); err != nil {
		_ = os.Remove(tmpPath)
		return false, err
	}
	_ = os.Remove(tmpPath)
	if strings.TrimSpace(centralURL) != "" {
		if len(managedCentralCIDRs) > 0 {
			if err := writeManagedRouteCIDRs(managedCentralCIDRs); err != nil {
				if rollbackErr := rollbackConfigAfterReloadFailure(); rollbackErr != nil {
					return false, fmt.Errorf("保存动态主控地址记录失败: %v；恢复旧运行配置失败: %w", err, rollbackErr)
				}
				return false, fmt.Errorf("保存动态主控地址记录失败，已恢复旧运行配置: %w", err)
			}
		}
		// The controller hash is committed only after Mihomo reload succeeds.
		// Keeping the old hash on reload failure makes the Agent retry the desired YAML.
	}
	return true, nil
}

// persistControllerConfigAfterReload keeps the desired-config hash aligned with
// the runtime config: never commit the controller hash before reload succeeds.
func persistControllerConfigAfterReload(config []byte, reload func() error, persist func([]byte) error) error {
	if err := reload(); err != nil {
		return err
	}
	return persist(config)
}

func rollbackConfigFromPaths(mainPath string) error {
	oldData, err := os.ReadFile(mainPath + ".previous")
	if err != nil {
		return fmt.Errorf("读取旧配置备份失败: %w", err)
	}
	if len(oldData) == 0 {
		return fmt.Errorf("旧配置备份为空，拒绝覆盖当前配置")
	}
	return atomicWriteFile(mainPath, oldData, 0600)
}

func rollbackConfigAfterReloadFailure() error {
	return rollbackConfigAtPath(mihomoConfigPath(), reloadMihomo)
}

// rollbackConfigAtPath keeps rollback behavior testable without a live Mihomo API.
func rollbackConfigAtPath(configPath string, reload func() error) error {
	return rollbackAndVerifyConfig(configPath, reload, func([]byte) error { return nil })
}

// rollbackAndVerifyConfig restores the previous file, reloads Mihomo and verifies it.
func rollbackAndVerifyConfig(mainPath string, reload func() error, verify func([]byte) error) error {
	if err := rollbackConfigFromPaths(mainPath); err != nil {
		return fmt.Errorf("旧配置文件恢复失败: %w", err)
	}
	oldData, err := os.ReadFile(mainPath)
	if err != nil {
		return fmt.Errorf("旧配置文件已恢复但读取失败: %w", err)
	}
	if reload == nil {
		return fmt.Errorf("旧配置文件已恢复但未提供 Mihomo 重载函数")
	}
	if err := reload(); err != nil {
		return fmt.Errorf("旧配置文件已恢复但 Mihomo 重载失败: %w", err)
	}
	if verify == nil {
		return fmt.Errorf("旧配置文件已恢复且已重载，但未提供运行规则验证函数")
	}
	if err := verify(oldData); err != nil {
		return fmt.Errorf("旧配置文件已恢复且已重载，但运行规则验证失败: %w", err)
	}
	return nil
}
