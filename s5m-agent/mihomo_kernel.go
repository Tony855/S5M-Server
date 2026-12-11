package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"
)
func validateKernelUpdateCommand(cmd agentCommand) error {
	if !mihomoVersionPattern.MatchString(strings.TrimSpace(cmd.Version)) {
		return fmt.Errorf("更新命令版本号无效")
	}
	if !sha256Pattern.MatchString(strings.TrimSpace(cmd.SHA256)) {
		return fmt.Errorf("更新命令 SHA-256 必须为 64 位十六进制")
	}
	return nil
}

// isRetryableMihomoDownloadError identifies transient transport failures.
func isRetryableMihomoDownloadError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.EPIPE) {
		return true
	}
	var networkErr net.Error
	return errors.As(err, &networkErr) && (networkErr.Timeout() || networkErr.Temporary())
}

func retryableMihomoHTTPStatus(status int) bool {
	return status == http.StatusRequestTimeout || status == http.StatusTooManyRequests ||
		status >= 500 && status <= 599
}

func mihomoRetryAfter(header string, now time.Time) time.Duration {
	header = strings.TrimSpace(header)
	if seconds, err := strconv.Atoi(header); err == nil && seconds > 0 {
		if seconds > 10 {
			return 10 * time.Second
		}
		return time.Duration(seconds) * time.Second
	}
	if when, err := http.ParseTime(header); err == nil {
		delay := when.Sub(now)
		if delay > 10*time.Second {
			return 10 * time.Second
		}
		if delay > 0 {
			return delay
		}
	}
	return 0
}

// downloadMihomoAsset retries the complete request+body read. A partial body is
// discarded and fetched again; callers only receive bytes from a complete read.
// Integrity verification remains a separate mandatory step before installation.
func mihomoReleaseRedirectPolicy(request *http.Request, via []*http.Request) error {
	if request == nil || request.URL == nil || len(via) >= 5 {
		return fmt.Errorf("Mihomo 下载重定向无效或超过限制")
	}
	host := strings.ToLower(request.URL.Hostname())
	allowedHost := host == "github.com" ||
		host == "release-assets.githubusercontent.com" ||
		host == "objects.githubusercontent.com"
	if request.URL.Scheme != "https" || !allowedHost ||
		request.URL.User != nil || (request.URL.Port() != "" && request.URL.Port() != "443") ||
		request.URL.Fragment != "" {
		return fmt.Errorf("Mihomo 下载重定向超出 HTTPS GitHub 资产主机白名单")
	}
	return nil
}

func downloadMihomoAsset(client *http.Client, request *http.Request, attempts int, wait func(time.Duration)) ([]byte, error) {
	if client == nil || request == nil || attempts < 1 {
		return nil, fmt.Errorf("Mihomo 下载参数无效")
	}
	if wait == nil {
		wait = time.Sleep
	}
	var lastErr error
	for attempt := 1; attempt <= attempts; attempt++ {
		req := request.Clone(request.Context())
		response, err := client.Do(req)
		retry := false
		retryAfter := time.Duration(0)
		if err != nil {
			lastErr = err
			retry = isRetryableMihomoDownloadError(err)
		} else {
			if response.StatusCode != http.StatusOK {
				lastErr = fmt.Errorf("官方 Mihomo 下载返回 HTTP %d", response.StatusCode)
				retry = retryableMihomoHTTPStatus(response.StatusCode)
				retryAfter = mihomoRetryAfter(response.Header.Get("Retry-After"), time.Now())
				_ = response.Body.Close()
			} else {
				data, readErr := io.ReadAll(io.LimitReader(response.Body, 200<<20))
				closeErr := response.Body.Close()
				if readErr == nil && closeErr == nil {
					if len(data) == 0 || len(data) >= 200<<20 {
						return nil, fmt.Errorf("下载文件为空或超过 200 MiB 限制")
					}
					return data, nil
				}
				lastErr = readErr
				if lastErr == nil {
					lastErr = closeErr
				}
				retry = isRetryableMihomoDownloadError(lastErr)
			}
		}
		if !retry || attempt == attempts {
			break
		}
		delay := 8 * time.Second
		if attempt <= 4 {
			delay = time.Duration(1<<(attempt-1)) * time.Second
		}
		if retryAfter > delay {
			delay = retryAfter
		}
		fmt.Printf("mihomo_update: download retry attempt=%d/%d delay=%s error=%q\n",
			attempt+1, attempts, delay, safeMihomoValidationDiagnostic([]byte(lastErr.Error())))
		wait(delay)
	}
	return nil, fmt.Errorf("下载官方 Mihomo 内核失败（已尝试 %d 次）: %w", attempts, lastErr)
}

func updateMihomoKernel(cmd agentCommand) (result string, retErr error) {
	started := time.Now()
	stage := "start"
	defer func() {
		if retErr != nil {
			fmt.Printf("mihomo_update: failed command_id=%q stage=%q duration_ms=%d error=%q\n", cmd.ID, stage, time.Since(started).Milliseconds(), safeMihomoValidationDiagnostic([]byte(retErr.Error())))
		}
	}()
	fmt.Printf("mihomo_update: started command_id=%q target_version=%q arch=%q\n", cmd.ID, cmd.Version, runtime.GOARCH)
	stage = "validate"
	if err := validateKernelUpdateCommand(cmd); err != nil {
		fmt.Printf("mihomo_update: rejected command_id=%q stage=validate error=%q\n", cmd.ID, safeMihomoValidationDiagnostic([]byte(err.Error())))
		return "", err
	}
	cmd.Version = strings.TrimSpace(cmd.Version)
	cmd.SHA256 = strings.TrimSpace(cmd.SHA256)

	binaryPath := mihomoBinaryPath()
	backupPath := binaryPath + ".previous"
	configPath := mihomoConfigPath()

	// A replaced binary does not prove the running Mihomo process has restarted.
	// After an Agent crash between rename and restart/health-check, reconcile the
	// runtime version before acknowledging the retried command.
	stage = "check-current-version"
	fmt.Printf("mihomo_update: checking current version command_id=%q\n", cmd.ID)
	if output, err := exec.Command(binaryPath, "-v").CombinedOutput(); err == nil {
		versionPattern := regexp.MustCompile(`\bv` + regexp.QuoteMeta(strings.TrimPrefix(cmd.Version, "v")) + `\b`)
		if versionPattern.Match(output) {
			configData, readErr := os.ReadFile(configPath)
			if readErr != nil {
				return "", fmt.Errorf("读取 Mihomo 配置以恢复升级状态失败: %w", readErr)
			}
			var config map[string]any
			if parseErr := yaml.Unmarshal(configData, &config); parseErr != nil {
				return "", fmt.Errorf("解析 Mihomo 配置以恢复升级状态失败: %w", parseErr)
			}
			secret, _ := config["secret"].(string)
			if strings.TrimSpace(secret) == "" {
				return "", fmt.Errorf("当前配置没有 Mihomo API secret，拒绝确认升级成功")
			}
			stage = "recover-runtime-version"
			expectedVersion := strings.TrimPrefix(cmd.Version, "v")
			recoveryErr := ensureMihomoRuntimeVersion(
				func() error { return waitForMihomoVersion(secret, expectedVersion, 0) },
				func() error { return restartMihomo(secret) },
				func() error { return waitForMihomoVersion(secret, expectedVersion, 30*time.Second) },
				func() error {
					if _, statErr := os.Stat(backupPath); statErr != nil {
						if os.IsNotExist(statErr) {
							return fmt.Errorf("没有可用的旧内核备份，无法自动回滚")
						}
					return statErr
					}
					return restoreMihomoKernel(binaryPath, backupPath, secret)
				},
			)
			if recoveryErr != nil {
				return "", fmt.Errorf("磁盘内核已是目标版本，但运行态恢复/验证失败: %w", recoveryErr)
			}
			if err := os.Remove(backupPath); err != nil && !os.IsNotExist(err) {
				return "", fmt.Errorf("运行态已确认目标版本，但清理旧内核备份失败")
			}
			if err := syncDirectoryForFile(binaryPath); err != nil {
				return "", fmt.Errorf("运行态已确认目标版本，但同步备份清理失败: %w", err)
			}
			fmt.Printf("mihomo_update: recovered command_id=%q reason=runtime-version-verified duration_ms=%d\n", cmd.ID, time.Since(started).Milliseconds())
			return "Mihomo 磁盘和运行态均已确认目标版本 " + cmd.Version + "，升级重试已恢复", nil
		}
	}
	asset := ""
	switch runtime.GOARCH {
	case "amd64":
		asset = "mihomo-linux-amd64-compatible-" + cmd.Version + ".gz"
	case "arm64":
		asset = "mihomo-linux-arm64-" + cmd.Version + ".gz"
	default:
		return "", fmt.Errorf("当前架构 %s 暂不支持自动更新", runtime.GOARCH)
	}
	url := "https://github.com/MetaCubeX/mihomo/releases/download/" + cmd.Version + "/" + asset
	stage = "download"
	fmt.Printf("mihomo_update: downloading command_id=%q asset=%q\n", cmd.ID, asset)
	request, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	client := newAgentHTTPClient(3 * time.Minute)
	client.CheckRedirect = mihomoReleaseRedirectPolicy
	stage = "download"
	compressed, err := downloadMihomoAsset(client, request, 4, time.Sleep)
	if err != nil {
		return "", err
	}
	fmt.Printf("mihomo_update: download complete command_id=%q bytes=%d\n", cmd.ID, len(compressed))
	stage = "verify-sha256"
	sum := sha256.Sum256(compressed)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), cmd.SHA256) {
		fmt.Printf("mihomo_update: failed command_id=%q stage=sha256 error=mismatch\n", cmd.ID)
		return "", fmt.Errorf("Mihomo 下载文件 SHA-256 不匹配，已拒绝安装")
	}
	fmt.Printf("mihomo_update: checksum verified command_id=%q bytes=%d\n", cmd.ID, len(compressed))
	stage = "decompress"
	gz, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return "", fmt.Errorf("Mihomo 压缩包损坏: %w", err)
	}
	defer gz.Close()
	newBinary, err := os.CreateTemp(filepath.Dir(mihomoBinaryPath()), ".mihomo-update-*")
	if err != nil {
		return "", fmt.Errorf("创建内核临时文件失败")
	}
	newPath := newBinary.Name()
	defer os.Remove(newPath)
	written, copyErr := io.Copy(newBinary, io.LimitReader(gz, 256<<20))
	if copyErr != nil {
		_ = newBinary.Close()
		return "", copyErr
	}
	if written == 0 || written >= 256<<20 {
		_ = newBinary.Close()
		return "", fmt.Errorf("解压后的内核为空或超过 256 MiB 限制")
	}
	if err := newBinary.Chmod(0755); err != nil {
		_ = newBinary.Close()
		return "", err
	}
	if err := newBinary.Sync(); err != nil {
		_ = newBinary.Close()
		return "", fmt.Errorf("同步新 Mihomo 内核失败: %w", err)
	}
	if err := newBinary.Close(); err != nil {
		return "", err
	}
	stage = "binary-self-test"
	if _, err := exec.Command(newPath, "-v").CombinedOutput(); err != nil {
		return "", fmt.Errorf("新内核自检失败（已隐藏底层路径详情）")
	}
	stage = "config-validation"
	if _, err := exec.Command(newPath, "-t", "-d", mihomoHome(), "-f", configPath).CombinedOutput(); err != nil {
		fmt.Printf("mihomo_update: failed command_id=%q stage=config-validation error=%q\n", cmd.ID, safeMihomoValidationDiagnostic([]byte(err.Error())))
		return "", fmt.Errorf("新内核未通过当前配置校验（已隐藏底层路径详情）")
	}
	fmt.Printf("mihomo_update: config validated command_id=%q\n", cmd.ID)
	configData, err := os.ReadFile(configPath)
	if err != nil {
		return "", err
	}
	var config map[string]any
	if err := yaml.Unmarshal(configData, &config); err != nil {
		return "", err
	}
	secret, _ := config["secret"].(string)
	if strings.TrimSpace(secret) == "" {
		return "", fmt.Errorf("当前配置没有 Mihomo API secret")
	}
	stage = "install-binary"
	if err := installMihomoKernelFiles(newPath, binaryPath, backupPath); err != nil {
		return "", fmt.Errorf("安装新 Mihomo 内核失败: %w", err)
	}
	stage = "restart-health-check-rollback"
	fmt.Printf("mihomo_update: binary installed command_id=%q stage=restart-and-health-check target_version=%q\n", cmd.ID, cmd.Version)
	expectedVersion := strings.TrimPrefix(cmd.Version, "v")
	upgradeErr := verifyKernelUpgrade(
		func() error { return restartMihomo(secret) },
		func() error { return waitForMihomoVersion(secret, expectedVersion, 30*time.Second) },
		func() error { return restoreMihomoKernel(binaryPath, backupPath, secret) },
	)
	if upgradeErr != nil {
		fmt.Printf("mihomo_update: failed command_id=%q stage=restart-health-rollback duration_ms=%d error=%q\n", cmd.ID, time.Since(started).Milliseconds(), safeMihomoValidationDiagnostic([]byte(upgradeErr.Error())))
		return "", upgradeErr
	}
	fmt.Printf("mihomo_update: health check passed command_id=%q version=%q\n", cmd.ID, cmd.Version)
	stage = "remove-backup"
	if err := os.Remove(backupPath); err != nil && !os.IsNotExist(err) {
		return "", fmt.Errorf("新内核已通过健康检查，但删除旧内核备份失败")
	}
	if err := syncDirectoryForFile(binaryPath); err != nil {
		return "", fmt.Errorf("新内核已通过健康检查，但同步备份清理操作失败: %w", err)
	}
	fmt.Printf("mihomo_update: completed command_id=%q version=%q duration_ms=%d\n", cmd.ID, cmd.Version, time.Since(started).Milliseconds())
	return "Mihomo 内核已更新到 " + cmd.Version, nil
}

// verifyKernelUpgrade treats the running version as authoritative when a
// restart request fails because the controller connection may close on exec.
func verifyKernelUpgrade(restart, healthCheck, rollback func() error) error {
	restartErr := restart()
	if healthErr := healthCheck(); healthErr != nil {
		rollbackErr := rollback()
		if rollbackErr != nil {
			if restartErr != nil {
				return fmt.Errorf("重启请求返回错误: %v；新内核健康检查失败: %v；恢复旧内核失败: %w", restartErr, healthErr, rollbackErr)
			}
			return fmt.Errorf("新内核健康检查失败: %v；恢复旧内核失败: %w", healthErr, rollbackErr)
		}
		if restartErr != nil {
			return fmt.Errorf("重启请求返回错误且新内核未通过健康检查，已恢复旧内核: %v（健康检查：%v）", restartErr, healthErr)
		}
		return fmt.Errorf("新内核健康检查失败，已恢复旧内核: %w", healthErr)
	}
	return nil
}

 
// ensureMihomoRuntimeVersion does not equate an installed binary with a running
// upgrade. A restart is required whenever the live API does not report the
// expected version; failed health checks must invoke the supplied rollback.
func ensureMihomoRuntimeVersion(check, restart, healthCheck, rollback func() error) error {
	if check == nil || restart == nil || healthCheck == nil || rollback == nil {
		return fmt.Errorf("Mihomo 运行态恢复回调不完整")
	}
	if err := check(); err == nil {
		return nil
	}
	return verifyKernelUpgrade(restart, healthCheck, rollback)
}

// newMihomoRestartRequest builds the documented Mihomo restart request.
func newMihomoRestartRequest(secret string) (*http.Request, error) {
	req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:8088/restart", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	return req, nil
}

// restartMihomo asks s6-supervise to restart only the Mihomo process from
// /usr/local/bin/mihomo. Do not take the service down through s6-rc: the Agent
// declares a dependency on Mihomo, so a dependency-aware down operation may also
// stop the Agent while it is processing this command and prevent its ACK.
func restartMihomo(secret string) error {
	_ = secret // Retained in the signature for compatibility with update flow.
	output, err := exec.Command("s6-svc", "-r", "/run/service/mihomo").CombinedOutput()
	if err != nil {
		return fmt.Errorf("请求 s6 重启 Mihomo 服务失败: %v: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func mihomoVersionMatches(actual, expected string) bool {
	actual = strings.TrimPrefix(strings.TrimSpace(actual), "v")
	expected = strings.TrimPrefix(strings.TrimSpace(expected), "v")
	return actual != "" && expected != "" && actual == expected
}

// waitForMihomoVersion waits until the API responds with the expected running version.
func waitForMihomoVersion(secret, expected string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	client := &http.Client{Timeout: 3 * time.Second}
	var lastErr error
	for {
		req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:8088/version", nil)
		if err == nil {
			req.Header.Set("Authorization", "Bearer "+secret)
			resp, requestErr := client.Do(req)
			if requestErr != nil {
				lastErr = requestErr
			} else {
				var payload map[string]any
				decodeErr := json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&payload)
				resp.Body.Close()
				version, _ := payload["version"].(string)
				if resp.StatusCode >= 200 && resp.StatusCode < 300 && decodeErr == nil && mihomoVersionMatches(version, expected) {
					return nil
				}
				if decodeErr != nil {
					lastErr = decodeErr
				} else {
					lastErr = fmt.Errorf("Mihomo API 返回 HTTP %d，版本为 %q，期望 %q", resp.StatusCode, version, expected)
				}
			}
		} else {
			lastErr = err
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Second)
	}
	if lastErr == nil {
		return fmt.Errorf("Mihomo 在 %s 内未通过版本健康检查", timeout)
	}
	return fmt.Errorf("Mihomo 在 %s 内未通过版本健康检查: %w", timeout, lastErr)
}

// syncDirectoryForFile makes directory-entry changes durable after rename/remove.
func syncDirectoryForFile(path string) error {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// copyFileAtomically copies source to destination through a same-directory
// temporary file, syncing file contents before rename and the directory after.
func copyFileAtomically(sourcePath, destinationPath string) error {
	source, err := os.Open(sourcePath)
	if err != nil {
		return err
	}
	defer source.Close()
	info, err := source.Stat()
	if err != nil {
		return err
	}
	dir := filepath.Dir(destinationPath)
	tmp, err := os.CreateTemp(dir, ".mihomo-copy-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(info.Mode().Perm()); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := io.Copy(tmp, source); err != nil {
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
	if err := os.Rename(tmpPath, destinationPath); err != nil {
		return err
	}
	return syncDirectoryForFile(destinationPath)
}

// installMihomoKernelFiles keeps a durable rollback copy before atomically
// replacing the running binary. The old binary is never renamed out of place.
func installMihomoKernelFiles(newPath, binaryPath, backupPath string) error {
	if err := copyFileAtomically(binaryPath, backupPath); err != nil {
		return fmt.Errorf("备份旧内核失败: %w", err)
	}
	if err := os.Rename(newPath, binaryPath); err != nil {
		return fmt.Errorf("原子替换新内核失败: %w", err)
	}
	if err := syncDirectoryForFile(binaryPath); err != nil {
		restoreErr := copyFileAtomically(backupPath, binaryPath)
		if restoreErr != nil {
			return fmt.Errorf("同步新内核目录项失败: %v；自动恢复旧内核失败: %w", err, restoreErr)
		}
		return fmt.Errorf("同步新内核目录项失败，已恢复旧内核: %w", err)
	}
	return nil
}

func replaceFileAtomically(sourcePath, destinationPath string) error {
	// The source and destination must be on the same filesystem for rename to
	// replace the destination atomically. All Mihomo update files are created
	// beside the installed binary, so this holds for supported Linux targets.
	return os.Rename(sourcePath, destinationPath)
}

// restoreMihomoKernel reinstalls the backup and requests a restart.
func restoreMihomoKernel(binaryPath, backupPath, secret string) error {
	return restoreMihomoKernelWithRestart(binaryPath, backupPath, func() error {
		return restartMihomo(secret)
	})
}

// restoreMihomoKernelWithRestart separates file recovery from the controller
// request so both failure modes can be tested without a live Mihomo API.
func restoreMihomoKernelWithRestart(binaryPath, backupPath string, restart func() error) error {
	// Copy the backup atomically over the new binary and retain the backup until
	// the caller has completed recovery and health checks.
	if err := copyFileAtomically(backupPath, binaryPath); err != nil {
		return fmt.Errorf("恢复旧内核文件失败: %w", err)
	}
	if err := restart(); err != nil {
		return fmt.Errorf("旧内核文件已恢复，但请求重启失败: %w", err)
	}
	return nil
}
