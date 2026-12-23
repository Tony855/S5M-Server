package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

const transactionSnapshotMaxBytes = 4 << 20

// configTransactionRollbackError carries the observed rollback outcome to the
// WebSocket ACK layer without changing the public transaction function APIs.
type configTransactionRollbackError struct {
	cause error
	state string
}

func (e *configTransactionRollbackError) Error() string { return e.cause.Error() }
func (e *configTransactionRollbackError) Unwrap() error { return e.cause }

func configTransactionRollbackState(err error) string {
	var rollbackErr *configTransactionRollbackError
	if errors.As(err, &rollbackErr) && (rollbackErr.state == "succeeded" || rollbackErr.state == "failed") {
		return rollbackErr.state
	}
	return "not_reported"
}

// readTransactionFileNoFollow reads only a bounded regular file and refuses
// symlinks. Transaction snapshots must never follow a replaced config/sidecar
// path outside the Agent data directory.
func readTransactionFileNoFollow(path string, maxBytes int64) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("事务快照路径不是普通文件")
	}
	if info.Size() < 0 || info.Size() > maxBytes {
		return nil, fmt.Errorf("事务快照文件超过 %d 字节", maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("事务快照文件超过 %d 字节", maxBytes)
	}
	return data, nil
}

// snapshotFileForTransaction preserves the exact previous bytes and whether
// the live file existed. The sidecar is durable before any live file changes.
func snapshotFileForTransaction(path string) ([]byte, bool, error) {
	data, err := readTransactionFileNoFollow(path, transactionSnapshotMaxBytes)
	if os.IsNotExist(err) {
		backupPath := path + ".previous"
		if removeErr := os.Remove(backupPath); removeErr == nil {
			if syncErr := syncTransactionDirectory(filepath.Dir(backupPath)); syncErr != nil {
				return nil, false, fmt.Errorf("同步过期事务备份目录失败: %w", syncErr)
			}
		} else if !os.IsNotExist(removeErr) {
			return nil, false, fmt.Errorf("清理过期事务备份失败: %w", removeErr)
		}
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if err := writeTransactionBackupPreservingPrior(path+".previous", data, atomicWriteFile); err != nil {
		return nil, false, err
	}
	return data, true, nil
}

// writeTransactionBackupPreservingPrior keeps an existing recovery sidecar
// intact if writing its replacement fails at any point, including after rename
// but before the containing-directory fsync completes.
func writeTransactionBackupPreservingPrior(path string, data []byte, write func(string, []byte, os.FileMode) error) error {
	previous, readErr := readTransactionFileNoFollow(path, transactionSnapshotMaxBytes)
	previousExists := readErr == nil
	if readErr != nil && !os.IsNotExist(readErr) {
		return fmt.Errorf("读取已有事务备份失败: %w", readErr)
	}
	if err := write(path, data, 0600); err != nil {
		var restoreErr error
		if previousExists {
			restoreErr = atomicWriteFile(path, previous, 0600)
		} else {
			restoreErr = os.Remove(path)
			if os.IsNotExist(restoreErr) {
				restoreErr = nil
			}
			if restoreErr == nil {
				restoreErr = syncTransactionDirectory(filepath.Dir(path))
			}
		}
		if restoreErr != nil {
			return fmt.Errorf("写入事务备份失败: %v；恢复原备份副本失败: %w", err, restoreErr)
		}
		return err
	}
	return nil
}

func syncTransactionDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func restoreFileSnapshot(path string, data []byte, existed bool) error {
	if existed {
		return atomicWriteFile(path, data, 0600)
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func removeTransactionBackup(path string) error {
	if err := os.Remove(path + ".previous"); err != nil && !os.IsNotExist(err) {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// Mihomo-only transaction seams shared by apply and recovery.
var (
	transactionMergeMihomo = mergeConfigWithCentralURLLocked
	transactionReloadMihomo = reloadMihomo
	transactionWriteControllerConfig = writeControllerConfig
	transactionRemoveBackup = removeTransactionBackup
	transactionSnapshotFile = snapshotFileForTransaction
	transactionProbeMihomoDNS = probeMihomoDNSFallback
)

func applyAgentConfigTransaction(mihomoYAML, smartDNSConfig []byte, updateSmartDNS bool, centralURL string) error {
	if updateSmartDNS || len(smartDNSConfig) != 0 {
		return fmt.Errorf("legacy SmartDNS transaction is unsupported; use Mihomo-only configuration")
	}
	normalized, err := normalizeNoSmartDNSYAML(mihomoYAML)
	if err != nil { return fmt.Errorf("清理遗留 SmartDNS DNS 引用失败: %w", err) }
	return applyAgentMihomoConfigTransaction(normalized, mihomoYAML, centralURL)
}

func applyAgentConfigTransactionWithFallbackProbe(mihomoYAML, smartDNSConfig []byte, updateSmartDNS bool, centralURL string, verifyFallbackDNS bool) error {
	if updateSmartDNS || len(smartDNSConfig) != 0 {
		return fmt.Errorf("legacy SmartDNS transaction is unsupported; use Mihomo-only configuration")
	}
	normalized, err := normalizeNoSmartDNSYAML(mihomoYAML)
	if err != nil { return fmt.Errorf("清理遗留 SmartDNS DNS 引用失败: %w", err) }
	postApplyCheck := func(candidate []byte) error {
		if transactionProbeMihomoDNS == nil || !transactionProbeMihomoDNS(candidate) {
			return fmt.Errorf("Mihomo DNS A/AAAA 实际查询探测失败")
		}
		return nil
	}
	if verifyFallbackDNS {
		return applyAgentMihomoConfigTransactionWithCheck(normalized, mihomoYAML, centralURL, postApplyCheck)
	}
	return applyAgentMihomoConfigTransaction(normalized, mihomoYAML, centralURL)
}

func applyAgentConfigTransactionWithControllerPayload(mihomoYAML, smartDNSConfig []byte, updateSmartDNS bool, centralURL string, verifyFallbackDNS bool, controllerPayload []byte, _ bool) error {
	if updateSmartDNS || len(smartDNSConfig) != 0 {
		return fmt.Errorf("legacy SmartDNS transaction is unsupported; use Mihomo-only configuration")
	}
	normalized, err := normalizeNoSmartDNSYAML(mihomoYAML)
	if err != nil { return fmt.Errorf("清理遗留 SmartDNS DNS 引用失败: %w", err) }
	if len(controllerPayload) == 0 { controllerPayload = mihomoYAML }
	if verifyFallbackDNS {
		return applyAgentMihomoConfigTransactionWithCheck(normalized, controllerPayload, centralURL, func(candidate []byte) error {
			if transactionProbeMihomoDNS == nil || !transactionProbeMihomoDNS(candidate) {
				return fmt.Errorf("Mihomo DNS A/AAAA 实际查询探测失败")
			}
			return nil
		})
	}
	return applyAgentMihomoConfigTransaction(normalized, controllerPayload, centralURL)
}

func applyAgentConfigTransactionWithSmartDNSApply(_, _ []byte, _ bool, _ string, _ bool, _ []byte, _ bool, _ func([]byte, bool) (string, error), _ func() error) error {
	return fmt.Errorf("SmartDNS transaction is unsupported by the Mihomo-only Agent")
}
