package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

const mihomoOnlyRecoveryMaxBytes = 16 << 20

// mihomoOnlyRecoveryRecord is the current single-runtime journal. The legacy
// v1 joint journal remains readable by config_transaction_recovery.go, but no
// new transaction writes SmartDNS state or owns a SmartDNS service lifecycle.
type mihomoOnlyRecoveryRecord struct {
	Version       int                    `json:"version"`
	Phase         string                 `json:"phase"`
	Mihomo        transactionRecoveryFile `json:"mihomo"`
	ManagedRoutes transactionRecoveryFile `json:"managed_routes"`
	Controller    transactionRecoveryFile `json:"controller"`
}

var (
	mihomoOnlyRecoveryMu sync.Mutex
	transactionWriteMihomoOnlyRecoveryRecord = writeMihomoOnlyRecoveryRecord
)

func mihomoOnlyRecoveryPath() string {
	return filepath.Join(mihomoHome(), ".s5m-mihomo-transaction.json")
}

func writeMihomoOnlyRecoveryRecord(record mihomoOnlyRecoveryRecord) error {
	if record.Version != 1 || (record.Phase != "prepared" && record.Phase != "committed") {
		return fmt.Errorf("Mihomo 配置事务恢复记录版本或阶段无效")
	}
	data, err := json.Marshal(record)
	if err != nil { return err }
	if len(data) == 0 || len(data) > mihomoOnlyRecoveryMaxBytes {
		return fmt.Errorf("Mihomo 配置事务恢复记录超过大小限制")
	}
	return atomicWriteFile(mihomoOnlyRecoveryPath(), data, 0600)
}

func validateMihomoOnlyRecoveryShape(data []byte) error {
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return fmt.Errorf("恢复记录包含重复或无效 JSON 成员: %w", err)
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(data, &root); err != nil { return err }
	if len(root) != 5 { return fmt.Errorf("顶层必须包含且仅包含五个字段") }
	for _, key := range []string{"version", "phase", "mihomo", "managed_routes", "controller"} {
		raw, ok := root[key]
		if !ok || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return fmt.Errorf("缺少必需字段 %q", key)
		}
	}
	for _, key := range []string{"mihomo", "managed_routes", "controller"} {
		var snapshot map[string]json.RawMessage
		if err := json.Unmarshal(root[key], &snapshot); err != nil {
			return fmt.Errorf("%s 快照必须是对象: %w", key, err)
		}
		if len(snapshot) != 2 { return fmt.Errorf("%s 快照必须包含且仅包含 data/existed", key) }
		dataRaw, dataOK := snapshot["data"]
		existedRaw, existedOK := snapshot["existed"]
		if !dataOK || !existedOK || bytes.Equal(bytes.TrimSpace(existedRaw), []byte("null")) {
			return fmt.Errorf("%s 快照缺少有效字段 data/existed", key)
		}
		var existed bool
		if err := json.Unmarshal(existedRaw, &existed); err != nil {
			return fmt.Errorf("%s 快照 existed 必须是布尔值: %w", key, err)
		}
		if bytes.Equal(bytes.TrimSpace(dataRaw), []byte("null")) && existed {
			return fmt.Errorf("%s 已存在快照的 data 不得为 null", key)
		}
	}
	return nil
}

func readMihomoOnlyRecoveryRecord() (mihomoOnlyRecoveryRecord, error) {
	var record mihomoOnlyRecoveryRecord
	data, err := readTransactionFileNoFollow(mihomoOnlyRecoveryPath(), mihomoOnlyRecoveryMaxBytes)
	if err != nil { return record, err }
	if err := validateMihomoOnlyRecoveryShape(data); err != nil {
		return record, fmt.Errorf("Mihomo 配置事务恢复记录结构无效: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&record); err != nil { return record, err }
	if err := decoder.Decode(new(any)); err != io.EOF {
		if err == nil { return record, fmt.Errorf("Mihomo 恢复记录包含多个 JSON 值") }
		return record, fmt.Errorf("Mihomo 恢复记录尾部数据无效: %w", err)
	}
	if record.Version != 1 || (record.Phase != "prepared" && record.Phase != "committed") {
		return record, fmt.Errorf("Mihomo 配置事务恢复记录版本或阶段无效")
	}
	if !record.Mihomo.Existed {
		return record, fmt.Errorf("Mihomo 回滚快照必须包含事务前的有效配置文件")
	}
	for name, snapshot := range map[string]transactionRecoveryFile{
		"Mihomo": record.Mihomo, "managed routes": record.ManagedRoutes, "controller": record.Controller,
	} {
		if len(snapshot.Data) > transactionSnapshotMaxBytes || (!snapshot.Existed && len(snapshot.Data) != 0) {
			return record, fmt.Errorf("%s Mihomo 事务快照内容无效", name)
		}
	}
	return record, nil
}

func removeMihomoOnlyRecoveryRecord() error {
	path := mihomoOnlyRecoveryPath()
	journal, err := readTransactionFileNoFollow(path, mihomoOnlyRecoveryMaxBytes)
	if os.IsNotExist(err) { return nil }
	if err != nil { return fmt.Errorf("读取待清理的 Mihomo 恢复记录失败: %w", err) }
	if err := os.Remove(path); err != nil {
		if os.IsNotExist(err) { return nil }
		return fmt.Errorf("删除 Mihomo 恢复记录失败: %w", err)
	}
	if err := syncTransactionDirectory(filepath.Dir(path)); err != nil {
		if restoreErr := atomicWriteFile(path, journal, 0600); restoreErr != nil {
			return errors.Join(fmt.Errorf("同步 Mihomo 恢复记录目录失败: %w", err),
				fmt.Errorf("恢复待重试的 Mihomo 恢复记录失败: %w", restoreErr))
		}
		return fmt.Errorf("同步 Mihomo 恢复记录目录失败，已恢复记录以供重试: %w", err)
	}
	return nil
}

func applyAgentMihomoConfigTransaction(mihomoYAML, controllerPayload []byte, centralURL string) error {
	return applyAgentMihomoConfigTransactionWithCheck(mihomoYAML, controllerPayload, centralURL, nil)
}

func applyAgentMihomoConfigTransactionWithCheck(mihomoYAML, controllerPayload []byte, centralURL string, postApplyCheck func([]byte) error) error {
	if len(mihomoYAML) == 0 { return fmt.Errorf("主控端 Mihomo 配置为空") }
	if len(controllerPayload) == 0 { return fmt.Errorf("主控端原始配置载荷为空") }
	if isRouterOSRuntime() {
		normalized, err := normalizeRouterOSRuntimeYAML(mihomoYAML)
		if err != nil { return fmt.Errorf("RouterOS Agent 拒绝不兼容的 Mihomo 配置: %w", err) }
		mihomoYAML = normalized
	}

	mihomoConfigApplyMu.Lock()
	defer mihomoConfigApplyMu.Unlock()

	// Never overlap a new transaction with an un-recovered legacy or current
	// journal. Startup recovery must resolve it before another generation applies.
	for _, path := range []string{mihomoOnlyRecoveryPath(), configTransactionRecoveryPath()} {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("发现未恢复的配置事务记录 %s，拒绝开始新事务", filepath.Base(path))
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("检查配置事务恢复记录失败: %w", err)
		}
	}

	mihomoPath, managedPath, controllerPath := mihomoConfigPath(), managedRouteCIDRsPath(), controllerConfigPath()
	prepared := []string{}
	cleanupPrepared := func(cause error) error {
		var cleanupErrs []error
		for _, path := range prepared {
			if err := transactionRemoveBackup(path); err != nil {
				cleanupErrs = append(cleanupErrs, fmt.Errorf("清理事务预备备份 %s 失败: %w", filepath.Base(path), err))
			}
		}
		if len(cleanupErrs) != 0 { return fmt.Errorf("%w；事务预备清理失败: %w", cause, errors.Join(cleanupErrs...)) }
		return cause
	}
	oldMihomo, hadMihomo, err := transactionSnapshotFile(mihomoPath)
	if err != nil { return fmt.Errorf("保存 Mihomo 回滚快照失败: %w", err) }
	if !hadMihomo { return cleanupPrepared(fmt.Errorf("Mihomo 当前配置不存在，拒绝开始事务")) }
	prepared = append(prepared, mihomoPath)
	oldManaged, hadManaged, err := transactionSnapshotFile(managedPath)
	if err != nil { return cleanupPrepared(fmt.Errorf("保存 managed CIDR 回滚快照失败: %w", err)) }
	if hadManaged { prepared = append(prepared, managedPath) }
	oldController, hadController, err := transactionSnapshotFile(controllerPath)
	if err != nil { return cleanupPrepared(fmt.Errorf("保存主控配置哈希回滚快照失败: %w", err)) }
	if hadController { prepared = append(prepared, controllerPath) }

	journal := mihomoOnlyRecoveryRecord{
		Version: 1, Phase: "prepared",
		Mihomo: transactionRecoveryFile{Data: oldMihomo, Existed: hadMihomo},
		ManagedRoutes: transactionRecoveryFile{Data: oldManaged, Existed: hadManaged},
		Controller: transactionRecoveryFile{Data: oldController, Existed: hadController},
	}
	if err := transactionWriteMihomoOnlyRecoveryRecord(journal); err != nil {
		return cleanupPrepared(fmt.Errorf("持久化 Mihomo 事务恢复记录失败，拒绝修改运行配置: %w", err))
	}

	reloadRequired := false
	rollback := func(cause error) error {
		var rollbackErrs []error
		journal.Phase = "prepared"
		if err := transactionWriteMihomoOnlyRecoveryRecord(journal); err != nil {
			rollbackErrs = append(rollbackErrs, fmt.Errorf("重置 Mihomo 事务恢复阶段失败: %w", err))
		}
		if err := atomicWriteFile(mihomoPath+".previous", oldMihomo, 0600); err != nil {
			rollbackErrs = append(rollbackErrs, fmt.Errorf("重建 Mihomo 回滚备份失败: %w", err))
		}
		if err := transactionRestoreFileSnapshot(mihomoPath, oldMihomo, hadMihomo); err != nil {
			rollbackErrs = append(rollbackErrs, fmt.Errorf("恢复 Mihomo 配置失败: %w", err))
		}
		if err := transactionRestoreFileSnapshot(managedPath, oldManaged, hadManaged); err != nil {
			rollbackErrs = append(rollbackErrs, fmt.Errorf("恢复 managed CIDR 记录失败: %w", err))
		}
		if err := transactionRestoreFileSnapshot(controllerPath, oldController, hadController); err != nil {
			rollbackErrs = append(rollbackErrs, fmt.Errorf("恢复主控配置哈希失败: %w", err))
		}
		if reloadRequired {
			if err := transactionReloadMihomo(); err != nil {
				rollbackErrs = append(rollbackErrs, fmt.Errorf("回滚后的 Mihomo 未通过运行规则验证: %w", err))
			}
		}
		if len(rollbackErrs) == 0 {
			for _, path := range []string{mihomoPath, managedPath, controllerPath} {
				if err := transactionRemoveBackup(path); err != nil {
					rollbackErrs = append(rollbackErrs, fmt.Errorf("清理回滚备份失败: %w", err))
				}
			}
		}
		if len(rollbackErrs) == 0 {
			if err := removeMihomoOnlyRecoveryRecord(); err != nil {
				rollbackErrs = append(rollbackErrs, fmt.Errorf("清理回滚恢复记录失败: %w", err))
			}
		}
		if len(rollbackErrs) != 0 {
			return &configTransactionRollbackError{cause: fmt.Errorf("%w；Mihomo 回滚未完成，恢复记录保留: %w", cause, errors.Join(rollbackErrs...)), state: "failed"}
		}
		return &configTransactionRollbackError{cause: cause, state: "succeeded"}
	}

	changed, err := transactionMergeMihomo(mihomoYAML, centralURL)
	if err != nil {
		reloadRequired = true // A failed merge may have partially replaced the candidate.
		return rollback(fmt.Errorf("应用 Mihomo 配置失败: %w", err))
	}
	if changed {
		reloadRequired = true
		if err := transactionReloadMihomo(); err != nil {
			return rollback(fmt.Errorf("Mihomo 配置应用健康检查失败: %w", err))
		}
	}
	if postApplyCheck != nil {
		if err := postApplyCheck(mihomoYAML); err != nil {
			return rollback(fmt.Errorf("Mihomo DNS 运行探测失败: %w", err))
		}
	}
	if err := transactionWriteControllerConfig(controllerPayload); err != nil {
		return rollback(fmt.Errorf("提交主控配置哈希失败: %w", err))
	}
	journal.Phase = "committed"
	if err := transactionWriteMihomoOnlyRecoveryRecord(journal); err != nil {
		return rollback(fmt.Errorf("提交 Mihomo 事务恢复记录失败: %w", err))
	}

	var cleanupErrs []error
	for _, path := range []string{mihomoPath, managedPath, controllerPath} {
		if err := transactionRemoveBackup(path); err != nil { cleanupErrs = append(cleanupErrs, err) }
	}
	if len(cleanupErrs) != 0 {
		fmt.Printf("Mihomo 配置已健康提交，但事务备份清理失败；保留提交记录等待下次启动重试: %v\n", errors.Join(cleanupErrs...))
		return nil
	}
	if err := removeMihomoOnlyRecoveryRecord(); err != nil {
		fmt.Printf("Mihomo 配置已健康提交，但清理事务恢复记录失败: %v\n", err)
	}
	return nil
}

// recoverInterruptedMihomoOnlyTransaction restores or finalizes the current
// single-runtime journal. Legacy joint journals are handled by the v1 reader.
func recoverInterruptedMihomoOnlyTransaction(checkRuntime bool) error {
	mihomoOnlyRecoveryMu.Lock()
	defer mihomoOnlyRecoveryMu.Unlock()
	record, err := readMihomoOnlyRecoveryRecord()
	if os.IsNotExist(err) { return nil }
	if err != nil { return fmt.Errorf("发现 Mihomo 事务恢复记录但无法安全读取，拒绝继续启动: %w", err) }

	mihomoConfigApplyMu.Lock()
	defer mihomoConfigApplyMu.Unlock()
	mihomoPath, managedPath, controllerPath := mihomoConfigPath(), managedRouteCIDRsPath(), controllerConfigPath()
	if record.Phase == "prepared" {
		if record.Mihomo.Existed {
			if err := atomicWriteFile(mihomoPath+".previous", record.Mihomo.Data, 0600); err != nil {
				return fmt.Errorf("重建 Mihomo 启动恢复备份失败，恢复记录保留: %w", err)
			}
		}
		var restoreErrs []error
		if err := transactionRestoreFileSnapshot(mihomoPath, record.Mihomo.Data, record.Mihomo.Existed); err != nil {
			restoreErrs = append(restoreErrs, fmt.Errorf("恢复 Mihomo 配置失败: %w", err))
		}
		if err := transactionRestoreFileSnapshot(managedPath, record.ManagedRoutes.Data, record.ManagedRoutes.Existed); err != nil {
			restoreErrs = append(restoreErrs, fmt.Errorf("恢复 managed CIDR 记录失败: %w", err))
		}
		if err := transactionRestoreFileSnapshot(controllerPath, record.Controller.Data, record.Controller.Existed); err != nil {
			restoreErrs = append(restoreErrs, fmt.Errorf("恢复主控配置哈希失败: %w", err))
		}
		if len(restoreErrs) != 0 {
			return fmt.Errorf("Mihomo 事务启动恢复未完成，恢复记录保留: %w", errors.Join(restoreErrs...))
		}
		if checkRuntime {
			if err := transactionReloadMihomo(); err != nil {
				return fmt.Errorf("恢复后的 Mihomo 未通过运行规则验证，恢复记录保留: %w", err)
			}
		}
		fmt.Println("检测到未完成的 Mihomo 配置事务，已恢复上一次有效配置")
	}
	if record.Phase == "prepared" {
		legacyProjection := configTransactionRecoveryRecord{
			Version: 1, Phase: "prepared",
			Mihomo: record.Mihomo, ManagedRoutes: record.ManagedRoutes, Controller: record.Controller,
		}
		// Keep the durable journal and snapshots until the lifecycle state has
		// also been reconciled. A failed LKG recovery must remain retryable.
		if err := recoverLockedAgentRuntimeAfterConfigTransactionRecovery(legacyProjection); err != nil {
			return fmt.Errorf("Mihomo 配置事务已恢复，但 Agent lifecycle LKG 恢复失败，恢复记录保留: %w", err)
		}
	}
	for _, path := range []string{mihomoPath, managedPath, controllerPath} {
		if err := transactionRemoveBackup(path); err != nil {
			return fmt.Errorf("清理 Mihomo 事务备份失败（恢复记录保留）: %w", err)
		}
	}
	if err := removeMihomoOnlyRecoveryRecord(); err != nil {
		return fmt.Errorf("清理 Mihomo 事务恢复记录失败: %w", err)
	}
	return nil
}
