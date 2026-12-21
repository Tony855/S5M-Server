package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

const configTransactionRecoveryMaxBytes = 24 << 20

type transactionRecoveryFile struct {
	Data    []byte `json:"data"`
	Existed bool   `json:"existed"`
}

type configTransactionRecoveryRecord struct {
	Version         int                    `json:"version"`
	Phase           string                 `json:"phase"`
	SmartDNS        transactionRecoveryFile `json:"smartdns"`
	Mihomo          transactionRecoveryFile `json:"mihomo"`
	ManagedRoutes   transactionRecoveryFile `json:"managed_routes"`
	Controller      transactionRecoveryFile  `json:"controller"`
	BootstrapDNS        *transactionRecoveryFile `json:"bootstrap_dns,omitempty"`
	BootstrapDNSPending *transactionRecoveryFile `json:"bootstrap_dns_pending,omitempty"`
}

var (
	configTransactionRecoveryMu sync.Mutex
	transactionWriteRecoveryRecord = writeConfigTransactionRecoveryRecord
	transactionStopSmartDNS = smartDNSServiceStop
	transactionSmartDNSProcessRunning = func() bool { return exec.Command("pidof", "smartdns").Run() == nil }
	transactionRestoreFileSnapshot = restoreFileSnapshot
	transactionRemoveRecoveryJournal = os.Remove
	transactionSyncRecoveryDirectory = syncTransactionDirectory
)

func configTransactionRecoveryPath() string {
	return filepath.Join(mihomoHome(), ".s5m-config-transaction.json")
}

func writeConfigTransactionRecoveryRecord(record configTransactionRecoveryRecord) error {
	if (record.Version < 1 || record.Version > 3) || (record.Phase != "prepared" && record.Phase != "committed") ||
		(record.Version == 1 && (record.BootstrapDNS != nil || record.BootstrapDNSPending != nil)) ||
		(record.Version == 2 && (record.BootstrapDNS == nil || record.BootstrapDNSPending != nil)) ||
		(record.Version == 3 && (record.BootstrapDNS == nil || record.BootstrapDNSPending == nil)) {
		return fmt.Errorf("联合配置事务恢复记录版本或阶段无效")
	}
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if len(data) == 0 || len(data) > configTransactionRecoveryMaxBytes {
		return fmt.Errorf("联合配置事务恢复记录超过大小限制")
	}
	return atomicWriteFile(configTransactionRecoveryPath(), data, 0600)
}

func removeConfigTransactionRecoveryRecord() error {
	path := configTransactionRecoveryPath()
	// Keep the committed journal available for retry if unlink succeeds but
	// the containing-directory fsync fails. A successful unlink is not durable
	// until that fsync completes, so preserve the exact bytes and restore them
	// atomically on the failure path.
	journal, err := readTransactionFileNoFollow(path, configTransactionRecoveryMaxBytes)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("读取待清理的联合配置事务恢复记录失败: %w", err)
	}
	if err := transactionRemoveRecoveryJournal(path); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("删除联合配置事务恢复记录失败: %w", err)
	}
	if err := transactionSyncRecoveryDirectory(filepath.Dir(path)); err != nil {
		restoreErr := atomicWriteFile(path, journal, 0600)
		if restoreErr != nil {
			return errors.Join(
				fmt.Errorf("同步恢复记录目录失败: %w", err),
				fmt.Errorf("恢复待重试的联合配置事务记录失败: %w", restoreErr),
			)
		}
		return fmt.Errorf("同步恢复记录目录失败，已恢复记录以供重试: %w", err)
	}
	return nil
}

// isCanonicalAgentJSONMemberName restricts contract keys to the ASCII
// lowercase snake-case alphabet used by Agent JSON tags. encoding/json also
// folds some non-ASCII Unicode characters when matching struct fields, so a
// lowercase-only Unicode check is not sufficient to prevent field aliases.
func isCanonicalAgentJSONMemberName(key string) bool {
	if key == "" {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

// rejectDuplicateJSONKeys rejects ambiguous object members before decoding a
// recovery journal into structs. encoding/json otherwise accepts duplicate
// keys and silently keeps the last value, which is unsafe for rollback state.
func rejectDuplicateJSONKeys(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	var consume func() error
	consume = func() error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delim, isDelim := token.(json.Delim)
		if !isDelim {
			return nil
		}
		switch delim {
		case '{':
			seen := make(map[string]struct{})
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return err
				}
				key, ok := keyToken.(string)
				if !ok {
					return fmt.Errorf("JSON object member name is not a string")
				}
				// Require canonical ASCII snake-case tags. This also rejects
				// Unicode simple-fold aliases such as long-s in "ingress_contract".
				if !isCanonicalAgentJSONMemberName(key) {
					return fmt.Errorf("non-canonical JSON object member %q", key)
				}
				if _, duplicate := seen[key]; duplicate {
					return fmt.Errorf("duplicate JSON object member %q", key)
				}
				seen[key] = struct{}{}
				if err := consume(); err != nil {
					return err
				}
			}
			end, err := decoder.Token()
			if err != nil {
				return err
			}
			if end != json.Delim('}') {
				return fmt.Errorf("unterminated JSON object")
			}
		case '[':
			for decoder.More() {
				if err := consume(); err != nil {
					return err
				}
			}
			end, err := decoder.Token()
			if err != nil {
				return err
			}
			if end != json.Delim(']') {
				return fmt.Errorf("unterminated JSON array")
			}
		default:
			return fmt.Errorf("unexpected JSON delimiter %q", delim)
		}
		return nil
	}
	if err := consume(); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		if err == nil {
			return fmt.Errorf("multiple JSON values")
		}
		return fmt.Errorf("invalid trailing JSON data: %w", err)
	}
	return nil
}

// validateConfigTransactionRecoveryShape requires every journal and snapshot
// member emitted by the writer. encoding/json otherwise accepts missing/null
// struct members as zero values, which could turn corruption into file deletion.
func validateConfigTransactionRecoveryShape(data []byte) error {
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return fmt.Errorf("恢复记录包含重复或无效 JSON 成员: %w", err)
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(data, &root); err != nil {
		return err
	}
	expectedFields := 6
	if versionRaw, ok := root["version"]; ok {
		var version int
		if err := json.Unmarshal(versionRaw, &version); err != nil {
			return fmt.Errorf("恢复记录 version 无效: %w", err)
		}
		if version == 2 {
			expectedFields = 7
		} else if version == 3 {
			expectedFields = 8
		} else if version != 1 {
			return fmt.Errorf("恢复记录版本不受支持")
		}
	}
	if len(root) != expectedFields {
		return fmt.Errorf("恢复记录字段数量无效: got=%d want=%d", len(root), expectedFields)
	}
	requiredKeys := []string{"version", "phase", "smartdns", "mihomo", "managed_routes", "controller"}
	if len(root) >= 7 { requiredKeys = append(requiredKeys, "bootstrap_dns") }
	if len(root) == 8 { requiredKeys = append(requiredKeys, "bootstrap_dns_pending") }
	for _, key := range requiredKeys {
		if raw, ok := root[key]; !ok || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return fmt.Errorf("缺少必需字段 %q", key)
		}
	}
	snapshotKeys := []string{"smartdns", "mihomo", "managed_routes", "controller"}
	if len(root) >= 7 { snapshotKeys = append(snapshotKeys, "bootstrap_dns") }
	if len(root) == 8 { snapshotKeys = append(snapshotKeys, "bootstrap_dns_pending") }
	for _, key := range snapshotKeys {
		var snapshot map[string]json.RawMessage
		if err := json.Unmarshal(root[key], &snapshot); err != nil {
			return fmt.Errorf("%s 快照必须是对象: %w", key, err)
		}
		if len(snapshot) != 2 {
			return fmt.Errorf("%s 快照必须包含且仅包含 data/existed", key)
		}
		dataRaw, dataOK := snapshot["data"]
		existedRaw, existedOK := snapshot["existed"]
		if !dataOK || !existedOK || bytes.Equal(bytes.TrimSpace(existedRaw), []byte("null")) {
			return fmt.Errorf("%s 快照缺少有效字段 data/existed", key)
		}
		var existed bool
		if err := json.Unmarshal(existedRaw, &existed); err != nil {
			return fmt.Errorf("%s 快照 existed 必须是布尔值: %w", key, err)
		}
		// The writer emits nil []byte as JSON null only for a snapshot whose
		// source file did not exist. Existing empty files are encoded as "".
		if bytes.Equal(bytes.TrimSpace(dataRaw), []byte("null")) && existed {
			return fmt.Errorf("%s 已存在快照的 data 不得为 null", key)
		}
	}
	return nil
}

func readConfigTransactionRecoveryRecord() (configTransactionRecoveryRecord, error) {
	var record configTransactionRecoveryRecord
	data, err := readTransactionFileNoFollow(configTransactionRecoveryPath(), configTransactionRecoveryMaxBytes)
	if err != nil {
		return record, err
	}
	// A zero-value snapshot means "the file did not previously exist". Do not
	// let omitted or null JSON members silently become that destructive state.
	if err := validateConfigTransactionRecoveryShape(data); err != nil {
		return record, fmt.Errorf("联合配置事务恢复记录结构无效: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&record); err != nil {
		return record, fmt.Errorf("解析联合配置事务恢复记录失败: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		if err == nil {
			return record, fmt.Errorf("联合配置事务恢复记录包含多个 JSON 值")
		}
		return record, fmt.Errorf("联合配置事务恢复记录尾部数据无效: %w", err)
	}
	if (record.Version < 1 || record.Version > 3) || (record.Phase != "prepared" && record.Phase != "committed") ||
		(record.Version == 1 && (record.BootstrapDNS != nil || record.BootstrapDNSPending != nil)) ||
		(record.Version == 2 && (record.BootstrapDNS == nil || record.BootstrapDNSPending != nil)) ||
		(record.Version == 3 && (record.BootstrapDNS == nil || record.BootstrapDNSPending == nil)) {
		return record, fmt.Errorf("联合配置事务恢复记录版本或阶段无效")
	}
	for name, snapshot := range map[string]transactionRecoveryFile{
		"SmartDNS": record.SmartDNS,
		"Mihomo": record.Mihomo,
		"managed routes": record.ManagedRoutes,
		"controller": record.Controller,
	} {

		if len(snapshot.Data) > transactionSnapshotMaxBytes || (!snapshot.Existed && len(snapshot.Data) != 0) {
			return record, fmt.Errorf("%s 联合事务快照内容无效", name)
		}
	}
	for name, pointer := range map[string]*transactionRecoveryFile{
		"Bootstrap DNS": record.BootstrapDNS,
		"Bootstrap DNS Pending": record.BootstrapDNSPending,
	} {
		if pointer == nil { continue }
		snapshot := *pointer
		if len(snapshot.Data) > transactionSnapshotMaxBytes || (!snapshot.Existed && len(snapshot.Data) != 0) {
			return record, fmt.Errorf("%s 联合事务快照内容无效", name)
		}
	}
	return record, nil
}

// recoverInterruptedConfigTransaction runs before the Agent reconnects to the
// controller. A prepared record means the process exited before the durable
// commit marker and the entire old config set must be restored. A committed
// record means the new config set was accepted; only stale recovery files are
// cleaned. The journal is retained on every recovery error for the next boot.
func recoverInterruptedConfigTransaction() error {
	return recoverInterruptedConfigTransactionWithRuntimeChecks(true)
}

// recoverInterruptedConfigTransactionBeforeServices is invoked by s6 cont-init
// before Mihomo/SmartDNS long-running services are started. It restores files
// durably; the supervised services will then start directly from the recovered
// configuration, so no runtime reload/restart is needed here.
func recoverInterruptedConfigTransactionBeforeServices() error {
	return recoverInterruptedConfigTransactionWithRuntimeChecks(false)
}

func recoverInterruptedConfigTransactionWithRuntimeChecks(checkRuntime bool) error {
	configTransactionRecoveryMu.Lock()
	defer configTransactionRecoveryMu.Unlock()

	record, err := readConfigTransactionRecoveryRecord()
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("发现联合配置事务恢复记录但无法安全读取，拒绝继续启动: %w", err)
	}

	smartPath := smartDNSConfigPath
	mihomoPath := mihomoConfigPath()
	managedPath := managedRouteCIDRsPath()
	controllerPath := controllerConfigPath()
	bootstrapDNSPath := bootstrapDNSConfigPath()
	bootstrapDNSPendingPath := bootstrapDNSPendingConfigPath()

	if record.Phase == "prepared" {
		smartDNSConfigMu.Lock()
		defer smartDNSConfigMu.Unlock()
		mihomoConfigApplyMu.Lock()
		defer mihomoConfigApplyMu.Unlock()

		var restoreErrors []error
		var durabilityWarnings []error
		if err := transactionRestoreFileSnapshot(mihomoPath, record.Mihomo.Data, record.Mihomo.Existed); err != nil {
			restoreErrors = append(restoreErrors, fmt.Errorf("恢复 Mihomo 配置失败: %w", err))
		}
		if err := transactionRestoreFileSnapshot(managedPath, record.ManagedRoutes.Data, record.ManagedRoutes.Existed); err != nil {
			restoreErrors = append(restoreErrors, fmt.Errorf("恢复 managed CIDR 记录失败: %w", err))
		}
		if err := transactionRestoreFileSnapshot(controllerPath, record.Controller.Data, record.Controller.Existed); err != nil {
			restoreErrors = append(restoreErrors, fmt.Errorf("恢复主控配置哈希失败: %w", err))
		}
		restoredSmartDNS, smartErr := restoreSmartDNSConfigVerified(smartPath, record.SmartDNS.Data, record.SmartDNS.Existed)
		if !restoredSmartDNS {
			restoreErrors = append(restoreErrors, fmt.Errorf("恢复 SmartDNS 配置失败: %w", smartErr))
		} else if smartErr != nil {
			durabilityWarnings = append(durabilityWarnings, fmt.Errorf("SmartDNS 配置内容已恢复但目录持久化未确认: %w", smartErr))
		}
		if record.BootstrapDNS != nil {
			if err := transactionRestoreFileSnapshot(bootstrapDNSPath, record.BootstrapDNS.Data, record.BootstrapDNS.Existed); err != nil {
				restoreErrors = append(restoreErrors, fmt.Errorf("恢复 Bootstrap DNS LKG 失败: %w", err))
			}
		}
		if record.BootstrapDNSPending != nil {
			if err := transactionRestoreFileSnapshot(bootstrapDNSPendingPath, record.BootstrapDNSPending.Data, record.BootstrapDNSPending.Existed); err != nil {
				restoreErrors = append(restoreErrors, fmt.Errorf("恢复 Bootstrap DNS Pending 失败: %w", err))
			}
		}
		if len(restoreErrors) > 0 {
			return fmt.Errorf("联合配置事务启动恢复未完成，恢复记录保留: %w", errors.Join(restoreErrors...))
		}

		if checkRuntime && smartDNSFeatureSupported() {
			if record.SmartDNS.Existed && smartDNSRuntimeEnabled() {
				if err := transactionRestartSmartDNS(); err != nil {
					return fmt.Errorf("重启恢复后的 SmartDNS 失败，恢复记录保留: %w", err)
				}
				if hasPerClientSmartDNSDirectives(record.SmartDNS.Data) {
					// A recovered per-client config has no shared default group;
					// the loopback shared-mode probe cannot prove it healthy. Reuse
					// the same fresh host attestation and CIDR-aware probe as the
					// normal per-client transaction rollback path.
					attestation, attestationErr := transactionReadSmartDNSHostIngressAttestation()
					if attestationErr != nil {
						return fmt.Errorf("读取启动恢复后的 per-client ingress 证明失败，恢复记录保留: %w", attestationErr)
					}
					if !transactionWaitSmartDNSPerClientHealthy(record.SmartDNS.Data, attestation, 5*time.Second) {
						return fmt.Errorf("恢复后的 per-client SmartDNS 未通过 CIDR/UDP/TCP 健康检查，恢复记录保留")
					}
				} else if !transactionWaitSmartDNSHealthy(5 * time.Second) {
					return fmt.Errorf("恢复后的 SmartDNS 未通过 UDP/TCP DNS 健康检查，恢复记录保留")
				}
			} else if !record.SmartDNS.Existed {
				// The transaction may have created and started SmartDNS for the
				// first time. Restoring an absent prior config is not enough while
				// the daemon is still serving the uncommitted candidate in memory.
				if err := transactionStopSmartDNS(); err != nil && transactionSmartDNSProcessRunning() {
					return fmt.Errorf("恢复到原本不存在的 SmartDNS 配置后停止残留服务失败，恢复记录保留: %w", err)
				}
				deadline := time.Now().Add(5 * time.Second)
				for transactionSmartDNSProcessRunning() && time.Now().Before(deadline) {
					time.Sleep(100 * time.Millisecond)
				}
				if transactionSmartDNSProcessRunning() {
					return fmt.Errorf("恢复到原本不存在的 SmartDNS 配置后，残留进程未在 5 秒内退出，恢复记录保留")
				}
			}
		}
		if checkRuntime {
			if err := transactionReloadMihomo(); err != nil {
				return fmt.Errorf("恢复后的 Mihomo 未通过运行规则验证，恢复记录保留: %w", err)
			}
		}
		if len(durabilityWarnings) > 0 {
			return fmt.Errorf("联合配置已恢复，但持久化确认失败，保留恢复记录等待重试: %w", errors.Join(durabilityWarnings...))
		}
		fmt.Println("检测到未完成的联合配置事务，已恢复上一次有效配置")
	}

	// The committed phase is durable before backup cleanup begins. On either
	// path, only now is it safe to remove sidecars and then the journal.
	backupPaths := []string{smartPath, mihomoPath, managedPath, controllerPath}
	if record.BootstrapDNS != nil { backupPaths = append(backupPaths, bootstrapDNSPath) }
	if record.BootstrapDNSPending != nil { backupPaths = append(backupPaths, bootstrapDNSPendingPath) }
	for _, configPath := range backupPaths {
		if err := transactionRemoveBackup(configPath); err != nil {
			return fmt.Errorf("清理联合配置事务备份失败（恢复记录保留）: %w", err)
		}
	}
	if err := removeConfigTransactionRecoveryRecord(); err != nil {
		return fmt.Errorf("清理联合配置事务恢复记录失败: %w", err)
	}
	if record.Phase == "prepared" {
		if err := recoverLockedAgentRuntimeAfterConfigTransactionRecovery(record); err != nil {
			return fmt.Errorf("联合配置事务已恢复，但 Agent lifecycle LKG 恢复失败: %w", err)
		}
	}
	return nil
}
