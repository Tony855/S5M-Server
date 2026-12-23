package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSnapshotFileForTransactionPreservesExactPreviousBytes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	old := []byte("{\n  \"cidrs\": [\"198.51.100.8/32\"]\n}\n")
	if err := os.WriteFile(path, old, 0600); err != nil {
		t.Fatal(err)
	}

	got, existed, err := snapshotFileForTransaction(path)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if !existed || !bytes.Equal(got, old) {
		t.Fatalf("snapshot mismatch: existed=%v got=%q", existed, got)
	}
	backup, err := os.ReadFile(path + ".previous")
	if err != nil {
		t.Fatalf("read durable snapshot: %v", err)
	}
	if !bytes.Equal(backup, old) {
		t.Fatalf("backup mismatch: got %q want %q", backup, old)
	}
}

func TestSnapshotFileForTransactionRecordsMissingFileAndRemovesStaleBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if err := os.WriteFile(path+".previous", []byte("stale"), 0600); err != nil {
		t.Fatal(err)
	}

	got, existed, err := snapshotFileForTransaction(path)
	if err != nil {
		t.Fatalf("snapshot missing file: %v", err)
	}
	if existed || got != nil {
		t.Fatalf("expected absent snapshot, existed=%v data=%q", existed, got)
	}
	if _, err := os.Lstat(path + ".previous"); !os.IsNotExist(err) {
		t.Fatalf("stale backup must be removed, Lstat error=%v", err)
	}
}

func TestRestoreFileSnapshotRestoresExactBytesAndRemovesFirstInstall(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	old := []byte("old state\n")
	if err := os.WriteFile(path, []byte("candidate state"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := restoreFileSnapshot(path, old, true); err != nil {
		t.Fatalf("restore old state: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, old) {
		t.Fatalf("restored bytes differ: got %q want %q", got, old)
	}
	if err := restoreFileSnapshot(path, nil, false); err != nil {
		t.Fatalf("restore first-install absence: %v", err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("first-install rollback must remove the file, Lstat error=%v", err)
	}
}

func TestRemoveTransactionBackupDeletesSidecar(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if err := os.WriteFile(path+".previous", []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := removeTransactionBackup(path); err != nil {
		t.Fatalf("remove transaction backup: %v", err)
	}
	if _, err := os.Lstat(path + ".previous"); !os.IsNotExist(err) {
		t.Fatalf("transaction backup should be removed, Lstat error=%v", err)
	}
}


func setupConfigTransactionFixture(t *testing.T) (string, func()) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("MIHOMO_HOME", dir)
	oldSmartPath := smartDNSConfigPath
	smartDNSConfigPath = filepath.Join(dir, "smartdns.conf")
	oldMerge := transactionMergeMihomo
	oldReload := transactionReloadMihomo
	oldApplySmart := transactionApplySmartDNS
	oldWait := transactionWaitSmartDNSHealthy
	oldWaitPerClient := transactionWaitSmartDNSPerClientHealthy
	oldReadIngressAttestation := transactionReadSmartDNSHostIngressAttestation
	oldRestart := transactionRestartSmartDNS
	oldStop := transactionStopSmartDNS
	oldWaitStopped := transactionWaitSmartDNSStopped
	oldProcessRunning := transactionSmartDNSProcessRunning
	oldWriteController := transactionWriteControllerConfig
	oldRemoveBackup := transactionRemoveBackup
	oldSnapshotFile := transactionSnapshotFile
	oldProbeFallbackDNS := transactionProbeMihomoDNS
	restore := func() {
		smartDNSConfigPath = oldSmartPath
		transactionMergeMihomo = oldMerge
		transactionReloadMihomo = oldReload
		transactionApplySmartDNS = oldApplySmart
		transactionWaitSmartDNSHealthy = oldWait
		transactionWaitSmartDNSPerClientHealthy = oldWaitPerClient
		transactionReadSmartDNSHostIngressAttestation = oldReadIngressAttestation
		transactionRestartSmartDNS = oldRestart
		transactionStopSmartDNS = oldStop
		transactionWaitSmartDNSStopped = oldWaitStopped
		transactionSmartDNSProcessRunning = oldProcessRunning
		transactionWriteControllerConfig = oldWriteController
		transactionRemoveBackup = oldRemoveBackup
		transactionSnapshotFile = oldSnapshotFile
		transactionProbeMihomoDNS = oldProbeFallbackDNS
	}
	t.Cleanup(restore)

	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("config.yaml", []byte("old-mihomo"))
	write("controller-route-cidrs.json", []byte("[\"192.0.2.10/32\"]"))
	write("controller-config.yaml", []byte("old-controller-hash"))
	if err := os.WriteFile(smartDNSConfigPath, []byte("old-smartdns"), 0600); err != nil {
		t.Fatal(err)
	}
	return dir, restore
}

func TestConfigTransactionRestoresAllSnapshotsWhenMihomoReloadFails(t *testing.T) {
	dir, _ := setupConfigTransactionFixture(t)
	reloadCalls := 0
	transactionMergeMihomo = func(_ []byte, _ string) (bool, error) {
		if err := atomicWriteFile(mihomoConfigPath(), []byte("candidate-mihomo"), 0600); err != nil {
			return false, err
		}
		if err := atomicWriteFile(managedRouteCIDRsPath(), []byte("[\"198.51.100.20/32\"]"), 0600); err != nil {
			return false, err
		}
		return true, nil
	}
	transactionReloadMihomo = func() error {
		reloadCalls++
		if reloadCalls == 1 {
			return errors.New("injected Mihomo reload failure")
		}
		return nil // old configuration has been restored and reloads cleanly
	}
	restarts := 0
	transactionRestartSmartDNS = func() error { restarts++; return nil }
	transactionWaitSmartDNSHealthy = func(time.Duration) bool { return true }

	err := applyAgentConfigTransaction([]byte("mixed-port: 7890\n"), nil, false, "")
	if err == nil {
		t.Fatal("expected injected Mihomo reload failure")
	}
	if got := configTransactionRollbackState(err); got != "succeeded" {
		t.Fatalf("actual transaction rollback must report succeeded after restoring files and reloading old Mihomo: got %q, err=%v", got, err)
	}
	assertFile := func(name string, want []byte) {
		t.Helper()
		got, readErr := os.ReadFile(filepath.Join(dir, name))
		if readErr != nil {
			t.Fatalf("read %s: %v", name, readErr)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s not restored: got %q want %q", name, got, want)
		}
	}
	assertFile("config.yaml", []byte("old-mihomo"))
	assertFile("controller-route-cidrs.json", []byte("[\"192.0.2.10/32\"]"))
	assertFile("controller-config.yaml", []byte("old-controller-hash"))
	assertFile("smartdns.conf", []byte("old-smartdns"))
	if reloadCalls != 2 {
		t.Fatalf("expected candidate and rollback reload, got %d calls", reloadCalls)
	}
	if restarts != 0 {
		t.Fatalf("fallback-only transaction must not restart unchanged SmartDNS during rollback, got %d", restarts)
	}
	if _, err := os.Stat(filepath.Join(dir, "config.yaml.previous")); !os.IsNotExist(err) {
		t.Fatalf("successful rollback must clean the Mihomo backup, stat error=%v", err)
	}
}

func TestMihomoOnlyTransactionKeepsBackupWhenCleanupFailsAfterHealthyCommit(t *testing.T) {
	dir, _ := setupConfigTransactionFixture(t)
	transactionMergeMihomo = func([]byte, string) (bool, error) { return false, nil }
	transactionReloadMihomo = func() error { return nil }
	transactionWriteControllerConfig = func([]byte) error { return nil }

	cleanupAttempts := 0
	transactionRemoveBackup = func(path string) error {
		if path == mihomoConfigPath() {
			cleanupAttempts++
			return errors.New("injected Mihomo backup directory sync failure")
		}
		return removeTransactionBackup(path)
	}
	if err := applyAgentConfigTransaction([]byte("mixed-port: 7891\n"), nil, false, ""); err != nil {
		t.Fatalf("healthy Mihomo commit must not be reported as failed solely because cleanup failed: %v", err)
	}
	if cleanupAttempts != 1 { t.Fatalf("expected one Mihomo backup cleanup attempt, got %d", cleanupAttempts) }
	if _, err := os.Stat(filepath.Join(dir, "config.yaml.previous")); err != nil {
		t.Fatalf("failed cleanup must retain Mihomo recovery copy: %v", err)
	}
	journalPath := mihomoOnlyRecoveryPath()
	if _, err := os.Stat(journalPath); err != nil {
		t.Fatalf("failed backup cleanup must retain committed Mihomo journal: %v", err)
	}

	transactionRemoveBackup = removeTransactionBackup
	if err := recoverInterruptedConfigTransactionWithRuntimeChecks(false); err != nil {
		t.Fatalf("retry committed Mihomo cleanup on startup: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "config.yaml.previous")); !os.IsNotExist(err) {
		t.Fatalf("startup cleanup should remove retained Mihomo backup: %v", err)
	}
	if _, err := os.Lstat(journalPath); !os.IsNotExist(err) {
		t.Fatalf("startup cleanup should remove committed Mihomo journal: %v", err)
	}
}

func TestSnapshotFileForTransactionPropagatesStaleBackupRemovalFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "missing.json")
	backupDir := path + ".previous"
	if err := os.Mkdir(backupDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backupDir, "keep"), []byte("not empty"), 0600); err != nil {
		t.Fatal(err)
	}
	_, _, err := snapshotFileForTransaction(path)
	if err == nil || !strings.Contains(err.Error(), "清理过期事务备份失败") {
		t.Fatalf("expected stale backup cleanup error, got %v", err)
	}
}

func TestConfigTransactionCleansPreparedBackupsWhenLaterSnapshotFails(t *testing.T) {
	dir, _ := setupConfigTransactionFixture(t)
	snapshotCalls := 0
	transactionSnapshotFile = func(path string) ([]byte, bool, error) {
		snapshotCalls++
		if path == managedRouteCIDRsPath() {
			return nil, false, errors.New("injected managed CIDR snapshot failure")
		}
		return snapshotFileForTransaction(path)
	}
	mergeCalls := 0
	transactionMergeMihomo = func(_ []byte, _ string) (bool, error) {
		mergeCalls++
		return false, nil
	}

	err := applyAgentConfigTransaction([]byte("mixed-port: 7891\n"), nil, false, "")
	if err == nil || !strings.Contains(err.Error(), "保存 managed CIDR 回滚快照失败") {
		t.Fatalf("expected managed CIDR snapshot failure, got %v", err)
	}
	if mergeCalls != 0 {
		t.Fatalf("configuration mutation must not begin when snapshot preparation fails, got %d merge calls", mergeCalls)
	}
	for _, name := range []string{"smartdns.conf.previous", "config.yaml.previous"} {
		if _, statErr := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(statErr) {
			t.Fatalf("partial prepared backup %s should be cleaned, stat error=%v", name, statErr)
		}
	}
}


func TestConfigTransactionRestoresPartialMihomoMutationWhenMergeReturnsError(t *testing.T) {
	dir, _ := setupConfigTransactionFixture(t)
	transactionMergeMihomo = func(_ []byte, _ string) (bool, error) {
		if err := atomicWriteFile(mihomoConfigPath(), []byte("partially-written-mihomo"), 0600); err != nil {
			return false, err
		}
		if err := atomicWriteFile(managedRouteCIDRsPath(), []byte("partially-written-cidrs"), 0600); err != nil {
			return false, err
		}
		return false, errors.New("injected managed CIDR write failure after Mihomo update")
	}
	reloadCalls := 0
	transactionReloadMihomo = func() error { reloadCalls++; return nil }
	transactionRestartSmartDNS = func() error { return nil }
	transactionWaitSmartDNSHealthy = func(time.Duration) bool { return true }

	err := applyAgentConfigTransaction([]byte("mixed-port: 7892\n"), nil, false, "")
	if err == nil || !strings.Contains(err.Error(), "应用 Mihomo 配置失败") {
		t.Fatalf("expected merge failure, got %v", err)
	}
	for name, want := range map[string][]byte{
		"config.yaml":                 []byte("old-mihomo"),
		"controller-route-cidrs.json": []byte("[\"192.0.2.10/32\"]"),
		"controller-config.yaml":      []byte("old-controller-hash"),
		"smartdns.conf":               []byte("old-smartdns"),
	} {
		got, readErr := os.ReadFile(filepath.Join(dir, name))
		if readErr != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s not restored: got=%q err=%v want=%q", name, got, readErr, want)
		}
	}
	if reloadCalls != 1 {
		t.Fatalf("expected one reload to validate restored Mihomo config, got %d", reloadCalls)
	}
}

func TestConfigTransactionsSerializeBothConfigurationLocks(t *testing.T) {
	_, _ = setupConfigTransactionFixture(t)
	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})
	secondEntered := make(chan struct{})
	var mergeCalls int
	transactionMergeMihomo = func(_ []byte, _ string) (bool, error) {
		mergeCalls++
		if mergeCalls == 1 {
			close(firstEntered)
			<-releaseFirst
		} else {
			close(secondEntered)
		}
		return false, nil
	}
	transactionReloadMihomo = func() error { return nil }
	transactionWaitSmartDNSHealthy = func(time.Duration) bool { return true }
	transactionWriteControllerConfig = func([]byte) error { return nil }

	firstDone := make(chan error, 1)
	go func() { firstDone <- applyAgentConfigTransaction([]byte("mixed-port: 7893\n"), nil, false, "") }()
	<-firstEntered
	secondDone := make(chan error, 1)
	go func() { secondDone <- applyAgentConfigTransaction([]byte("mixed-port: 7894\n"), nil, false, "") }()

	select {
	case <-secondEntered:
		close(releaseFirst)
		t.Fatal("second transaction entered merge while first transaction still held configuration locks")
	case <-time.After(40 * time.Millisecond):
	}
	close(releaseFirst)
	if err := <-firstDone; err != nil {
		t.Fatalf("first transaction failed: %v", err)
	}
	select {
	case <-secondEntered:
	case <-time.After(10 * time.Second):
		t.Fatal("second transaction did not proceed after first released locks")
	}
	if err := <-secondDone; err != nil {
		t.Fatalf("second transaction failed: %v", err)
	}
	if mergeCalls != 2 {
		t.Fatalf("expected two serialized merge calls, got %d", mergeCalls)
	}
}


func TestWriteTransactionBackupPreservingPriorRestoresPreviousSidecarAfterPostRenameFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json.previous")
	previous := []byte("previous recovery point")
	candidate := []byte("new snapshot")
	if err := os.WriteFile(path, previous, 0600); err != nil {
		t.Fatal(err)
	}
	injected := errors.New("injected directory fsync failure after rename")
	err := writeTransactionBackupPreservingPrior(path, candidate, func(path string, data []byte, mode os.FileMode) error {
		if err := atomicWriteFile(path, data, mode); err != nil {
			return err
		}
		return injected
	})
	if !errors.Is(err, injected) {
		t.Fatalf("expected injected post-rename failure, got %v", err)
	}
	got, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatalf("read restored prior sidecar: %v", readErr)
	}
	if !bytes.Equal(got, previous) {
		t.Fatalf("prior sidecar was not restored: got %q want %q", got, previous)
	}
}

func TestWriteTransactionBackupPreservingPriorRemovesNewSidecarAfterFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "first-install.previous")
	injected := errors.New("injected post-rename failure")
	err := writeTransactionBackupPreservingPrior(path, []byte("candidate"), func(path string, data []byte, mode os.FileMode) error {
		if err := atomicWriteFile(path, data, mode); err != nil {
			return err
		}
		return injected
	})
	if !errors.Is(err, injected) {
		t.Fatalf("expected injected post-rename failure, got %v", err)
	}
	if _, statErr := os.Lstat(path); !os.IsNotExist(statErr) {
		t.Fatalf("new sidecar must be removed after failed snapshot, stat error=%v", statErr)
	}
}


func TestConfigTransactionRollsBackWhenFallbackDNSProbeFails(t *testing.T) {
	dir, _ := setupConfigTransactionFixture(t)
	oldDisabledPath := smartDNSDisabledPath
	smartDNSDisabledPath = filepath.Join(t.TempDir(), "smartdns.disabled")
	t.Cleanup(func() { smartDNSDisabledPath = oldDisabledPath })
	if err := persistSmartDNSDisabled(true); err != nil { t.Fatal(err) }
	transactionMergeMihomo = func(_ []byte, _ string) (bool, error) {
		return true, atomicWriteFile(mihomoConfigPath(), []byte("candidate-fallback"), 0600)
	}
	reloads := 0
	transactionReloadMihomo = func() error { reloads++; return nil }
	transactionProbeMihomoDNS = func([]byte) bool { return false }
	transactionWriteControllerConfig = func([]byte) error { return nil }
	transactionWaitSmartDNSHealthy = func(time.Duration) bool { t.Fatal("disabled SmartDNS must not be probed"); return false }
	transactionRestartSmartDNS = func() error { t.Fatal("disabled SmartDNS must not be restarted during rollback"); return nil }
	err := applyAgentConfigTransactionWithFallbackProbe([]byte("mixed-port: 7896\n"), nil, false, "", true)
	if err == nil || !strings.Contains(err.Error(), "备用 DNS") { t.Fatalf("expected fallback DNS probe failure, got %v", err) }
	got, readErr := os.ReadFile(filepath.Join(dir, "config.yaml"))
	if readErr != nil || string(got) != "old-mihomo" { t.Fatalf("failed fallback probe must restore old Mihomo config: %q err=%v", got, readErr) }
	if reloads != 2 { t.Fatalf("expected candidate and rollback reload, got %d", reloads) }
}



func TestSnapshotFileForTransactionRejectsLiveSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "outside.json")
	if err := os.WriteFile(target, []byte("outside secret"), 0600); err != nil { t.Fatal(err) }
	path := filepath.Join(dir, "state.json")
	if err := os.Symlink(target, path); err != nil { t.Fatal(err) }
	if _, _, err := snapshotFileForTransaction(path); err == nil {
		t.Fatal("snapshot must reject a symlink instead of following it")
	}
	if _, err := os.Lstat(path + ".previous"); !os.IsNotExist(err) {
		t.Fatalf("rejected symlink must not create a snapshot, lstat err=%v", err)
	}
}

func TestWriteTransactionBackupPreservingPriorRejectsSymlinkSidecar(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "outside.backup")
	if err := os.WriteFile(target, []byte("outside secret"), 0600); err != nil { t.Fatal(err) }
	path := filepath.Join(dir, "state.json.previous")
	if err := os.Symlink(target, path); err != nil { t.Fatal(err) }
	if err := writeTransactionBackupPreservingPrior(path, []byte("new snapshot"), atomicWriteFile); err == nil {
		t.Fatal("snapshot writer must reject an existing symlink sidecar")
	}
	got, err := os.ReadFile(target)
	if err != nil { t.Fatal(err) }
	if string(got) != "outside secret" {
		t.Fatalf("symlink target must remain untouched, got %q", got)
	}
}


func TestConfigTransactionRestoresMihomoAndManagedRoutesWhenControllerHashCommitPartiallyFails(t *testing.T) {
	dir, _ := setupConfigTransactionFixture(t)
	transactionMergeMihomo = func(_ []byte, _ string) (bool, error) {
		if err := atomicWriteFile(mihomoConfigPath(), []byte("candidate-mihomo"), 0600); err != nil {
			return false, err
		}
		if err := atomicWriteFile(managedRouteCIDRsPath(), []byte("[\"198.51.100.44/32\"]"), 0600); err != nil {
			return false, err
		}
		return true, nil
	}
	transactionReloadMihomo = func() error { return nil }
	controllerErr := errors.New("injected controller hash fsync failure after partial write")
	transactionWriteControllerConfig = func(data []byte) error {
		if err := atomicWriteFile(controllerConfigPath(), []byte("partially-written-controller-state"), 0600); err != nil {
			return err
		}
		return controllerErr
	}

	err := applyAgentConfigTransaction([]byte("mixed-port: 7897\n"), nil, false, "")
	if !errors.Is(err, controllerErr) {
		t.Fatalf("expected controller commit failure to be preserved, got %v", err)
	}
	for name, want := range map[string][]byte{
		"config.yaml":                 []byte("old-mihomo"),
		"controller-route-cidrs.json": []byte("[\"192.0.2.10/32\"]"),
		"controller-config.yaml":      []byte("old-controller-hash"),
	} {
		got, readErr := os.ReadFile(filepath.Join(dir, name))
		if readErr != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s not restored after controller commit failure: got=%q err=%v want=%q", name, got, readErr, want)
		}
	}
	if _, statErr := os.Stat(filepath.Join(dir, "config.yaml.previous")); !os.IsNotExist(statErr) {
		t.Fatalf("successful rollback must clean the Mihomo recovery sidecar, stat error=%v", statErr)
	}
}

func TestConfigTransactionDoesNotMutateWhenRecoveryJournalCannotBePrepared(t *testing.T) {
	dir, _ := setupConfigTransactionFixture(t)
	oldWriter := transactionWriteMihomoOnlyRecoveryRecord
	t.Cleanup(func() { transactionWriteMihomoOnlyRecoveryRecord = oldWriter })
	journalErr := errors.New("injected recovery journal fsync failure")
	transactionWriteMihomoOnlyRecoveryRecord = func(mihomoOnlyRecoveryRecord) error { return journalErr }
	mergeCalls := 0
	transactionMergeMihomo = func([]byte, string) (bool, error) { mergeCalls++; return true, nil }

	err := applyAgentConfigTransaction([]byte("mixed-port: 7892\n"), nil, false, "")
	if !errors.Is(err, journalErr) {
		t.Fatalf("expected recovery journal error, got %v", err)
	}
	if mergeCalls != 0 {
		t.Fatalf("Mihomo must not be mutated before durable journal exists, merge calls=%d", mergeCalls)
	}
	for name, want := range map[string][]byte{
		"config.yaml": []byte("old-mihomo"),
		"controller-route-cidrs.json": []byte("[\"192.0.2.10/32\"]"),
		"controller-config.yaml": []byte("old-controller-hash"),
		"smartdns.conf": []byte("old-smartdns"),
	} {
		got, readErr := os.ReadFile(filepath.Join(dir, name))
		if readErr != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s changed before journal preparation: got=%q err=%v want=%q", name, got, readErr, want)
		}
	}
	if _, statErr := os.Lstat(mihomoOnlyRecoveryPath()); !os.IsNotExist(statErr) {
		t.Fatalf("failed journal preparation must not leave an active journal: %v", statErr)
	}
}

func TestConfigTransactionRollsBackWhenCommitMarkerCannotBePersisted(t *testing.T) {
	dir, _ := setupConfigTransactionFixture(t)
	oldWriter := transactionWriteMihomoOnlyRecoveryRecord
	t.Cleanup(func() { transactionWriteMihomoOnlyRecoveryRecord = oldWriter })
	commitErr := errors.New("injected commit-marker directory fsync failure")
	transactionWriteMihomoOnlyRecoveryRecord = func(record mihomoOnlyRecoveryRecord) error {
		if record.Phase == "committed" {
			return commitErr
		}
		return writeMihomoOnlyRecoveryRecord(record)
	}
	transactionMergeMihomo = func(_ []byte, _ string) (bool, error) {
		if err := atomicWriteFile(mihomoConfigPath(), []byte("candidate-mihomo"), 0600); err != nil {
			return false, err
		}
		if err := atomicWriteFile(managedRouteCIDRsPath(), []byte("[\"198.51.100.44/32\"]"), 0600); err != nil {
			return false, err
		}
		return true, nil
	}
	reloadCalls := 0
	transactionReloadMihomo = func() error { reloadCalls++; return nil }
	transactionWriteControllerConfig = func(data []byte) error {
		return atomicWriteFile(controllerConfigPath(), data, 0600)
	}
	transactionRestartSmartDNS = func() error { return nil }
	transactionWaitSmartDNSHealthy = func(time.Duration) bool { return true }

	err := applyAgentConfigTransaction([]byte("mixed-port: 7892\n"), nil, false, "")
	if !errors.Is(err, commitErr) {
		t.Fatalf("expected commit-marker error, got %v", err)
	}
	for name, want := range map[string][]byte{
		"config.yaml": []byte("old-mihomo"),
		"controller-route-cidrs.json": []byte("[\"192.0.2.10/32\"]"),
		"controller-config.yaml": []byte("old-controller-hash"),
		"smartdns.conf": []byte("old-smartdns"),
	} {
		got, readErr := os.ReadFile(filepath.Join(dir, name))
		if readErr != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s not restored after commit-marker failure: got=%q err=%v want=%q", name, got, readErr, want)
		}
	}
	if reloadCalls != 2 {
		t.Fatalf("expected candidate and rollback reloads, got %d", reloadCalls)
	}
	if _, statErr := os.Lstat(mihomoOnlyRecoveryPath()); !os.IsNotExist(statErr) {
		t.Fatalf("successful rollback must clear recovery journal: %v", statErr)
	}
}

func TestRouterOSCapabilityGuardRunsAtSharedTransactionBoundary(t *testing.T) {
	t.Setenv("S5M_ROUTEROS", "1")
	applyCalled := false
	err := applyAgentConfigTransactionWithSmartDNSApply(
		[]byte("tun: true\n"),
		nil,
		false,
		"",
		false,
		[]byte("tun: true\n"),
		true,
		func([]byte, bool) (string, error) {
			applyCalled = true
			return "", nil
		},
		nil,
	)
	if err == nil {
		t.Fatal("RouterOS transaction boundary accepted malformed TUN YAML")
	}
	if applyCalled {
		t.Fatal("SmartDNS apply ran before RouterOS capability validation")
	}
}


func TestConfigTransactionRollbackStateReportsOnlyObservedOutcomes(t *testing.T) {
	if got := configTransactionRollbackState(errors.New("failure before rollback")); got != "not_reported" {
		t.Fatalf("unclassified failure state = %q, want not_reported", got)
	}
	wrappedSuccess := fmt.Errorf("outer context: %w", &configTransactionRollbackError{cause: errors.New("apply failed"), state: "succeeded"})
	if got := configTransactionRollbackState(wrappedSuccess); got != "succeeded" {
		t.Fatalf("wrapped rollback success state = %q, want succeeded", got)
	}
	wrappedFailure := fmt.Errorf("outer context: %w", &configTransactionRollbackError{cause: errors.New("apply and rollback failed"), state: "failed"})
	if got := configTransactionRollbackState(wrappedFailure); got != "failed" {
		t.Fatalf("wrapped rollback failure state = %q, want failed", got)
	}
}


func TestConfigTransactionSkipsMihomoReloadWhenMergeIsUnchanged(t *testing.T) {
	_, _ = setupConfigTransactionFixture(t)
	transactionMergeMihomo = func(_ []byte, _ string) (bool, error) { return false, nil }
	reloadCalls := 0
	transactionReloadMihomo = func() error { reloadCalls++; return nil }
	transactionWriteControllerConfig = func([]byte) error { return nil }

	if err := applyAgentConfigTransaction([]byte("mixed-port: 7898\n"), nil, false, ""); err != nil {
		t.Fatalf("unchanged config transaction: %v", err)
	}
	if reloadCalls != 0 {
		t.Fatalf("unchanged Mihomo config must not reload the core, got %d reloads", reloadCalls)
	}
}

func TestConfigTransactionReloadsMihomoWhenMergeChangesConfig(t *testing.T) {
	_, _ = setupConfigTransactionFixture(t)
	transactionMergeMihomo = func(_ []byte, _ string) (bool, error) { return true, nil }
	reloadCalls := 0
	transactionReloadMihomo = func() error { reloadCalls++; return nil }
	transactionWriteControllerConfig = func([]byte) error { return nil }

	if err := applyAgentConfigTransaction([]byte("mixed-port: 7899\n"), nil, false, ""); err != nil {
		t.Fatalf("changed config transaction: %v", err)
	}
	if reloadCalls != 1 {
		t.Fatalf("changed Mihomo config must reload exactly once, got %d reloads", reloadCalls)
	}
}


func TestLegacySmartDNSTransactionIsRejectedBeforeMihomoMutation(t *testing.T) {
	if err := applyAgentConfigTransaction([]byte("mixed-port: 7890\n"), []byte("server-name: legacy\n"), true, ""); err == nil {
		t.Fatal("legacy SmartDNS transaction must be rejected")
	}
	if err := applyAgentConfigTransaction([]byte("mixed-port: 7890\n"), nil, true, ""); err == nil {
		t.Fatal("SmartDNS update flag must be rejected")
	}
}
