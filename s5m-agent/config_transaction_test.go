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

func TestSmartDNSPerClientReplayProbeRequiresFreshHostAndAgentProof(t *testing.T) {
	contract := smartDNSPerClientIngressContract{
		Version: smartDNSPerClientIngressContractVersion,
		Ready: true,
		IPv4Address: "172.31.10.2",
		ClientCIDRs: []string{"192.168.50.0/24"},
	}
	attestation := smartDNSHostIngressAttestation{
		Version: smartDNSHostIngressAttestationVersion,
		UpdatedAt: time.Now().Unix(),
		Interface: "eth0",
		IPv4Address: "172.31.10.2",
		ClientCIDRs: []string{"192.168.50.0/24"},
		SourceIPPreserved: true,
		FirewallReady: true,
		FirewallPersistent: true,
		UDPReady: true,
		TCPReady: true,
	}
	observation := smartDNSIngressObservation{AddressInterfaces: map[string]string{"172.31.10.2": "eth1"}}
	data := []byte("contract-bound per-client SmartDNS config")
	probeCalls := 0
	probe := smartDNSPerClientReplayProbe(
		data,
		contract,
		func() (smartDNSHostIngressAttestation, error) { return attestation, nil },
		func() (smartDNSIngressObservation, error) { return observation, nil },
		func(got []byte, gotAttestation smartDNSHostIngressAttestation) bool {
			probeCalls++
			return bytes.Equal(got, data) && gotAttestation.IPv4Address == contract.IPv4Address
		},
	)
	if !probe() || probeCalls != 1 {
		t.Fatal("healthy per-client replay must use the contract-aware DNS probe")
	}

	attestation.SourceIPPreserved = false
	if probe() {
		t.Fatal("per-client replay must fail when fresh host source-IP proof is absent")
	}
	attestation.SourceIPPreserved = true
	observation.AddressInterfaces = map[string]string{}
	if probe() {
		t.Fatal("per-client replay must fail when the attested ingress IP is absent from Agent interfaces")
	}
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
	if _, err := os.Stat(filepath.Join(dir, "config.yaml.previous")); err != nil {
		t.Fatalf("Mihomo rollback copy should remain available after failed transaction: %v", err)
	}
}

func TestConfigTransactionRestoresSmartDNSAndManagedCIDRsWhenDNSHealthFails(t *testing.T) {
	dir, _ := setupConfigTransactionFixture(t)
	transactionSmartDNSProcessRunning = func() bool { return true }
	reloadCalls := 0
	transactionMergeMihomo = func(_ []byte, _ string) (bool, error) {
		if err := atomicWriteFile(mihomoConfigPath(), []byte("candidate-mihomo"), 0600); err != nil {
			return false, err
		}
		if err := atomicWriteFile(managedRouteCIDRsPath(), []byte("[\"203.0.113.30/32\"]"), 0600); err != nil {
			return false, err
		}
		return true, nil
	}
	transactionReloadMihomo = func() error { reloadCalls++; return nil }
	transactionApplySmartDNS = func(data []byte, cleanup bool) (string, error) {
		if cleanup {
			t.Fatal("joint transaction must retain SmartDNS backup until joint commit")
		}
		return "", atomicWriteFile(smartDNSConfigPath, data, 0600)
	}
	healthCalls := 0
	transactionWaitSmartDNSHealthy = func(time.Duration) bool {
		healthCalls++
		return healthCalls > 1 // candidate fails, restored configuration passes
	}
	restarts := 0
	transactionRestartSmartDNS = func() error { restarts++; return nil }

	err := applyAgentConfigTransaction([]byte("mixed-port: 7890\n"), []byte("candidate-smartdns"), true, "")
	if err == nil {
		t.Fatal("expected injected SmartDNS health-check failure")
	}
	if got := configTransactionRollbackState(err); got != "succeeded" {
		t.Fatalf("actual joint rollback must report succeeded after restoring SmartDNS and Mihomo: got %q, err=%v", got, err)
	}
	for name, want := range map[string][]byte{
		"config.yaml":                  []byte("old-mihomo"),
		"controller-route-cidrs.json":  []byte("[\"192.0.2.10/32\"]"),
		"controller-config.yaml":       []byte("old-controller-hash"),
		"smartdns.conf":                []byte("old-smartdns"),
	} {
		got, readErr := os.ReadFile(filepath.Join(dir, name))
		if readErr != nil {
			t.Fatalf("read %s: %v", name, readErr)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s not restored: got %q want %q", name, got, want)
		}
	}
	if reloadCalls != 2 {
		t.Fatalf("expected candidate and rollback Mihomo reloads, got %d", reloadCalls)
	}
	if healthCalls != 2 || restarts != 1 {
		t.Fatalf("expected failed candidate DNS check plus successful rollback check; health=%d restarts=%d", healthCalls, restarts)
	}
	if _, err := os.Stat(filepath.Join(dir, "smartdns.conf.previous")); err != nil {
		t.Fatalf("SmartDNS rollback copy should remain available after failed transaction: %v", err)
	}
}


func TestConfigTransactionPreservesPreexistingStoppedSmartDNSOnRollback(t *testing.T) {
	_, _ = setupConfigTransactionFixture(t)
	// This models a resolver already held down by the fail-closed proxy-egress
	// gate before the config transaction starts.
	transactionSmartDNSProcessRunning = func() bool { return false }
	transactionMergeMihomo = func(_ []byte, _ string) (bool, error) { return false, nil }
	transactionReloadMihomo = func() error { return nil }
	transactionApplySmartDNS = func([]byte, bool) (string, error) {
		return "", errors.New("SmartDNS 配置文件已是目标版本，但 UDP/TCP DNS 健康检查失败")
	}
	transactionRestartSmartDNS = func() error {
		t.Fatal("rollback must not restart SmartDNS that was already stopped before the transaction")
		return nil
	}
	transactionStopSmartDNS = func() error {
		t.Fatal("rollback must not stop a resolver that remains stopped")
		return nil
	}
	transactionWaitSmartDNSHealthy = func(time.Duration) bool {
		t.Fatal("a deliberately stopped fail-closed resolver must not be reported DNS-healthy")
		return false
	}

	err := applyAgentConfigTransaction([]byte("mixed-port: 7891\n"), []byte("smartdns-candidate"), true, "")
	if err == nil || !strings.Contains(err.Error(), "UDP/TCP DNS 健康检查失败") {
		t.Fatalf("transaction must still report the candidate as not ready, got %v", err)
	}
	if got := configTransactionRollbackState(err); got != "succeeded" {
		t.Fatalf("restoring the prior stopped state must count as a successful rollback, got %q: %v", got, err)
	}
	if _, statErr := os.Stat(configTransactionRecoveryPath()); !os.IsNotExist(statErr) {
		t.Fatalf("successful restoration must not strand the recovery journal, stat error=%v", statErr)
	}
}

func TestConfigTransactionReportsSmartDNSRollbackRestartFailure(t *testing.T) {
	_, _ = setupConfigTransactionFixture(t)
	transactionSmartDNSProcessRunning = func() bool { return true }
	transactionMergeMihomo = func(_ []byte, _ string) (bool, error) { return true, nil }
	transactionReloadMihomo = func() error { return nil }
	transactionApplySmartDNS = func(data []byte, _ bool) (string, error) {
		return "", atomicWriteFile(smartDNSConfigPath, data, 0600)
	}
	healthCalls := 0
	transactionWaitSmartDNSHealthy = func(time.Duration) bool {
		healthCalls++
		return false // candidate fails; rollback restart must still be attempted
	}
	restartCalls := 0
	transactionRestartSmartDNS = func() error {
		restartCalls++
		return errors.New("injected SmartDNS restart failure")
	}

	err := applyAgentConfigTransaction([]byte("mixed-port: 7891\n"), []byte("smartdns-candidate"), true, "")
	if err == nil {
		t.Fatal("expected rollback restart failure to be returned")
	}
	if got := configTransactionRollbackState(err); got != "failed" {
		t.Fatalf("actual rollback must report failed when restoring SmartDNS restart fails: got %q, err=%v", got, err)
	}
	if !strings.Contains(err.Error(), "重启回滚后的 SmartDNS 失败") {
		t.Fatalf("error should identify SmartDNS rollback restart failure, got: %v", err)
	}
	if restartCalls != 1 {
		t.Fatalf("expected one rollback restart attempt, got %d", restartCalls)
	}
	if healthCalls != 1 {
		t.Fatalf("must not probe health after restart failed, got %d probes", healthCalls)
	}
}

func TestConfigTransactionKeepsBackupWhenCleanupFailsAfterHealthyCommit(t *testing.T) {
	dir, _ := setupConfigTransactionFixture(t)
	transactionMergeMihomo = func(_ []byte, _ string) (bool, error) { return false, nil }
	transactionReloadMihomo = func() error { return nil }
	transactionWaitSmartDNSHealthy = func(time.Duration) bool { return true }
	transactionWriteControllerConfig = func([]byte) error { return nil }

	var cleanupAttempts int
	transactionRemoveBackup = func(path string) error {
		if path == smartDNSConfigPath {
			cleanupAttempts++
			return errors.New("injected directory sync failure")
		}
		return removeTransactionBackup(path)
	}

	err := applyAgentConfigTransaction([]byte("mixed-port: 7891\n"), nil, false, "")
	if err != nil {
		t.Fatalf("healthy joint commit must not be reported as failed solely because cleanup failed: %v", err)
	}
	if cleanupAttempts != 1 {
		t.Fatalf("expected SmartDNS backup cleanup attempt, got %d", cleanupAttempts)
	}
	if _, err := os.Stat(filepath.Join(dir, "smartdns.conf.previous")); err != nil {
		t.Fatalf("failed cleanup must retain SmartDNS recovery copy: %v", err)
	}
	journalPath := configTransactionRecoveryPath()
	if _, err := os.Stat(journalPath); err != nil {
		t.Fatalf("failed backup cleanup must retain committed recovery journal: %v", err)
	}

	// A later startup must retry the committed cleanup and remove both the
	// stale sidecar and its journal without rolling back the healthy config.
	transactionRemoveBackup = removeTransactionBackup
	if err := recoverInterruptedConfigTransactionWithRuntimeChecks(false); err != nil {
		t.Fatalf("retry committed transaction cleanup on startup: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "smartdns.conf.previous")); !os.IsNotExist(err) {
		t.Fatalf("startup cleanup should remove retained SmartDNS backup, Lstat error=%v", err)
	}
	if _, err := os.Lstat(journalPath); !os.IsNotExist(err) {
		t.Fatalf("startup cleanup should remove committed journal after backups, Lstat error=%v", err)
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
	if err == nil || !strings.Contains(err.Error(), "保存 managed CIDR 事务回滚点失败") {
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


func TestFallbackTransitionDoesNotRequireHealthyOldSmartDNS(t *testing.T) {
	_, _ = setupConfigTransactionFixture(t)
	oldDisabledPath := smartDNSDisabledPath
	smartDNSDisabledPath = filepath.Join(t.TempDir(), "smartdns.disabled")
	t.Cleanup(func() { smartDNSDisabledPath = oldDisabledPath })
	// The real disable transition reaches the fallback transaction before it
	// writes the durable disabled marker. The old SmartDNS daemon may already
	// be broken; that must not prevent committing a healthy Mihomo fallback.
	transactionMergeMihomo = func(_ []byte, _ string) (bool, error) { return false, nil }
	transactionReloadMihomo = func() error { return nil }
	transactionWriteControllerConfig = func([]byte) error { return nil }
	// The test isolates the old SmartDNS health dependency; the fallback DNS
	// probe is a separate safety gate and is stubbed as healthy here.
	transactionProbeMihomoDNS = func([]byte) bool { return true }
	waitCalls, restartCalls := 0, 0
	transactionWaitSmartDNSHealthy = func(time.Duration) bool { waitCalls++; return false }
	transactionRestartSmartDNS = func() error { restartCalls++; return nil }
	if err := applyAgentConfigTransactionWithFallbackProbe([]byte("mixed-port: 7895\n"), nil, false, "", true); err != nil {
		t.Fatalf("fallback transition must not depend on old SmartDNS health: %v", err)
	}
	if waitCalls != 0 || restartCalls != 0 {
		t.Fatalf("fallback transition must not probe/restart old SmartDNS: waits=%d restarts=%d", waitCalls, restartCalls)
	}
}

func TestConfigTransactionSkipsSmartDNSHealthWhenExplicitlyDisabled(t *testing.T) {
	_, _ = setupConfigTransactionFixture(t)
	oldDisabledPath := smartDNSDisabledPath
	smartDNSDisabledPath = filepath.Join(t.TempDir(), "smartdns.disabled")
	t.Cleanup(func() { smartDNSDisabledPath = oldDisabledPath })
	if err := persistSmartDNSDisabled(true); err != nil { t.Fatal(err) }
	transactionMergeMihomo = func(_ []byte, _ string) (bool, error) { return false, nil }
	transactionReloadMihomo = func() error { return nil }
	transactionWriteControllerConfig = func([]byte) error { return nil }
	waitCalls, restartCalls := 0, 0
	transactionWaitSmartDNSHealthy = func(time.Duration) bool { waitCalls++; return false }
	transactionRestartSmartDNS = func() error { restartCalls++; return nil }
	if err := applyAgentConfigTransaction([]byte("mixed-port: 7895\n"), nil, false, ""); err != nil {
		t.Fatalf("disabled SmartDNS must not block Mihomo fallback config transaction: %v", err)
	}
	if waitCalls != 0 || restartCalls != 0 {
		t.Fatalf("disabled SmartDNS must not be health-checked/restarted: waits=%d restarts=%d", waitCalls, restartCalls)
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



func TestEnsureSmartDNSServiceStartedRecoversAlreadyEnabledService(t *testing.T) {
	oldStart, oldStop, oldPath := smartDNSServiceStart, smartDNSServiceStop, smartDNSDisabledPath
	smartDNSDisabledPath = filepath.Join(t.TempDir(), "smartdns.disabled")
	startCalls, stopCalls := 0, 0
	smartDNSServiceStart = func() error { startCalls++; return nil }
	smartDNSServiceStop = func() error { stopCalls++; return nil }
	t.Cleanup(func() {
		smartDNSServiceStart, smartDNSServiceStop, smartDNSDisabledPath = oldStart, oldStop, oldPath
	})

	if err := ensureSmartDNSServiceStarted(true); err != nil {
		t.Fatalf("ensure already-enabled service: %v", err)
	}
	if startCalls != 1 || stopCalls != 0 {
		t.Fatalf("expected s6 start to be requested once without stop; starts=%d stops=%d", startCalls, stopCalls)
	}
	if _, err := os.Lstat(smartDNSDisabledPath); !os.IsNotExist(err) {
		t.Fatalf("already-enabled state must not create disabled marker, lstat err=%v", err)
	}
}

func TestEnsureSmartDNSServiceStartedRestartsDisabledWaiter(t *testing.T) {
	oldStart, oldRestart, oldStop, oldPath := smartDNSServiceStart, smartDNSServiceRestart, smartDNSServiceStop, smartDNSDisabledPath
	smartDNSDisabledPath = filepath.Join(t.TempDir(), "smartdns.disabled")
	if err := persistSmartDNSDisabled(true); err != nil {
		t.Fatalf("persist disabled marker: %v", err)
	}
	startCalls, restartCalls := 0, 0
	smartDNSServiceStart = func() error { startCalls++; return nil }
	smartDNSServiceRestart = func() error {
		restartCalls++
		if _, err := os.Lstat(smartDNSDisabledPath); !os.IsNotExist(err) {
			t.Fatalf("restart must happen only after disabled marker is removed, lstat err=%v", err)
		}
		return nil
	}
	smartDNSServiceStop = func() error { return nil }
	t.Cleanup(func() {
		smartDNSServiceStart, smartDNSServiceRestart, smartDNSServiceStop, smartDNSDisabledPath = oldStart, oldRestart, oldStop, oldPath
	})
	if err := ensureSmartDNSServiceStarted(false); err != nil {
		t.Fatalf("ensure re-enabled service: %v", err)
	}
	if restartCalls != 1 || startCalls != 0 {
		t.Fatalf("first enable must restart the waiting s6 service, not merely start it: restarts=%d starts=%d", restartCalls, startCalls)
	}
}

func TestEnsureSmartDNSServiceStartedRollsBackFailedFirstEnable(t *testing.T) {
	oldStart, oldRestart, oldStop, oldPath := smartDNSServiceStart, smartDNSServiceRestart, smartDNSServiceStop, smartDNSDisabledPath
	smartDNSDisabledPath = filepath.Join(t.TempDir(), "smartdns.disabled")
	startErr := errors.New("simulated s6 restart failure")
	stopCalls := 0
	smartDNSServiceRestart = func() error { return startErr }
	smartDNSServiceStop = func() error { stopCalls++; return nil }
	t.Cleanup(func() {
		smartDNSServiceStart, smartDNSServiceRestart, smartDNSServiceStop, smartDNSDisabledPath = oldStart, oldRestart, oldStop, oldPath
	})

	if err := ensureSmartDNSServiceStarted(false); !errors.Is(err, startErr) {
		t.Fatalf("expected original restart error, got %v", err)
	}
	if stopCalls != 1 {
		t.Fatalf("failed first enable must request service stop, got %d calls", stopCalls)
	}
	if _, statErr := os.Lstat(smartDNSDisabledPath); statErr != nil {
		t.Fatalf("failed first enable must restore persistent disabled marker, lstat err=%v", statErr)
	}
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


func TestSmartDNSDisableTransitionCommitsFallbackBeforeDisabledMarker(t *testing.T) {
	var events []string
	processRunning := true
	err := applyAgentSmartDNSDisableTransition(
		func() error { events = append(events, "fallback-committed-and-probed"); return nil },
		func(disabled bool) error {
			if !disabled { t.Fatalf("disabled marker value = false, want true") }
			events = append(events, "disabled-marker-persisted")
			return nil
		},
		func() error { events = append(events, "service-stop-requested"); return nil },
		func() bool { return processRunning },
		func(timeout time.Duration) bool {
			if timeout != 5*time.Second { t.Fatalf("stop timeout = %s, want 5s", timeout) }
			events = append(events, "service-stop-confirmed")
			processRunning = false
			return true
		},
	)
	if err != nil { t.Fatalf("disable transition: %v", err) }
	want := []string{"fallback-committed-and-probed", "disabled-marker-persisted", "service-stop-requested", "service-stop-confirmed"}
	if strings.Join(events, "|") != strings.Join(want, "|") {
		t.Fatalf("transition order = %#v, want %#v", events, want)
	}
}

func TestSmartDNSDisableTransitionMarkerFailureLeavesFallbackActiveAndServiceRunning(t *testing.T) {
	activeDNS := "smartdns"
	markerErr := errors.New("simulated marker persistence failure")
	stopCalls := 0
	err := applyAgentSmartDNSDisableTransition(
		func() error { activeDNS = "fallback"; return nil },
		func(bool) error { return markerErr },
		func() error { stopCalls++; return nil },
		func() bool { return true },
		func(time.Duration) bool { return false },
	)
	if !errors.Is(err, markerErr) { t.Fatalf("expected marker error, got %v", err) }
	if activeDNS != "fallback" { t.Fatalf("DNS dataplane = %q, want fallback", activeDNS) }
	if stopCalls != 0 { t.Fatalf("service must not stop before marker is durable, calls=%d", stopCalls) }
}

func TestSmartDNSDisableTransitionFallbackFailureDoesNotPersistMarkerOrStop(t *testing.T) {
	fallbackErr := errors.New("simulated fallback probe failure")
	markerCalls, stopCalls := 0, 0
	err := applyAgentSmartDNSDisableTransition(
		func() error { return fallbackErr },
		func(bool) error { markerCalls++; return nil },
		func() error { stopCalls++; return nil },
		func() bool { return true },
		func(time.Duration) bool { return false },
	)
	if !errors.Is(err, fallbackErr) { t.Fatalf("expected fallback error, got %v", err) }
	if markerCalls != 0 || stopCalls != 0 {
		t.Fatalf("fallback failure must not persist disabled marker or stop service: marker=%d stop=%d", markerCalls, stopCalls)
	}
}


func TestRollbackFailedSmartDNSEnableReportsBothCleanupFailures(t *testing.T) {
	startErr := errors.New("simulated start failure")
	markerErr := errors.New("simulated disabled-marker fsync failure")
	stopErr := errors.New("simulated s6 stop failure")
	markerCalls, stopCalls := 0, 0
	err := rollbackFailedSmartDNSEnable(
		startErr,
		func(disabled bool) error {
			markerCalls++
			if !disabled { t.Fatal("rollback must persist disabled=true") }
			return markerErr
		},
		func() error { stopCalls++; return stopErr },
	)
	if !errors.Is(err, startErr) || !errors.Is(err, markerErr) || !errors.Is(err, stopErr) {
		t.Fatalf("initiating and cleanup errors must all be preserved, got %v", err)
	}
	if markerCalls != 1 || stopCalls != 1 {
		t.Fatalf("rollback must attempt both cleanup operations, marker=%d stop=%d", markerCalls, stopCalls)
	}
}

func TestRollbackFailedSmartDNSEnableSurfacesMarkerFailureEvenWhenStopSucceeds(t *testing.T) {
	markerErr := errors.New("simulated marker persistence failure")
	stopCalls := 0
	err := rollbackFailedSmartDNSEnable(
		errors.New("health check failed"),
		func(bool) error { return markerErr },
		func() error { stopCalls++; return nil },
	)
	if !errors.Is(err, markerErr) {
		t.Fatalf("marker persistence failure must not be hidden, got %v", err)
	}
	if stopCalls != 1 {
		t.Fatalf("stop must still be attempted after marker failure, got %d calls", stopCalls)
	}
}


func TestConfigTransactionRestoresAllSnapshotsWhenControllerHashCommitPartiallyFails(t *testing.T) {
	dir, _ := setupConfigTransactionFixture(t)
	transactionSmartDNSProcessRunning = func() bool { return true }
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
	transactionApplySmartDNS = func(data []byte, _ bool) (string, error) {
		if err := atomicWriteFile(smartDNSConfigPath, data, 0600); err != nil {
			return "", err
		}
		return "candidate-sha", nil
	}
	transactionWaitSmartDNSHealthy = func(time.Duration) bool { return true }
	restartCalls := 0
	transactionRestartSmartDNS = func() error { restartCalls++; return nil }
	controllerErr := errors.New("injected controller hash fsync failure after partial write")
	transactionWriteControllerConfig = func(data []byte) error {
		if err := atomicWriteFile(controllerConfigPath(), []byte("partially-written-controller-state"), 0600); err != nil {
			return err
		}
		return controllerErr
	}

	err := applyAgentConfigTransaction([]byte("mixed-port: 7897\n"), []byte("candidate-smartdns"), true, "")
	if !errors.Is(err, controllerErr) {
		t.Fatalf("expected controller commit failure to be preserved, got %v", err)
	}
	for name, want := range map[string][]byte{
		"config.yaml":                 []byte("old-mihomo"),
		"controller-route-cidrs.json": []byte("[\"192.0.2.10/32\"]"),
		"controller-config.yaml":      []byte("old-controller-hash"),
		"smartdns.conf":               []byte("old-smartdns"),
	} {
		got, readErr := os.ReadFile(filepath.Join(dir, name))
		if readErr != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s not restored after controller commit failure: got=%q err=%v want=%q", name, got, readErr, want)
		}
	}
	if restartCalls != 1 {
		t.Fatalf("rollback must restart SmartDNS exactly once after restoring its config, got %d", restartCalls)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "smartdns.conf.previous")); statErr != nil {
		t.Fatalf("SmartDNS recovery sidecar should remain available after rollback: %v", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "config.yaml.previous")); statErr != nil {
		t.Fatalf("Mihomo recovery sidecar should remain available after rollback: %v", statErr)
	}
}

func TestConfigTransactionDoesNotMutateWhenRecoveryJournalCannotBePrepared(t *testing.T) {
	dir, _ := setupConfigTransactionFixture(t)
	oldWriter := transactionWriteRecoveryRecord
	t.Cleanup(func() { transactionWriteRecoveryRecord = oldWriter })
	journalErr := errors.New("injected recovery journal fsync failure")
	transactionWriteRecoveryRecord = func(configTransactionRecoveryRecord) error { return journalErr }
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
	if _, statErr := os.Lstat(configTransactionRecoveryPath()); !os.IsNotExist(statErr) {
		t.Fatalf("failed journal preparation must not leave an active journal: %v", statErr)
	}
}

func TestConfigTransactionRollsBackWhenCommitMarkerCannotBePersisted(t *testing.T) {
	dir, _ := setupConfigTransactionFixture(t)
	oldWriter := transactionWriteRecoveryRecord
	t.Cleanup(func() { transactionWriteRecoveryRecord = oldWriter })
	commitErr := errors.New("injected commit-marker directory fsync failure")
	transactionWriteRecoveryRecord = func(record configTransactionRecoveryRecord) error {
		if record.Phase == "committed" {
			return commitErr
		}
		return writeConfigTransactionRecoveryRecord(record)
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
	if _, statErr := os.Lstat(configTransactionRecoveryPath()); !os.IsNotExist(statErr) {
		t.Fatalf("successful rollback must clear recovery journal: %v", statErr)
	}
}

func TestSmartDNSDisableTransitionTreatsAlreadyStoppedProcessAsSuccess(t *testing.T) {
	stopErr := errors.New("s6 stop raced with process exit")
	stopCalls, waitCalls := 0, 0
	err := applyAgentSmartDNSDisableTransition(
		func() error { return nil },
		func(disabled bool) error {
			if !disabled { t.Fatal("expected disabled marker") }
			return nil
		},
		func() error { stopCalls++; return stopErr },
		func() bool { return false },
		func(time.Duration) bool { waitCalls++; return false },
	)
	if err != nil {
		t.Fatalf("already-exited SmartDNS process should make disable successful: %v", err)
	}
	if stopCalls != 1 || waitCalls != 0 {
		t.Fatalf("expected one stop attempt and no wait after process already exited; stop=%d wait=%d", stopCalls, waitCalls)
	}
}

func TestSmartDNSDisableTransitionReportsStopFailureWhileProcessStillRuns(t *testing.T) {
	stopErr := errors.New("s6 stop command failed")
	waitCalls := 0
	err := applyAgentSmartDNSDisableTransition(
		func() error { return nil },
		func(bool) error { return nil },
		func() error { return stopErr },
		func() bool { return true },
		func(time.Duration) bool { waitCalls++; return true },
	)
	if !errors.Is(err, stopErr) || !strings.Contains(err.Error(), "进程仍在运行") {
		t.Fatalf("must report stop failure while SmartDNS remains alive, got %v", err)
	}
	if waitCalls != 0 {
		t.Fatalf("must not wait after stop command itself failed, got %d waits", waitCalls)
	}
}

func TestSmartDNSDisableTransitionReportsStopTimeoutAfterSuccessfulStopRequest(t *testing.T) {
	waitCalls := 0
	err := applyAgentSmartDNSDisableTransition(
		func() error { return nil },
		func(bool) error { return nil },
		func() error { return nil },
		func() bool { return true },
		func(timeout time.Duration) bool {
			waitCalls++
			if timeout != 5*time.Second { t.Fatalf("stop timeout = %s, want 5s", timeout) }
			return false
		},
	)
	if err == nil || !strings.Contains(err.Error(), "5 秒内仍未退出") {
		t.Fatalf("must report process that survives stop timeout, got %v", err)
	}
	if waitCalls != 1 {
		t.Fatalf("expected exactly one bounded stop wait, got %d", waitCalls)
	}
}

func TestSmartDNSDisableTransitionRejectsMissingDependenciesBeforeMutation(t *testing.T) {
	markerCalls, stopCalls := 0, 0
	err := applyAgentSmartDNSDisableTransition(
		nil,
		func(bool) error { markerCalls++; return nil },
		func() error { stopCalls++; return nil },
		func() bool { return true },
		func(time.Duration) bool { return true },
	)
	if err == nil || !strings.Contains(err.Error(), "缺少必要操作") {
		t.Fatalf("expected missing-dependency error, got %v", err)
	}
	if markerCalls != 0 || stopCalls != 0 {
		t.Fatalf("missing dependency must fail before mutation: marker=%d stop=%d", markerCalls, stopCalls)
	}
}



func TestPerClientTransactionRestartsRestoredSmartDNSAfterPostApplyFailure(t *testing.T) {
	dir, _ := setupConfigTransactionFixture(t)
	transactionSmartDNSProcessRunning = func() bool { return true }
	oldDisabledPath := smartDNSDisabledPath
	smartDNSDisabledPath = filepath.Join(dir, "smartdns.disabled")
	t.Cleanup(func() { smartDNSDisabledPath = oldDisabledPath })

	oldConfig := []byte("proxy-server socks5://127.0.0.1:15000 -name s5m-smartdns-15000\n")
	if err := os.WriteFile(smartDNSConfigPath, oldConfig, 0600); err != nil {
		t.Fatal(err)
	}
	transactionMergeMihomo = func(_ []byte, _ string) (bool, error) { return false, nil }
	transactionReloadMihomo = func() error { return nil }
	transactionWaitSmartDNSHealthy = func(time.Duration) bool {
		t.Fatal("per-client rollback must use its contract-aware health probe")
		return false
	}
	restartCalls, perClientHealthCalls := 0, 0
	transactionRestartSmartDNS = func() error { restartCalls++; return nil }
	transactionReadSmartDNSHostIngressAttestation = func() (smartDNSHostIngressAttestation, error) {
		return smartDNSHostIngressAttestation{
			Version: 1, UpdatedAt: time.Now().Unix(), Interface: "eth1",
			IPv4Address: "172.31.10.2", ClientCIDRs: []string{"192.168.50.0/24"},
			SourceIPPreserved: true, FirewallReady: true, FirewallPersistent: true,
			UDPReady: true, TCPReady: true,
		}, nil
	}
	transactionWaitSmartDNSPerClientHealthy = func(data []byte, attestation smartDNSHostIngressAttestation, timeout time.Duration) bool {
		perClientHealthCalls++
		if !bytes.Equal(data, oldConfig) {
			t.Fatalf("rollback probe received %q, want restored old config %q", data, oldConfig)
		}
		if attestation.IPv4Address != "172.31.10.2" || timeout != 5*time.Second {
			t.Fatalf("rollback probe received wrong attestation/timeout: %#v %s", attestation, timeout)
		}
		return true
	}

	applySmartDNS := func(data []byte, cleanup bool) (string, error) {
		if cleanup {
			t.Fatal("joint transaction must retain the SmartDNS backup until commit")
		}
		return "", atomicWriteFile(smartDNSConfigPath, data, 0600)
	}
	postApplyFailure := errors.New("injected ingress proof expiry")
	err := applyAgentConfigTransactionWithSmartDNSApply(
		[]byte("candidate-mihomo"), []byte("candidate-smartdns"), true, "",
		false, []byte("candidate-mihomo"), true, applySmartDNS,
		func() error { return postApplyFailure },
	)
	if !errors.Is(err, postApplyFailure) {
		t.Fatalf("expected post-apply ingress failure, got %v", err)
	}
	got, readErr := os.ReadFile(smartDNSConfigPath)
	if readErr != nil || !bytes.Equal(got, oldConfig) {
		t.Fatalf("old SmartDNS config was not restored: got=%q err=%v", got, readErr)
	}
	if restartCalls != 1 || perClientHealthCalls != 1 {
		t.Fatalf("per-client rollback must restart and verify restored config: restarts=%d perClientHealth=%d", restartCalls, perClientHealthCalls)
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
