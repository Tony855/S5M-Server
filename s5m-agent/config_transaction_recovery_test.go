package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
	"strings"
)

func writeRecoveryFixtureFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestRecoverInterruptedConfigTransactionRestoresAllSnapshots(t *testing.T) {
	dir, _ := setupConfigTransactionFixture(t)
	transactionReloadMihomo = func() error { return nil }
	transactionRestartSmartDNS = func() error { return nil }
	transactionWaitSmartDNSHealthy = func(time.Duration) bool { return true }
	old := configTransactionRecoveryRecord{
		Version: 1, Phase: "prepared",
		SmartDNS: transactionRecoveryFile{Data: []byte("old-smartdns"), Existed: true},
		Mihomo: transactionRecoveryFile{Data: []byte("old-mihomo"), Existed: true},
		ManagedRoutes: transactionRecoveryFile{Data: []byte("old-routes"), Existed: true},
		Controller: transactionRecoveryFile{Data: []byte("old-controller-hash"), Existed: true},
	}
	for name, data := range map[string][]byte{
		"smartdns.conf": []byte("candidate-smartdns"),
		"config.yaml": []byte("candidate-mihomo"),
		"controller-route-cidrs.json": []byte("candidate-routes"),
		"controller-config.yaml": []byte("candidate-controller-hash"),
	} {
		writeRecoveryFixtureFile(t, filepath.Join(dir, name), data)
	}
	if err := writeConfigTransactionRecoveryRecord(old); err != nil {
		t.Fatalf("write recovery journal: %v", err)
	}
	if err := os.WriteFile(bootstrapDNSConfigPath(), []byte("candidate-bootstrap-dns"), 0600); err != nil {
		t.Fatal(err)
	}

	if err := recoverInterruptedConfigTransaction(); err != nil {
		t.Fatalf("recover interrupted transaction: %v", err)
	}
	for name, want := range map[string][]byte{
		"smartdns.conf": []byte("old-smartdns"),
		"config.yaml": []byte("old-mihomo"),
		"controller-route-cidrs.json": []byte("old-routes"),
		"controller-config.yaml": []byte("old-controller-hash"),
	} {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s = %q, err=%v; want %q", name, got, err, want)
		}
	}
	gotBootstrap, bootstrapErr := os.ReadFile(bootstrapDNSConfigPath())
	if bootstrapErr != nil || string(gotBootstrap) != "candidate-bootstrap-dns" {
		t.Fatalf("legacy v1 journal must not alter Bootstrap DNS LKG: got=%q err=%v", gotBootstrap, bootstrapErr)
	}
	if _, err := os.Lstat(configTransactionRecoveryPath()); !os.IsNotExist(err) {
		t.Fatalf("recovery journal should be removed after successful recovery: %v", err)
	}
}

func TestRecoverCommittedConfigTransactionKeepsNewStateAndCleansJournal(t *testing.T) {
	dir, _ := setupConfigTransactionFixture(t)
	transactionReloadMihomo = func() error { t.Fatal("committed transaction must not roll back/reload"); return nil }
	record := configTransactionRecoveryRecord{
		Version: 1, Phase: "committed",
		SmartDNS: transactionRecoveryFile{},
		Mihomo: transactionRecoveryFile{Data: []byte("old-mihomo"), Existed: true},
		ManagedRoutes: transactionRecoveryFile{Data: []byte("old-routes"), Existed: true},
		Controller: transactionRecoveryFile{Data: []byte("old-controller-hash"), Existed: true},
	}
	writeRecoveryFixtureFile(t, filepath.Join(dir, "config.yaml"), []byte("committed-mihomo"))
	if err := writeConfigTransactionRecoveryRecord(record); err != nil {
		t.Fatal(err)
	}
	if err := recoverInterruptedConfigTransaction(); err != nil {
		t.Fatalf("clean committed transaction journal: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "config.yaml"))
	if err != nil || string(got) != "committed-mihomo" {
		t.Fatalf("committed config changed: %q, err=%v", got, err)
	}
	if _, err := os.Lstat(configTransactionRecoveryPath()); !os.IsNotExist(err) {
		t.Fatalf("committed journal should be removed: %v", err)
	}
}

func TestRecoverInterruptedConfigTransactionRetainsJournalOnRestoreFailure(t *testing.T) {
	dir, _ := setupConfigTransactionFixture(t)
	transactionReloadMihomo = func() error { return nil }
	if err := os.Remove(filepath.Join(dir, "config.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "config.yaml"), 0700); err != nil {
		t.Fatal(err)
	}
	record := configTransactionRecoveryRecord{
		Version: 1, Phase: "prepared",
		SmartDNS: transactionRecoveryFile{},
		Mihomo: transactionRecoveryFile{Data: []byte("old-mihomo"), Existed: true},
		ManagedRoutes: transactionRecoveryFile{Data: []byte("old-routes"), Existed: true},
		Controller: transactionRecoveryFile{Data: []byte("old-controller-hash"), Existed: true},
	}
	if err := writeConfigTransactionRecoveryRecord(record); err != nil {
		t.Fatal(err)
	}
	if err := recoverInterruptedConfigTransaction(); err == nil {
		t.Fatal("expected restore failure for directory at Mihomo config path")
	}
	if _, err := os.Stat(configTransactionRecoveryPath()); err != nil {
		t.Fatalf("recovery journal must remain for retry: %v", err)
	}
}

func TestRecoverInterruptedConfigTransactionRetainsJournalWhenManagedRoutesRestoreFails(t *testing.T) {
	_, _ = setupConfigTransactionFixture(t)
	oldRestore := transactionRestoreFileSnapshot
	oldReload := transactionReloadMihomo
	t.Cleanup(func() { transactionRestoreFileSnapshot = oldRestore; transactionReloadMihomo = oldReload })
	managedPath := managedRouteCIDRsPath()
	restoreErr := fmt.Errorf("injected managed routes restore failure")
	transactionRestoreFileSnapshot = func(path string, data []byte, existed bool) error {
		if path == managedPath {
			return restoreErr
		}
		return restoreFileSnapshot(path, data, existed)
	}
	transactionReloadMihomo = func() error { t.Fatal("runtime reload must not run after partial restore"); return nil }
	record := configTransactionRecoveryRecord{
		Version: 1, Phase: "prepared",
		SmartDNS: transactionRecoveryFile{},
		Mihomo: transactionRecoveryFile{Data: []byte("previous-mihomo"), Existed: true},
		ManagedRoutes: transactionRecoveryFile{Data: []byte("previous-routes"), Existed: true},
		Controller: transactionRecoveryFile{Data: []byte("previous-controller"), Existed: true},
	}
	if err := writeConfigTransactionRecoveryRecord(record); err != nil { t.Fatal(err) }
	if err := recoverInterruptedConfigTransaction(); err == nil {
		t.Fatal("expected managed routes restore failure")
	}
	got, err := os.ReadFile(mihomoConfigPath())
	if err != nil || string(got) != "previous-mihomo" {
		t.Fatalf("independent Mihomo snapshot should still be restored: %q, err=%v", got, err)
	}
	if _, err := os.Stat(configTransactionRecoveryPath()); err != nil {
		t.Fatalf("journal must remain so failed managed routes restore can retry: %v", err)
	}
}


func TestRecoverInterruptedConfigTransactionRetainsJournalWhenControllerRestoreFails(t *testing.T) {
	dir, _ := setupConfigTransactionFixture(t)
	oldRestore := transactionRestoreFileSnapshot
	t.Cleanup(func() { transactionRestoreFileSnapshot = oldRestore })
	controllerPath := controllerConfigPath()
	restoreErr := errors.New("injected controller hash restore failure")
	transactionRestoreFileSnapshot = func(path string, data []byte, existed bool) error {
		if path == controllerPath {
			return restoreErr
		}
		return restoreFileSnapshot(path, data, existed)
	}

	record := configTransactionRecoveryRecord{
		Version: 1, Phase: "prepared",
		SmartDNS: transactionRecoveryFile{Data: []byte("previous-smartdns"), Existed: true},
		Mihomo: transactionRecoveryFile{Data: []byte("previous-mihomo"), Existed: true},
		ManagedRoutes: transactionRecoveryFile{Data: []byte("previous-routes"), Existed: true},
		Controller: transactionRecoveryFile{Data: []byte("previous-controller"), Existed: true},
	}
	for name, data := range map[string][]byte{
		"smartdns.conf": []byte("candidate-smartdns"),
		"config.yaml": []byte("candidate-mihomo"),
		"controller-route-cidrs.json": []byte("candidate-routes"),
		"controller-config.yaml": []byte("candidate-controller"),
	} {
		writeRecoveryFixtureFile(t, filepath.Join(dir, name), data)
	}
	if err := writeConfigTransactionRecoveryRecord(record); err != nil {
		t.Fatal(err)
	}

	err := recoverInterruptedConfigTransactionBeforeServices()
	if !errors.Is(err, restoreErr) {
		t.Fatalf("expected controller restore failure, got %v", err)
	}
	for name, want := range map[string]string{
		"smartdns.conf": "previous-smartdns",
		"config.yaml": "previous-mihomo",
		"controller-route-cidrs.json": "previous-routes",
		"controller-config.yaml": "candidate-controller",
	} {
		got, readErr := os.ReadFile(filepath.Join(dir, name))
		if readErr != nil || string(got) != want {
			t.Fatalf("%s = %q, err=%v; want %q", name, got, readErr, want)
		}
	}
	if _, statErr := os.Stat(configTransactionRecoveryPath()); statErr != nil {
		t.Fatalf("journal must remain so controller restore can retry: %v", statErr)
	}
}


func TestRecoverCommittedConfigTransactionRetainsJournalWhenBackupCleanupFails(t *testing.T) {
	_, _ = setupConfigTransactionFixture(t)
	oldRemove := transactionRemoveBackup
	t.Cleanup(func() { transactionRemoveBackup = oldRemove })
	cleanupErr := errors.New("injected transaction backup cleanup failure")
	calls := 0
	transactionRemoveBackup = func(string) error {
		calls++
		return cleanupErr
	}
	record := configTransactionRecoveryRecord{
		Version: 1, Phase: "committed",
		SmartDNS: transactionRecoveryFile{},
		Mihomo: transactionRecoveryFile{Data: []byte("old-mihomo"), Existed: true},
		ManagedRoutes: transactionRecoveryFile{Data: []byte("old-routes"), Existed: true},
		Controller: transactionRecoveryFile{Data: []byte("old-controller"), Existed: true},
	}
	if err := writeConfigTransactionRecoveryRecord(record); err != nil {
		t.Fatal(err)
	}
	err := recoverInterruptedConfigTransaction()
	if !errors.Is(err, cleanupErr) {
		t.Fatalf("expected backup cleanup failure, got %v", err)
	}
	if calls != 1 {
		t.Fatalf("cleanup should stop at first failed backup so retry can resume safely, calls=%d", calls)
	}
	if _, statErr := os.Stat(configTransactionRecoveryPath()); statErr != nil {
		t.Fatalf("committed journal must remain until every backup is cleaned: %v", statErr)
	}
}

func TestReadConfigTransactionRecoveryRecordRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MIHOMO_HOME", dir)
	target := filepath.Join(dir, "operator-state")
	writeRecoveryFixtureFile(t, target, []byte("malformed"))
	if err := os.Symlink(target, configTransactionRecoveryPath()); err != nil {
		t.Fatal(err)
	}
	if _, err := readConfigTransactionRecoveryRecord(); err == nil {
		t.Fatal("symlink recovery journal must be rejected")
	}
}


func TestPreServiceRecoveryRestoresFilesWithoutRuntimeReload(t *testing.T) {
	dir, _ := setupConfigTransactionFixture(t)
	transactionReloadMihomo = func() error { t.Fatal("Mihomo is not started during cont-init"); return nil }
	transactionRestartSmartDNS = func() error { t.Fatal("SmartDNS is not started during cont-init"); return nil }
	record := configTransactionRecoveryRecord{
		Version: 1, Phase: "prepared",
		SmartDNS: transactionRecoveryFile{Data: []byte("old-smartdns"), Existed: true},
		Mihomo: transactionRecoveryFile{Data: []byte("old-mihomo"), Existed: true},
		ManagedRoutes: transactionRecoveryFile{Data: []byte("old-routes"), Existed: true},
		Controller: transactionRecoveryFile{Data: []byte("old-controller-hash"), Existed: true},
	}
	writeRecoveryFixtureFile(t, filepath.Join(dir, "config.yaml"), []byte("candidate-mihomo"))
	writeRecoveryFixtureFile(t, filepath.Join(dir, "smartdns.conf"), []byte("candidate-smartdns"))
	if err := writeConfigTransactionRecoveryRecord(record); err != nil {
		t.Fatal(err)
	}
	if err := recoverInterruptedConfigTransactionBeforeServices(); err != nil {
		t.Fatalf("pre-service recovery: %v", err)
	}
	for name, want := range map[string]string{
		"config.yaml": "old-mihomo",
		"smartdns.conf": "old-smartdns",
		"controller-route-cidrs.json": "old-routes",
		"controller-config.yaml": "old-controller-hash",
	} {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(got) != want {
			t.Fatalf("%s = %q, err=%v; want %q", name, got, err, want)
		}
	}
	if _, err := os.Lstat(configTransactionRecoveryPath()); !os.IsNotExist(err) {
		t.Fatalf("journal should be removed after durable pre-service restore: %v", err)
	}
}

func TestRecoverInterruptedConfigTransactionRetainsJournalWhenSmartDNSDirectorySyncFails(t *testing.T) {
	dir, _ := setupConfigTransactionFixture(t)
	oldSync := smartDNSDirectorySync
	oldReload := transactionReloadMihomo
	oldRestart := transactionRestartSmartDNS
	oldWait := transactionWaitSmartDNSHealthy
	t.Cleanup(func() {
		smartDNSDirectorySync = oldSync
		transactionReloadMihomo = oldReload
		transactionRestartSmartDNS = oldRestart
		transactionWaitSmartDNSHealthy = oldWait
	})
	syncErr := errors.New("injected SmartDNS directory fsync failure")
	smartDNSDirectorySync = func(string) error { return syncErr }
	restartCalls := 0
	transactionRestartSmartDNS = func() error { restartCalls++; return nil }
	transactionWaitSmartDNSHealthy = func(time.Duration) bool { return true }
	transactionReloadMihomo = func() error { return nil }

	record := configTransactionRecoveryRecord{
		Version: 1, Phase: "prepared",
		SmartDNS: transactionRecoveryFile{Data: []byte("old-smartdns"), Existed: true},
		Mihomo: transactionRecoveryFile{Data: []byte("old-mihomo"), Existed: true},
		ManagedRoutes: transactionRecoveryFile{Data: []byte("old-routes"), Existed: true},
		Controller: transactionRecoveryFile{Data: []byte("old-controller-hash"), Existed: true},
	}
	writeRecoveryFixtureFile(t, filepath.Join(dir, "smartdns.conf"), []byte("candidate-smartdns"))
	if err := writeConfigTransactionRecoveryRecord(record); err != nil {
		t.Fatal(err)
	}

	err := recoverInterruptedConfigTransaction()
	if !errors.Is(err, syncErr) {
		t.Fatalf("expected durability warning, got %v", err)
	}
	if restartCalls != 1 {
		t.Fatalf("restored SmartDNS bytes must be restarted and health-checked, calls=%d", restartCalls)
	}
	if _, statErr := os.Stat(configTransactionRecoveryPath()); statErr != nil {
		t.Fatalf("journal must remain until directory sync succeeds: %v", statErr)
	}
	got, readErr := os.ReadFile(filepath.Join(dir, "smartdns.conf"))
	if readErr != nil || string(got) != "old-smartdns" {
		t.Fatalf("SmartDNS bytes were not restored: %q err=%v", got, readErr)
	}
}


func TestConfigTransactionRecoverySubprocessHelper(t *testing.T) {
	if os.Getenv("S5M_TEST_CONFIG_RECOVERY_CHILD") != "1" {
		return
	}
	smartDNSConfigPath = filepath.Join(mihomoHome(), "smartdns.conf")
	if err := recoverInterruptedConfigTransactionBeforeServices(); err != nil {
		t.Fatalf("subprocess startup recovery: %v", err)
	}
}

func TestConfigTransactionRecoverySurvivesAgentProcessRestart(t *testing.T) {
	dir, _ := setupConfigTransactionFixture(t)
	record := configTransactionRecoveryRecord{
		Version: 1, Phase: "prepared",
		SmartDNS: transactionRecoveryFile{Data: []byte("pre-crash-smartdns"), Existed: true},
		Mihomo: transactionRecoveryFile{Data: []byte("pre-crash-mihomo"), Existed: true},
		ManagedRoutes: transactionRecoveryFile{Data: []byte("pre-crash-routes"), Existed: true},
		Controller: transactionRecoveryFile{Data: []byte("pre-crash-controller"), Existed: true},
	}
	for name, data := range map[string][]byte{
		"smartdns.conf": []byte("partially-applied-smartdns"),
		"config.yaml": []byte("partially-applied-mihomo"),
		"controller-route-cidrs.json": []byte("partially-applied-routes"),
		"controller-config.yaml": []byte("partially-applied-controller"),
	} {
		writeRecoveryFixtureFile(t, filepath.Join(dir, name), data)
	}
	if err := writeConfigTransactionRecoveryRecord(record); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestConfigTransactionRecoverySubprocessHelper$")
	cmd.Env = append(os.Environ(), "S5M_TEST_CONFIG_RECOVERY_CHILD=1")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("new Agent process failed recovery: %v; output=%s", err, output)
	}
	for name, want := range map[string]string{
		"smartdns.conf": "pre-crash-smartdns",
		"config.yaml": "pre-crash-mihomo",
		"controller-route-cidrs.json": "pre-crash-routes",
		"controller-config.yaml": "pre-crash-controller",
	} {
		got, readErr := os.ReadFile(filepath.Join(dir, name))
		if readErr != nil || string(got) != want {
			t.Fatalf("%s after subprocess recovery = %q, err=%v; want %q", name, got, readErr, want)
		}
	}
	if _, err := os.Lstat(configTransactionRecoveryPath()); !os.IsNotExist(err) {
		t.Fatalf("subprocess recovery must clear journal after durable restore: %v", err)
	}
}


func TestRecoverInterruptedConfigTransactionStopsSmartDNSWhenNoPriorConfigExisted(t *testing.T) {
	if !smartDNSFeatureSupported() {
		t.Skip("SmartDNS runtime is not included in this Agent build")
	}
	dir, _ := setupConfigTransactionFixture(t)
	oldStop := transactionStopSmartDNS
	oldRunning := transactionSmartDNSProcessRunning
	oldReload := transactionReloadMihomo
	t.Cleanup(func() {
		transactionStopSmartDNS = oldStop
		transactionSmartDNSProcessRunning = oldRunning
		transactionReloadMihomo = oldReload
	})
	running := true
	stopCalls := 0
	transactionStopSmartDNS = func() error {
		stopCalls++
		running = false
		return nil
	}
	transactionSmartDNSProcessRunning = func() bool { return running }
	transactionReloadMihomo = func() error { return nil }

	writeRecoveryFixtureFile(t, filepath.Join(dir, "smartdns.conf"), []byte("uncommitted-smartdns"))
	record := configTransactionRecoveryRecord{
		Version: 1, Phase: "prepared",
		SmartDNS: transactionRecoveryFile{Existed: false},
		Mihomo: transactionRecoveryFile{Data: []byte("old-mihomo"), Existed: true},
		ManagedRoutes: transactionRecoveryFile{Data: []byte("old-routes"), Existed: true},
		Controller: transactionRecoveryFile{Data: []byte("old-controller"), Existed: true},
	}
	if err := writeConfigTransactionRecoveryRecord(record); err != nil {
		t.Fatal(err)
	}
	if err := recoverInterruptedConfigTransaction(); err != nil {
		t.Fatalf("recover interrupted first-time SmartDNS transaction: %v", err)
	}
	if stopCalls != 1 || running {
		t.Fatalf("SmartDNS stop calls=%d running=%v; want one stop and no process", stopCalls, running)
	}
	if _, err := os.Lstat(filepath.Join(dir, "smartdns.conf")); !os.IsNotExist(err) {
		t.Fatalf("uncommitted SmartDNS config should be absent after recovery: %v", err)
	}
	if _, err := os.Lstat(configTransactionRecoveryPath()); !os.IsNotExist(err) {
		t.Fatalf("recovery journal should be removed after runtime reconciliation: %v", err)
	}
}

func TestRecoverInterruptedConfigTransactionRetainsJournalIfResidualSmartDNSCannotStop(t *testing.T) {
	if !smartDNSFeatureSupported() { t.Skip("SmartDNS runtime is not included in this Agent build") }
	dir, _ := setupConfigTransactionFixture(t)
	oldStop := transactionStopSmartDNS
	oldRunning := transactionSmartDNSProcessRunning
	oldReload := transactionReloadMihomo
	t.Cleanup(func() {
		transactionStopSmartDNS = oldStop
		transactionSmartDNSProcessRunning = oldRunning
		transactionReloadMihomo = oldReload
	})
	stopErr := errors.New("injected s6 stop failure")
	transactionStopSmartDNS = func() error { return stopErr }
	transactionSmartDNSProcessRunning = func() bool { return true }
	transactionReloadMihomo = func() error { return nil }

	writeRecoveryFixtureFile(t, filepath.Join(dir, "smartdns.conf"), []byte("uncommitted-smartdns"))
	record := configTransactionRecoveryRecord{
		Version: 1, Phase: "prepared",
		SmartDNS: transactionRecoveryFile{Existed: false},
		Mihomo: transactionRecoveryFile{Data: []byte("old-mihomo"), Existed: true},
		ManagedRoutes: transactionRecoveryFile{Data: []byte("old-routes"), Existed: true},
		Controller: transactionRecoveryFile{Data: []byte("old-controller"), Existed: true},
	}
	if err := writeConfigTransactionRecoveryRecord(record); err != nil {
		t.Fatal(err)
	}
	if err := recoverInterruptedConfigTransaction(); err == nil {
		t.Fatal("expected failure while residual SmartDNS process remains active")
	}
	if _, err := os.Stat(configTransactionRecoveryPath()); err != nil {
		t.Fatalf("recovery journal must remain for retry: %v", err)
	}
}


func TestRecoverInterruptedPerClientTransactionUsesIngressAwareHealthProbe(t *testing.T) {
	dir, _ := setupConfigTransactionFixture(t)
	oldDisabledPath := smartDNSDisabledPath
	smartDNSDisabledPath = filepath.Join(dir, "smartdns.disabled")
	t.Cleanup(func() { smartDNSDisabledPath = oldDisabledPath })

	oldConfig := []byte("proxy-server socks5://127.0.0.1:15000 -name s5m-smartdns-15000\\n")
	writeRecoveryFixtureFile(t, filepath.Join(dir, "smartdns.conf"), []byte("uncommitted-smartdns"))
	restartCalls, perClientProbeCalls := 0, 0
	transactionRestartSmartDNS = func() error { restartCalls++; return nil }
	transactionReloadMihomo = func() error { return nil }
	transactionWaitSmartDNSHealthy = func(time.Duration) bool {
		t.Fatal("per-client recovery must not use the shared loopback health probe")
		return false
	}
	transactionReadSmartDNSHostIngressAttestation = func() (smartDNSHostIngressAttestation, error) {
		return smartDNSHostIngressAttestation{
			Version: 1, UpdatedAt: time.Now().Unix(), Interface: "eth1",
			IPv4Address: "172.31.10.2", ClientCIDRs: []string{"192.168.50.0/24"},
			SourceIPPreserved: true, FirewallReady: true, FirewallPersistent: true,
			UDPReady: true, TCPReady: true,
		}, nil
	}
	transactionWaitSmartDNSPerClientHealthy = func(data []byte, attestation smartDNSHostIngressAttestation, timeout time.Duration) bool {
		perClientProbeCalls++
		if !bytes.Equal(data, oldConfig) {
			t.Fatalf("recovery probe received %q, want restored config %q", data, oldConfig)
		}
		if attestation.IPv4Address != "172.31.10.2" || timeout != 5*time.Second {
			t.Fatalf("recovery probe received wrong attestation/timeout: %#v %s", attestation, timeout)
		}
		return true
	}

	record := configTransactionRecoveryRecord{
		Version: 1, Phase: "prepared",
		SmartDNS: transactionRecoveryFile{Data: oldConfig, Existed: true},
		Mihomo: transactionRecoveryFile{Data: []byte("old-mihomo"), Existed: true},
		ManagedRoutes: transactionRecoveryFile{Data: []byte("old-routes"), Existed: true},
		Controller: transactionRecoveryFile{Data: []byte("old-controller"), Existed: true},
	}
	if err := writeConfigTransactionRecoveryRecord(record); err != nil {
		t.Fatal(err)
	}
	if err := recoverInterruptedConfigTransaction(); err != nil {
		t.Fatalf("recover per-client transaction: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "smartdns.conf"))
	if err != nil || !bytes.Equal(got, oldConfig) {
		t.Fatalf("recovered per-client SmartDNS config = %q, err=%v; want %q", got, err, oldConfig)
	}
	if restartCalls != 1 || perClientProbeCalls != 1 {
		t.Fatalf("per-client recovery must restart and run the contract-aware probe: restarts=%d probes=%d", restartCalls, perClientProbeCalls)
	}
	if _, err := os.Lstat(configTransactionRecoveryPath()); !os.IsNotExist(err) {
		t.Fatalf("journal should be removed only after successful per-client recovery: %v", err)
	}
}


func TestReadConfigTransactionRecoveryRecordRejectsUnknownFields(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MIHOMO_HOME", dir)
	journal := []byte(`{"version":1,"phase":"prepared","unexpected_runtime_override":true}`)
	if err := os.WriteFile(configTransactionRecoveryPath(), journal, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readConfigTransactionRecoveryRecord(); err == nil {
		t.Fatal("recovery journal with unknown fields must be rejected")
	}
}

func TestReadConfigTransactionRecoveryRecordRejectsMultipleJSONValues(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MIHOMO_HOME", dir)
	journal := []byte(`{"version":1,"phase":"prepared"} {"version":1,"phase":"committed"}`)
	if err := os.WriteFile(configTransactionRecoveryPath(), journal, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readConfigTransactionRecoveryRecord(); err == nil {
		t.Fatal("recovery journal with multiple JSON values must be rejected")
	}
}


func TestReadConfigTransactionRecoveryRecordRejectsIncompleteSnapshots(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MIHOMO_HOME", dir)
	valid := `{"version":1,"phase":"prepared","smartdns":{"data":"","existed":false},"mihomo":{"data":"","existed":false},"managed_routes":{"data":"","existed":false},"controller":{"data":"","existed":false}}`
	cases := []struct {
		name string
		data string
	}{
		{name: "missing SmartDNS snapshot", data: `{"version":1,"phase":"prepared","mihomo":{"data":"","existed":false},"managed_routes":{"data":"","existed":false},"controller":{"data":"","existed":false}}`},
		{name: "null SmartDNS snapshot", data: `{"version":1,"phase":"prepared","smartdns":null,"mihomo":{"data":"","existed":false},"managed_routes":{"data":"","existed":false},"controller":{"data":"","existed":false}}`},
		{name: "missing snapshot existed", data: `{"version":1,"phase":"prepared","smartdns":{"data":""},"mihomo":{"data":"","existed":false},"managed_routes":{"data":"","existed":false},"controller":{"data":"","existed":false}}`},
		{name: "null data for existing snapshot", data: `{"version":1,"phase":"prepared","smartdns":{"data":null,"existed":true},"mihomo":{"data":"","existed":false},"managed_routes":{"data":"","existed":false},"controller":{"data":"","existed":false}}`},
		{name: "snapshot not object", data: `{"version":1,"phase":"prepared","smartdns":[],"mihomo":{"data":"","existed":false},"managed_routes":{"data":"","existed":false},"controller":{"data":"","existed":false}}`},
		{name: "null version", data: `{"version":null,"phase":"prepared","smartdns":{"data":"","existed":false},"mihomo":{"data":"","existed":false},"managed_routes":{"data":"","existed":false},"controller":{"data":"","existed":false}}`},
		{name: "valid control", data: valid},
		{name: "null data for absent snapshot", data: `{"version":1,"phase":"prepared","smartdns":{"data":null,"existed":false},"mihomo":{"data":"","existed":false},"managed_routes":{"data":"","existed":false},"controller":{"data":"","existed":false}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(configTransactionRecoveryPath(), []byte(tc.data), 0600); err != nil {
				t.Fatal(err)
			}
			_, err := readConfigTransactionRecoveryRecord()
			if tc.name == "valid control" || tc.name == "null data for absent snapshot" {
				if err != nil { t.Fatalf("valid journal rejected: %v", err) }
			} else if err == nil {
				t.Fatal("incomplete recovery journal must be rejected")
			}
		})
	}
}

func TestReadConfigTransactionRecoveryRecordRejectsDuplicateJSONKeys(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MIHOMO_HOME", dir)
	cases := []struct {
		name string
		data string
	}{
		{
			name: "duplicate top-level version",
			data: `{"version":1,"version":1,"phase":"prepared","smartdns":{"data":"","existed":false},"mihomo":{"data":"","existed":false},"managed_routes":{"data":"","existed":false},"controller":{"data":"","existed":false}}`,
		},
		{
			name: "duplicate nested existed",
			data: `{"version":1,"phase":"prepared","smartdns":{"data":"","existed":false,"existed":true},"mihomo":{"data":"","existed":false},"managed_routes":{"data":"","existed":false},"controller":{"data":"","existed":false}}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(configTransactionRecoveryPath(), []byte(tc.data), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := readConfigTransactionRecoveryRecord(); err == nil {
				t.Fatal("recovery journal with duplicate JSON keys must be rejected")
			}
		})
	}
}


// JSON member names are compared after escape decoding. Otherwise an attacker
// could spell the same schema key in two different JSON encodings and rely on
// downstream decoders' last-key-wins behavior.
func TestReadConfigTransactionRecoveryRecordRejectsEscapedDuplicateJSONKeys(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MIHOMO_HOME", dir)
	cases := []struct {
		name string
		data string
	}{
		{
			name: "escaped top-level alias",
			data: `{"version":1,"vers\u0069on":1,"phase":"prepared","smartdns":{"data":"","existed":false},"mihomo":{"data":"","existed":false},"managed_routes":{"data":"","existed":false},"controller":{"data":"","existed":false}}`,
		},
		{
			name: "escaped nested alias",
			data: `{"version":1,"phase":"prepared","smartdns":{"data":"","existed":false,"ex\u0069sted":true},"mihomo":{"data":"","existed":false},"managed_routes":{"data":"","existed":false},"controller":{"data":"","existed":false}}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(configTransactionRecoveryPath(), []byte(tc.data), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := readConfigTransactionRecoveryRecord(); err == nil {
				t.Fatal("recovery journal with escaped duplicate JSON keys must be rejected")
			}
		})
	}
}

func TestRejectDuplicateJSONKeysChecksNestedObjectsWithoutCrossObjectCollisions(t *testing.T) {
	if err := rejectDuplicateJSONKeys([]byte(`{"items":[{"name":"one"},{"name":"two"}]}`)); err != nil {
		t.Fatalf("same member name in separate objects should be accepted: %v", err)
	}
	if err := rejectDuplicateJSONKeys([]byte(`{"items":[{"name":"one","na\u006de":"two"}]}`)); err == nil {
		t.Fatal("escaped duplicate member in nested array object must be rejected")
	}
}

func TestRecoverCommittedConfigTransactionRetainsJournalWhenJournalRemovalFails(t *testing.T) {
	_, _ = setupConfigTransactionFixture(t)
	oldRemove := transactionRemoveRecoveryJournal
	t.Cleanup(func() { transactionRemoveRecoveryJournal = oldRemove })

	removeErr := errors.New("injected recovery journal unlink failure")
	transactionRemoveRecoveryJournal = func(string) error { return removeErr }
	record := configTransactionRecoveryRecord{
		Version: 1, Phase: "committed",
		SmartDNS: transactionRecoveryFile{},
		Mihomo: transactionRecoveryFile{},
		ManagedRoutes: transactionRecoveryFile{},
		Controller: transactionRecoveryFile{},
	}
	if err := writeConfigTransactionRecoveryRecord(record); err != nil {
		t.Fatal(err)
	}
	if err := recoverInterruptedConfigTransaction(); !errors.Is(err, removeErr) {
		t.Fatalf("expected journal removal error, got %v", err)
	}
	if _, err := os.Lstat(configTransactionRecoveryPath()); err != nil {
		t.Fatalf("committed journal must remain after unlink failure: %v", err)
	}
}

func TestRecoverCommittedConfigTransactionRestoresJournalWhenDirectorySyncFails(t *testing.T) {
	_, _ = setupConfigTransactionFixture(t)
	oldSync := transactionSyncRecoveryDirectory
	t.Cleanup(func() { transactionSyncRecoveryDirectory = oldSync })

	syncErr := errors.New("injected recovery directory fsync failure")
	syncCalls := 0
	transactionSyncRecoveryDirectory = func(path string) error {
		syncCalls++
		if syncCalls == 1 {
			return syncErr
		}
		return syncTransactionDirectory(path)
	}
	record := configTransactionRecoveryRecord{
		Version: 1, Phase: "committed",
		SmartDNS: transactionRecoveryFile{},
		Mihomo: transactionRecoveryFile{},
		ManagedRoutes: transactionRecoveryFile{},
		Controller: transactionRecoveryFile{},
	}
	if err := writeConfigTransactionRecoveryRecord(record); err != nil {
		t.Fatal(err)
	}
	if err := recoverInterruptedConfigTransaction(); !errors.Is(err, syncErr) {
		t.Fatalf("expected directory sync error, got %v", err)
	}
	if _, err := os.Lstat(configTransactionRecoveryPath()); err != nil {
		t.Fatalf("journal must be restored after directory sync failure: %v", err)
	}
	recovered, err := readConfigTransactionRecoveryRecord()
	if err != nil {
		t.Fatalf("restored journal must remain parseable for retry: %v", err)
	}
	if recovered.Phase != "committed" {
		t.Fatalf("restored journal phase = %q, want committed", recovered.Phase)
	}

	transactionSyncRecoveryDirectory = syncTransactionDirectory
	if err := recoverInterruptedConfigTransaction(); err != nil {
		t.Fatalf("retry committed journal cleanup after sync recovers: %v", err)
	}
	if _, err := os.Lstat(configTransactionRecoveryPath()); !os.IsNotExist(err) {
		t.Fatalf("journal should be removed after successful retry: %v", err)
	}
}

func TestRecoverCommittedConfigTransactionRetriesBackupCleanupBeforeRemovingJournal(t *testing.T) {
	_, _ = setupConfigTransactionFixture(t)
	oldRemove := transactionRemoveBackup
	t.Cleanup(func() { transactionRemoveBackup = oldRemove })

	cleanupErr := errors.New("injected one-time backup cleanup failure")
	calls := 0
	transactionRemoveBackup = func(string) error {
		calls++
		if calls == 1 {
			return cleanupErr
		}
		return nil
	}
	record := configTransactionRecoveryRecord{
		Version: 1, Phase: "committed",
		SmartDNS: transactionRecoveryFile{},
		Mihomo: transactionRecoveryFile{Data: []byte("old-mihomo"), Existed: true},
		ManagedRoutes: transactionRecoveryFile{Data: []byte("old-routes"), Existed: true},
		Controller: transactionRecoveryFile{Data: []byte("old-controller"), Existed: true},
	}
	if err := writeConfigTransactionRecoveryRecord(record); err != nil {
		t.Fatal(err)
	}

	if err := recoverInterruptedConfigTransaction(); !errors.Is(err, cleanupErr) {
		t.Fatalf("first cleanup attempt must report injected failure, got %v", err)
	}
	if calls != 1 {
		t.Fatalf("first cleanup attempt should stop at the first failed backup, calls=%d", calls)
	}
	if _, err := os.Lstat(configTransactionRecoveryPath()); err != nil {
		t.Fatalf("journal must remain available for retry: %v", err)
	}

	if err := recoverInterruptedConfigTransaction(); err != nil {
		t.Fatalf("retry committed backup cleanup: %v", err)
	}
	if calls != 5 {
		t.Fatalf("retry should revisit the failed backup and clean all four snapshots, total calls=%d want 5", calls)
	}
	if _, err := os.Lstat(configTransactionRecoveryPath()); !os.IsNotExist(err) {
		t.Fatalf("journal should be removed only after retry cleans every backup: %v", err)
	}
}

func TestRecoverInterruptedConfigTransactionRetainsJournalWhenMihomoReloadFails(t *testing.T) {
	_, _ = setupConfigTransactionFixture(t)
	oldReload := transactionReloadMihomo
	t.Cleanup(func() { transactionReloadMihomo = oldReload })
	reloadErr := errors.New("injected Mihomo runtime reload failure")
	transactionReloadMihomo = func() error { return reloadErr }
	// Keep recovery focused on the Mihomo reload failure; never invoke the
	// supervised SmartDNS service or wait on a real daemon from this unit test.
	transactionRestartSmartDNS = func() error { return nil }
	transactionWaitSmartDNSHealthy = func(time.Duration) bool { return true }

	record := configTransactionRecoveryRecord{
		Version: 1, Phase: "prepared",
		SmartDNS: transactionRecoveryFile{Data: []byte("previous-smartdns"), Existed: true},
		Mihomo: transactionRecoveryFile{Data: []byte("previous-mihomo"), Existed: true},
		ManagedRoutes: transactionRecoveryFile{Data: []byte("previous-routes"), Existed: true},
		Controller: transactionRecoveryFile{Data: []byte("previous-controller"), Existed: true},
	}
	if err := writeConfigTransactionRecoveryRecord(record); err != nil {
		t.Fatal(err)
	}

	err := recoverInterruptedConfigTransaction()
	if !errors.Is(err, reloadErr) {
		t.Fatalf("expected Mihomo runtime reload failure, got %v", err)
	}
	if _, statErr := os.Stat(configTransactionRecoveryPath()); statErr != nil {
		t.Fatalf("journal must remain until recovered Mihomo passes runtime validation: %v", statErr)
	}
	for path, want := range map[string]string{
		mihomoConfigPath(): "previous-mihomo",
		managedRouteCIDRsPath(): "previous-routes",
		controllerConfigPath(): "previous-controller",
	} {
		got, readErr := os.ReadFile(path)
		if readErr != nil || string(got) != want {
			t.Fatalf("restored %s = %q, err=%v; want %q", path, got, readErr, want)
		}
	}
}


func TestRecoverInterruptedConfigTransactionRetainsJournalWhenSmartDNSRestartFails(t *testing.T) {
	if !smartDNSFeatureSupported() {
		t.Skip("SmartDNS runtime is not included in this Agent build")
	}
	dir, _ := setupConfigTransactionFixture(t)
	oldDisabledPath := smartDNSDisabledPath
	smartDNSDisabledPath = filepath.Join(dir, "smartdns.disabled")
	t.Cleanup(func() { smartDNSDisabledPath = oldDisabledPath })

	restartErr := errors.New("injected SmartDNS restart failure")
	restartCalls, healthCalls, mihomoReloadCalls := 0, 0, 0
	transactionRestartSmartDNS = func() error {
		restartCalls++
		return restartErr
	}
	transactionWaitSmartDNSHealthy = func(time.Duration) bool {
		healthCalls++
		return true
	}
	transactionReloadMihomo = func() error {
		mihomoReloadCalls++
		return nil
	}

	record := configTransactionRecoveryRecord{
		Version: 1, Phase: "prepared",
		SmartDNS: transactionRecoveryFile{Data: []byte("previous-smartdns"), Existed: true},
		Mihomo: transactionRecoveryFile{Data: []byte("previous-mihomo"), Existed: true},
		ManagedRoutes: transactionRecoveryFile{Data: []byte("previous-routes"), Existed: true},
		Controller: transactionRecoveryFile{Data: []byte("previous-controller"), Existed: true},
	}
	if err := writeConfigTransactionRecoveryRecord(record); err != nil {
		t.Fatal(err)
	}

	err := recoverInterruptedConfigTransaction()
	if !errors.Is(err, restartErr) {
		t.Fatalf("expected SmartDNS restart failure, got %v", err)
	}
	if restartCalls != 1 || healthCalls != 0 || mihomoReloadCalls != 0 {
		t.Fatalf("runtime checks after failed SmartDNS restart = restart:%d health:%d Mihomo:%d; want 1/0/0",
			restartCalls, healthCalls, mihomoReloadCalls)
	}
	if _, statErr := os.Stat(configTransactionRecoveryPath()); statErr != nil {
		t.Fatalf("journal must remain after SmartDNS restart failure: %v", statErr)
	}
	got, readErr := os.ReadFile(smartDNSConfigPath)
	if readErr != nil || string(got) != "previous-smartdns" {
		t.Fatalf("SmartDNS snapshot was not restored: %q err=%v", got, readErr)
	}
}

func TestRecoverInterruptedConfigTransactionRetainsJournalWhenSmartDNSHealthFails(t *testing.T) {
	if !smartDNSFeatureSupported() {
		t.Skip("SmartDNS runtime is not included in this Agent build")
	}
	dir, _ := setupConfigTransactionFixture(t)
	oldDisabledPath := smartDNSDisabledPath
	smartDNSDisabledPath = filepath.Join(dir, "smartdns.disabled")
	t.Cleanup(func() { smartDNSDisabledPath = oldDisabledPath })

	restartCalls, healthCalls, mihomoReloadCalls := 0, 0, 0
	transactionRestartSmartDNS = func() error {
		restartCalls++
		return nil
	}
	transactionWaitSmartDNSHealthy = func(timeout time.Duration) bool {
		healthCalls++
		if timeout != 5*time.Second {
			t.Fatalf("SmartDNS health timeout = %s; want 5s", timeout)
		}
		return false
	}
	transactionReloadMihomo = func() error {
		mihomoReloadCalls++
		return nil
	}

	record := configTransactionRecoveryRecord{
		Version: 1, Phase: "prepared",
		SmartDNS: transactionRecoveryFile{Data: []byte("previous-smartdns"), Existed: true},
		Mihomo: transactionRecoveryFile{Data: []byte("previous-mihomo"), Existed: true},
		ManagedRoutes: transactionRecoveryFile{Data: []byte("previous-routes"), Existed: true},
		Controller: transactionRecoveryFile{Data: []byte("previous-controller"), Existed: true},
	}
	if err := writeConfigTransactionRecoveryRecord(record); err != nil {
		t.Fatal(err)
	}

	err := recoverInterruptedConfigTransaction()
	if err == nil || !strings.Contains(err.Error(), "恢复后的 SmartDNS 未通过 UDP/TCP DNS 健康检查") {
		t.Fatalf("expected restored SmartDNS health failure, got %v", err)
	}
	if restartCalls != 1 || healthCalls != 1 || mihomoReloadCalls != 0 {
		t.Fatalf("runtime checks after failed SmartDNS health = restart:%d health:%d Mihomo:%d; want 1/1/0",
			restartCalls, healthCalls, mihomoReloadCalls)
	}
	if _, statErr := os.Stat(configTransactionRecoveryPath()); statErr != nil {
		t.Fatalf("journal must remain after SmartDNS health failure: %v", statErr)
	}
	got, readErr := os.ReadFile(smartDNSConfigPath)
	if readErr != nil || string(got) != "previous-smartdns" {
		t.Fatalf("SmartDNS snapshot was not restored: %q err=%v", got, readErr)
	}
}


func TestRecoverInterruptedConfigTransactionRestoresBootstrapDNSLKG(t *testing.T) {
	_, _ = setupConfigTransactionFixture(t)
	oldBootstrap := []byte("{\"schema_version\":1,\"generation\":4,\"endpoint_ip\":\"1.1.1.1\",\"tls_server_name\":\"cloudflare-dns.com\",\"port\":443,\"path\":\"/dns-query\",\"sha256\":\"old\"}")
	candidateBootstrap := []byte("{\"schema_version\":1,\"generation\":5,\"endpoint_ip\":\"8.8.8.8\",\"tls_server_name\":\"dns.google\",\"port\":443,\"path\":\"/dns-query\",\"sha256\":\"candidate\"}")
	if err := os.WriteFile(bootstrapDNSConfigPath(), candidateBootstrap, 0600); err != nil {
		t.Fatal(err)
	}
	record := configTransactionRecoveryRecord{
		Version: 2,
		Phase: "prepared",
		SmartDNS: transactionRecoveryFile{},
		Mihomo: transactionRecoveryFile{Data: []byte("old-mihomo"), Existed: true},
		ManagedRoutes: transactionRecoveryFile{},
		Controller: transactionRecoveryFile{},
		BootstrapDNS: &transactionRecoveryFile{Data: oldBootstrap, Existed: true},
	}
	if err := writeConfigTransactionRecoveryRecord(record); err != nil {
		t.Fatalf("write v2 recovery journal: %v", err)
	}
	if err := recoverInterruptedConfigTransactionBeforeServices(); err != nil {
		t.Fatalf("recover v2 transaction: %v", err)
	}
	got, err := os.ReadFile(bootstrapDNSConfigPath())
	if err != nil || !bytes.Equal(got, oldBootstrap) {
		t.Fatalf("Bootstrap DNS LKG = %q, err=%v; want exact previous bytes %q", got, err, oldBootstrap)
	}
	if _, err := os.Lstat(configTransactionRecoveryPath()); !os.IsNotExist(err) {
		t.Fatalf("v2 journal should be removed after successful recovery: %v", err)
	}
}

func TestWriteConfigTransactionRecoveryRecordRejectsV2WithoutBootstrapSnapshot(t *testing.T) {
	_, _ = setupConfigTransactionFixture(t)
	record := configTransactionRecoveryRecord{
		Version: 2,
		Phase: "prepared",
		SmartDNS: transactionRecoveryFile{},
		Mihomo: transactionRecoveryFile{Data: []byte("mihomo"), Existed: true},
		ManagedRoutes: transactionRecoveryFile{},
		Controller: transactionRecoveryFile{},
	}
	if err := writeConfigTransactionRecoveryRecord(record); err == nil {
		t.Fatal("v2 journal without Bootstrap DNS snapshot must be rejected")
	}
}


func TestRecoverInterruptedConfigTransactionRestoresBootstrapDNSPendingV3(t *testing.T) {
	dir, _ := setupConfigTransactionFixture(t)
	oldReload := transactionReloadMihomo
	t.Cleanup(func() { transactionReloadMihomo = oldReload })
	transactionReloadMihomo = func() error { return nil }

	lkgPath := bootstrapDNSConfigPath()
	pendingPath := bootstrapDNSPendingConfigPath()
	writeRecoveryFixtureFile(t, lkgPath, []byte("candidate-lkg"))
	writeRecoveryFixtureFile(t, pendingPath, []byte("candidate-pending"))
	record := configTransactionRecoveryRecord{
		Version: 3, Phase: "prepared",
		SmartDNS: transactionRecoveryFile{},
		Mihomo: transactionRecoveryFile{Data: []byte("old-mihomo"), Existed: true},
		ManagedRoutes: transactionRecoveryFile{Data: []byte("old-routes"), Existed: true},
		Controller: transactionRecoveryFile{Data: []byte("old-controller"), Existed: true},
		BootstrapDNS: &transactionRecoveryFile{Data: []byte("old-lkg"), Existed: true},
		BootstrapDNSPending: &transactionRecoveryFile{Data: []byte("old-pending"), Existed: true},
	}
	if err := writeConfigTransactionRecoveryRecord(record); err != nil { t.Fatal(err) }
	if err := recoverInterruptedConfigTransactionBeforeServices(); err != nil {
		t.Fatalf("recover v3 transaction before services: %v", err)
	}
	for path, want := range map[string]string{
		lkgPath: "old-lkg",
		pendingPath: "old-pending",
	} {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != want {
			t.Fatalf("%s = %q err=%v; want %q", filepath.Base(path), got, err, want)
		}
	}
	if _, err := os.Lstat(configTransactionRecoveryPath()); !os.IsNotExist(err) {
		t.Fatalf("recovery journal should be removed after successful v3 restore: %v", err)
	}
}

func TestConfigTransactionRecoveryV2RemainsReadableWithoutPendingSnapshot(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MIHOMO_HOME", dir)
	record := configTransactionRecoveryRecord{
		Version: 2, Phase: "prepared",
		SmartDNS: transactionRecoveryFile{},
		Mihomo: transactionRecoveryFile{Data: []byte("old-mihomo"), Existed: true},
		ManagedRoutes: transactionRecoveryFile{Data: []byte("old-routes"), Existed: true},
		Controller: transactionRecoveryFile{Data: []byte("old-controller"), Existed: true},
		BootstrapDNS: &transactionRecoveryFile{Data: []byte("old-lkg"), Existed: true},
	}
	if err := writeConfigTransactionRecoveryRecord(record); err != nil { t.Fatal(err) }
	got, err := readConfigTransactionRecoveryRecord()
	if err != nil { t.Fatalf("read legacy v2 recovery record: %v", err) }
	if got.Version != 2 || got.BootstrapDNSPending != nil {
		t.Fatalf("legacy v2 shape changed: %#v", got)
	}
}
