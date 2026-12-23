package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMihomoOnlyTransactionRollsBackWithoutSmartDNSRuntime(t *testing.T) {
	dir, _ := setupConfigTransactionFixture(t)
	reloadCalls := 0
	transactionMergeMihomo = func(_ []byte, _ string) (bool, error) {
		if err := atomicWriteFile(mihomoConfigPath(), []byte("candidate-mihomo"), 0600); err != nil { return false, err }
		if err := atomicWriteFile(managedRouteCIDRsPath(), []byte("[\"198.51.100.20/32\"]"), 0600); err != nil { return false, err }
		return true, nil
	}
	transactionReloadMihomo = func() error {
		reloadCalls++
		if reloadCalls == 1 { return errors.New("injected candidate reload failure") }
		return nil
	}
	transactionSmartDNSProcessRunning = func() bool { t.Fatal("Mihomo-only transaction queried SmartDNS process"); return false }
	transactionRestartSmartDNS = func() error { t.Fatal("Mihomo-only transaction restarted SmartDNS"); return nil }
	transactionStopSmartDNS = func() error { t.Fatal("Mihomo-only transaction stopped SmartDNS"); return nil }
	transactionWaitSmartDNSHealthy = func(time.Duration) bool { t.Fatal("Mihomo-only transaction probed SmartDNS"); return false }

	err := applyAgentMihomoConfigTransaction([]byte("mixed-port: 7890\n"), []byte("controller-payload"), "")
	if err == nil { t.Fatal("expected candidate reload failure") }
	if got := configTransactionRollbackState(err); got != "succeeded" {
		t.Fatalf("rollback state = %q, err=%v; want succeeded", got, err)
	}
	for name, want := range map[string][]byte{
		"config.yaml": []byte("old-mihomo"),
		"controller-route-cidrs.json": []byte("[\"192.0.2.10/32\"]"),
		"controller-config.yaml": []byte("old-controller-hash"),
		"smartdns.conf": []byte("old-smartdns"),
	} {
		got, readErr := os.ReadFile(filepath.Join(dir, name))
		if readErr != nil || !bytes.Equal(got, want) { t.Fatalf("%s = %q, err=%v; want %q", name, got, readErr, want) }
	}
	if reloadCalls != 2 { t.Fatalf("expected candidate and rollback reloads, got %d", reloadCalls) }
	if _, err := os.Lstat(mihomoOnlyRecoveryPath()); !os.IsNotExist(err) {
		t.Fatalf("successful rollback must remove Mihomo journal: %v", err)
	}
}

func TestMihomoOnlyRecoveryRestoresPreparedJournalWithoutSmartDNS(t *testing.T) {
	dir, _ := setupConfigTransactionFixture(t)
	record := mihomoOnlyRecoveryRecord{
		Version: 1, Phase: "prepared",
		Mihomo: transactionRecoveryFile{Data: []byte("old-mihomo"), Existed: true},
		ManagedRoutes: transactionRecoveryFile{Data: []byte("old-routes"), Existed: true},
		Controller: transactionRecoveryFile{Data: []byte("old-controller"), Existed: true},
	}
	for name, data := range map[string][]byte{
		"config.yaml": []byte("candidate-mihomo"),
		"controller-route-cidrs.json": []byte("candidate-routes"),
		"controller-config.yaml": []byte("candidate-controller"),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil { t.Fatal(err) }
	}
	if err := writeMihomoOnlyRecoveryRecord(record); err != nil { t.Fatal(err) }
	reloads := 0
	transactionReloadMihomo = func() error { reloads++; return nil }
	transactionSmartDNSProcessRunning = func() bool { t.Fatal("recovery queried removed SmartDNS process"); return false }
	transactionRestartSmartDNS = func() error { t.Fatal("recovery restarted removed SmartDNS"); return nil }
	transactionWaitSmartDNSHealthy = func(time.Duration) bool { t.Fatal("recovery probed removed SmartDNS"); return false }

	if err := recoverInterruptedMihomoOnlyTransaction(true); err != nil { t.Fatalf("recover Mihomo journal: %v", err) }
	for name, want := range map[string][]byte{
		"config.yaml": []byte("old-mihomo"),
		"controller-route-cidrs.json": []byte("old-routes"),
		"controller-config.yaml": []byte("old-controller"),
	} {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !bytes.Equal(got, want) { t.Fatalf("%s = %q, err=%v; want %q", name, got, err, want) }
	}
	if reloads != 1 { t.Fatalf("recovery must reload restored Mihomo exactly once, got %d", reloads) }
	if _, err := os.Lstat(mihomoOnlyRecoveryPath()); !os.IsNotExist(err) {
		t.Fatalf("successful recovery must remove Mihomo journal: %v", err)
	}
}

func TestMihomoOnlyRecoveryJournalRejectsSmartDNSAndUnknownFields(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MIHOMO_HOME", dir)
	journal := []byte(`{"version":1,"phase":"prepared","mihomo":{"data":"b2xk","existed":true},"managed_routes":{"data":null,"existed":false},"controller":{"data":null,"existed":false},"smartdns":{"data":null,"existed":false}}`)
	if err := os.WriteFile(mihomoOnlyRecoveryPath(), journal, 0600); err != nil { t.Fatal(err) }
	if _, err := readMihomoOnlyRecoveryRecord(); err == nil || !strings.Contains(err.Error(), "五个字段") {
		t.Fatalf("journal with a legacy SmartDNS member must be rejected, got %v", err)
	}
}
