package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigTransactionRetainsJournalWhenManagedRouteRollbackFails(t *testing.T) {
	dir, _ := setupConfigTransactionFixture(t)
	managedPath := managedRouteCIDRsPath()

	transactionMergeMihomo = func(_ []byte, _ string) (bool, error) {
		if err := atomicWriteFile(mihomoConfigPath(), []byte("candidate-mihomo"), 0600); err != nil {
			return false, err
		}
		if err := atomicWriteFile(managedPath, []byte("[\"198.51.100.77/32\"]"), 0600); err != nil {
			return false, err
		}
		return true, nil
	}
	reloadCalls := 0
	transactionReloadMihomo = func() error {
		reloadCalls++
		if reloadCalls == 1 {
			return errors.New("injected candidate Mihomo reload failure")
		}
		return nil
	}

	oldRestore := transactionRestoreFileSnapshot
	t.Cleanup(func() { transactionRestoreFileSnapshot = oldRestore })
	restoreCalls := map[string]int{}
	managedRestoreErr := errors.New("injected managed-route restore failure")
	transactionRestoreFileSnapshot = func(path string, data []byte, existed bool) error {
		restoreCalls[path]++
		if path == managedPath {
			return managedRestoreErr
		}
		return restoreFileSnapshot(path, data, existed)
	}

	err := applyAgentConfigTransaction([]byte("candidate-controller"), nil, false, "")
	if err == nil {
		t.Fatal("expected rollback restoration failure")
	}
	if !errors.Is(err, managedRestoreErr) {
		t.Fatalf("managed-route restore error must be preserved, got %v", err)
	}
	if got := configTransactionRollbackState(err); got != "failed" {
		t.Fatalf("rollback with an unrestored managed-route snapshot must report failed, got %q: %v", got, err)
	}
	if reloadCalls != 2 {
		t.Fatalf("rollback must still reload the restored Mihomo snapshot after candidate reload failure, got %d calls", reloadCalls)
	}
	if restoreCalls[mihomoConfigPath()] != 1 || restoreCalls[managedPath] != 1 || restoreCalls[controllerConfigPath()] != 1 {
		t.Fatalf("rollback must attempt every generic snapshot even after one restore fails: %#v", restoreCalls)
	}

	for name, want := range map[string][]byte{
		"config.yaml":            []byte("old-mihomo"),
		"controller-config.yaml": []byte("old-controller-hash"),
		"smartdns.conf":          []byte("old-smartdns"),
	} {
		got, readErr := os.ReadFile(filepath.Join(dir, name))
		if readErr != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s should still be restored despite managed-route failure: got=%q err=%v want=%q", name, got, readErr, want)
		}
	}
	managed, readErr := os.ReadFile(managedPath)
	if readErr != nil || !bytes.Equal(managed, []byte("[\"198.51.100.77/32\"]")) {
		t.Fatalf("injected managed-route failure should leave candidate state observable for recovery: got=%q err=%v", managed, readErr)
	}
	journalPath := configTransactionRecoveryPath()
	if _, statErr := os.Stat(journalPath); statErr != nil {
		t.Fatalf("failed rollback must retain recovery journal: %v", statErr)
	}
	if _, statErr := os.Stat(mihomoConfigPath() + ".previous"); statErr != nil {
		t.Fatalf("failed rollback must retain Mihomo recovery copy: %v", statErr)
	}
	if _, statErr := os.Stat(managedPath + ".previous"); statErr != nil {
		t.Fatalf("failed rollback must retain managed-route recovery copy: %v", statErr)
	}
	if !strings.Contains(err.Error(), "恢复 managed CIDR 记录失败") {
		t.Fatalf("error should identify the failed managed-route restore, got %v", err)
	}
}
