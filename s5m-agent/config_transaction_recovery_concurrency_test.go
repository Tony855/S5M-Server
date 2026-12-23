package main

import (
	"bytes"
	"os"
	"sync/atomic"
	"path/filepath"
	"testing"
	"time"
)

// Recovery is also triggered during startup and may be retried by lifecycle
// paths. Concurrent callers must not interleave snapshot restoration or let
// one caller remove the journal while another is still restoring it.
func TestConcurrentInterruptedConfigRecoveryIsSerialized(t *testing.T) {
	dir, _ := setupConfigTransactionFixture(t)
	record := configTransactionRecoveryRecord{
		Version: 1,
		Phase:   "prepared",
		SmartDNS: transactionRecoveryFile{
			Data: []byte("old-smartdns"), Existed: true,
		},
		Mihomo: transactionRecoveryFile{
			Data: []byte("old-mihomo"), Existed: true,
		},
		ManagedRoutes: transactionRecoveryFile{
			Data: []byte("old-routes"), Existed: true,
		},
		Controller: transactionRecoveryFile{
			Data: []byte("old-controller"), Existed: true,
		},
	}
	for name, data := range map[string][]byte{
		"smartdns.conf":                 []byte("candidate-smartdns"),
		"config.yaml":                   []byte("candidate-mihomo"),
		"controller-route-cidrs.json":   []byte("candidate-routes"),
		"controller-config.yaml":        []byte("candidate-controller"),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := writeConfigTransactionRecoveryRecord(record); err != nil {
		t.Fatal(err)
	}

	oldRestore := transactionRestoreFileSnapshot
	t.Cleanup(func() { transactionRestoreFileSnapshot = oldRestore })

	firstRestoreEntered := make(chan struct{})
	releaseFirstRestore := make(chan struct{})
	var restoreCalls atomic.Int32
	transactionRestoreFileSnapshot = func(path string, data []byte, existed bool) error {
		call := restoreCalls.Add(1)
		if call == 1 {
			close(firstRestoreEntered)
			<-releaseFirstRestore
		}
		return restoreFileSnapshot(path, data, existed)
	}

	firstDone := make(chan error, 1)
	go func() {
		firstDone <- recoverInterruptedConfigTransactionWithRuntimeChecks(false)
	}()
	select {
	case <-firstRestoreEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("first recovery did not enter snapshot restoration")
	}

	secondDone := make(chan error, 1)
	go func() {
		secondDone <- recoverInterruptedConfigTransactionWithRuntimeChecks(false)
	}()
	select {
	case err := <-secondDone:
		close(releaseFirstRestore)
		t.Fatalf("second recovery returned while first still held the recovery lock: %v", err)
	case <-time.After(50 * time.Millisecond):
	}

	close(releaseFirstRestore)
	if err := <-firstDone; err != nil {
		t.Fatalf("first recovery failed: %v", err)
	}
	select {
	case err := <-secondDone:
		if err != nil {
			t.Fatalf("second recovery should observe the completed cleanup: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second recovery did not finish after the first released the lock")
	}

	if got := restoreCalls.Load(); got != 4 {
		t.Fatalf("only the first recovery should discard the legacy resolver file and restore the three Mihomo snapshots; got %d restore calls", got)
	}
	if _, err := os.Lstat(configTransactionRecoveryPath()); !os.IsNotExist(err) {
		t.Fatalf("recovery journal should be removed only after serialized restoration: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "smartdns.conf")); !os.IsNotExist(err) {
		t.Fatalf("retired SmartDNS config must be removed during serialized recovery: %v", err)
	}
	for name, want := range map[string][]byte{
		"config.yaml":                   []byte("old-mihomo"),
		"controller-route-cidrs.json":   []byte("old-routes"),
		"controller-config.yaml":        []byte("old-controller"),
	} {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s = %q, err=%v; want %q", name, got, err, want)
		}
	}
}
