package app

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
)

func TestSaveNodeConfigApprovalIsAtomic(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "node-config-approval-atomic.db"))
	if err != nil { t.Fatalf("OpenStore: %v", err) }
	defer store.db.Close()

	const machine = "node-approval-atomic"
	const oldYAML = "secret: old\ntun:\n  enable: false\ndns:\n  enable: false\n"
	const newYAML = "secret: new\ntun:\n  enable: true\ndns:\n  enable: false\n"
	if err := store.SaveNodeConfig(machine, oldYAML); err != nil { t.Fatal(err) }
	if err := store.SetAgentPolicyReview(machine, "review required"); err != nil { t.Fatal(err) }
	if _, err := store.db.Exec(`INSERT INTO node_template_bindings(machine_code,template_version,config_sha256,source,updated_at)
		VALUES(?,7,?,'template',CURRENT_TIMESTAMP)`, machine, hashConfig(oldYAML)); err != nil { t.Fatal(err) }

	// Force the final metadata write to fail after the YAML and review writes
	// have executed. The transaction must roll both earlier writes back.
	constraint := fmt.Sprintf(`ALTER TABLE node_template_bindings ADD CONSTRAINT reject_approval_test_hash CHECK (config_sha256 <> '%s')`, hashConfig(newYAML))
	if _, err := store.db.Exec(constraint); err != nil { t.Fatalf("install failure constraint: %v", err) }
	if err := store.SaveNodeConfigApproval(context.Background(), machine, newYAML); err == nil {
		t.Fatal("expected metadata write failure")
	}
	cfg, err := store.GetNodeConfig(machine)
	if err != nil || cfg == nil || cfg.YAML != oldYAML {
		t.Fatalf("YAML after rollback = %#v, err=%v; want original YAML", cfg, err)
	}
	reason, err := store.AgentPolicyReview(machine)
	if err != nil || reason != "review required" {
		t.Fatalf("review marker after rollback = %q, err=%v", reason, err)
	}
	var version int
	var checksum, source string
	if err := store.db.QueryRow(`SELECT template_version,config_sha256,source FROM node_template_bindings WHERE machine_code=?`, machine).Scan(&version,&checksum,&source); err != nil {
		t.Fatal(err)
	}
	if version != 7 || checksum != hashConfig(oldYAML) || source != "template" {
		t.Fatalf("binding after rollback = (%d,%q,%q), want original metadata", version,checksum,source)
	}
}

func TestSaveNodeConfigApprovalPersistsOneConsistentSnapshot(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "node-config-approval-success.db"))
	if err != nil { t.Fatalf("OpenStore: %v", err) }
	defer store.db.Close()

	const machine = "node-approval-success"
	const yamlText = "secret: approved\ntun:\n  enable: false\ndns:\n  enable: false\n"
	if err := store.SetAgentPolicyReview(machine, "review required"); err != nil { t.Fatal(err) }
	if err := store.SaveNodeConfigApproval(context.Background(), machine, yamlText); err != nil {
		t.Fatalf("SaveNodeConfigApproval: %v", err)
	}
	cfg, err := store.GetNodeConfig(machine)
	if err != nil || cfg == nil || cfg.YAML != yamlText { t.Fatalf("saved YAML = %#v, err=%v", cfg, err) }
	reason, err := store.AgentPolicyReview(machine)
	if err != nil || reason != "" { t.Fatalf("review marker = %q, err=%v", reason, err) }
	var version int
	var checksum, source string
	if err := store.db.QueryRow(`SELECT template_version,config_sha256,source FROM node_template_bindings WHERE machine_code=?`, machine).Scan(&version,&checksum,&source); err != nil {
		t.Fatal(err)
	}
	if version != 0 || checksum != hashConfig(yamlText) || source != "independent" {
		t.Fatalf("binding = (%d,%q,%q), want version=0 exact hash independent", version,checksum,source)
	}
}
