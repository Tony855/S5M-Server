package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHostEgressAttestationEnabledRequiresLinuxHostIntegration(t *testing.T) {
	root := t.TempDir()
	trustDirectory := filepath.Join(root, "s5m-host-egress")

	if hostEgressAttestationEnabled(false, trustDirectory) {
		t.Fatal("enabled Host Egress verification without a mounted host trust directory")
	}
	if hostEgressAttestationEnabled(true, trustDirectory) {
		t.Fatal("enabled Linux Host Egress verification for RouterOS")
	}

	if err := os.Mkdir(trustDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	if !hostEgressAttestationEnabled(false, trustDirectory) {
		t.Fatal("did not enable verification when Linux host trust integration is present")
	}
	if hostEgressAttestationEnabled(true, trustDirectory) {
		t.Fatal("RouterOS must ignore Linux host trust integration even if the path exists")
	}
}

func TestHostEgressAttestationEnabledDoesNotHideInvalidExistingPath(t *testing.T) {
	root := t.TempDir()
	trustPath := filepath.Join(root, "s5m-host-egress")
	if err := os.WriteFile(trustPath, []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	if !hostEgressAttestationEnabled(false, trustPath) {
		t.Fatal("existing invalid trust path must reach verifier and fail closed, not be treated as absent")
	}
}
