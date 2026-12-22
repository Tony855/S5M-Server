package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func testRuntimeDigest(ch byte) string {
	value := make([]byte, 64)
	for i := range value { value[i] = ch }
	return string(value)
}

func TestRecoverLockedLifecycleOnlyAfterPreparedSnapshotMatchesLKG(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MIHOMO_HOME", dir)
	oldSmartPath := smartDNSConfigPath
	smartDNSConfigPath = filepath.Join(dir, "smartdns.conf")
	t.Cleanup(func() { smartDNSConfigPath = oldSmartPath })

	mihomoLKG := []byte("last-known-good-mihomo")
	if err := os.WriteFile(mihomoConfigPath(), mihomoLKG, 0600); err != nil { t.Fatal(err) }
	policyHash := controllerConfigHash(mihomoLKG)
	// Legacy SmartDNS LKG metadata may still be present in a migrated v2
	// lifecycle record. The Mihomo-only recovery path must not require a
	// SmartDNS file or a SmartDNS journal member.
	smartDNSHash := testRuntimeDigest('f')
	record := configTransactionRecoveryRecord{
		Version: 1, Phase: "prepared",
		Mihomo: transactionRecoveryFile{Data: mihomoLKG, Existed: true},
	}
	state := agentRuntimeLifecycleState{
		SchemaVersion: agentRuntimeStateSchemaVersion,
		Mode: agentRuntimeLocked, EverManaged: true, PolicyActivated: true,
		Generation: 6, AppliedGeneration: 5, AcknowledgedGeneration: 5,
		ActivatedGeneration: 5, PolicySHA256: policyHash,
		LastKnownGoodSHA256: policyHash, LastKnownGoodSmartDNSSHA256: smartDNSHash,
		LastKnownGoodGeneration: 5, AppliedSHA256: policyHash,
		AppliedSmartDNSSHA256: smartDNSHash, LastActivatedRequestID: "lkg-request-5",
		Capability: currentAgentRuntimeCapability(),
	}
	if err := writeAgentRuntimeLifecycleState(state); err != nil { t.Fatal(err) }
	if err := recoverLockedAgentRuntimeAfterConfigTransactionRecovery(record); err != nil {
		t.Fatalf("recover exact LKG lifecycle: %v", err)
	}
	got, err := readAgentRuntimeLifecycleState()
	if err != nil { t.Fatal(err) }
	if got.Mode != agentRuntimeManaged || got.Generation != 5 ||
		got.AppliedGeneration != 5 || got.AcknowledgedGeneration != 5 ||
		got.ActivatedGeneration != 5 || got.PolicySHA256 != policyHash {
		t.Fatalf("verified prepared recovery did not restore Managed LKG state: %+v", got)
	}

	// A snapshot that does not match the durable LKG must never unlock the Agent.
	state.Mode = agentRuntimeLocked
	state.Generation = 7
	if err := writeAgentRuntimeLifecycleState(state); err != nil { t.Fatal(err) }
	badRecord := record
	badRecord.Mihomo = transactionRecoveryFile{Data: []byte("different-policy"), Existed: true}
	if err := recoverLockedAgentRuntimeAfterConfigTransactionRecovery(badRecord); err != nil {
		t.Fatal(err)
	}
	got, err = readAgentRuntimeLifecycleState()
	if err != nil { t.Fatal(err) }
	if got.Mode != agentRuntimeLocked {
		t.Fatalf("mismatched prepared snapshot must remain Locked, got %q", got.Mode)
	}
}

func TestActivatedRuntimeConfigGenerationRequiresFullyManagedActivation(t *testing.T) {
	base := agentRuntimeLifecycleState{
		Mode: agentRuntimeManaged, PolicyActivated: true,
		Generation: 7, AppliedGeneration: 7,
		AcknowledgedGeneration: 7, ActivatedGeneration: 7,
	}
	if got := activatedRuntimeConfigGeneration(base); got != 7 {
		t.Fatalf("activated generation = %d, want 7", got)
	}
	cases := []struct {
		name string
		mutate func(*agentRuntimeLifecycleState)
	}{
		{name: "bootstrap", mutate: func(s *agentRuntimeLifecycleState) { s.Mode = agentRuntimeBootstrapDirect }},
		{name: "pending", mutate: func(s *agentRuntimeLifecycleState) { s.Mode = agentRuntimeManagedPending }},
		{name: "recovery", mutate: func(s *agentRuntimeLifecycleState) { s.Mode = agentRuntimeManagedRecovery }},
		{name: "locked", mutate: func(s *agentRuntimeLifecycleState) { s.Mode = agentRuntimeLocked }},
		{name: "not activated", mutate: func(s *agentRuntimeLifecycleState) { s.PolicyActivated = false }},
		{name: "applied mismatch", mutate: func(s *agentRuntimeLifecycleState) { s.AppliedGeneration = 6 }},
		{name: "ack mismatch", mutate: func(s *agentRuntimeLifecycleState) { s.AcknowledgedGeneration = 6 }},
		{name: "activated mismatch", mutate: func(s *agentRuntimeLifecycleState) { s.ActivatedGeneration = 6 }},
		{name: "zero generation", mutate: func(s *agentRuntimeLifecycleState) { s.Generation = 0 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			state := base
			tc.mutate(&state)
			if got := activatedRuntimeConfigGeneration(state); got != 0 {
				t.Fatalf("activated generation = %d, want 0", got)
			}
		})
	}
}

func TestAgentConfigGenerationRejectsLegacyDowngradeAfterManaged(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MIHOMO_HOME", dir)
	if err := initializeAgentRuntimeLifecycleState(); err != nil { t.Fatal(err) }
	if err := validateAgentConfigGenerationForLifecycle(0); err != nil {
		t.Fatalf("first-install Bootstrap Direct should retain legacy compatibility: %v", err)
	}
	if err := beginAgentManagedPolicyApply(1, "req-1", testRuntimeDigest('a'), ""); err != nil { t.Fatal(err) }
	if err := markAgentManagedPolicyApplied(1, "req-1", testRuntimeDigest('a'), ""); err != nil { t.Fatal(err) }
	if err := acknowledgeAgentManagedPolicy(1, "req-1", testRuntimeDigest('a')); err != nil { t.Fatal(err) }
	if err := activateAgentManagedPolicy(1, "req-1", testRuntimeDigest('a')); err != nil { t.Fatal(err) }
	if err := validateAgentConfigGenerationForLifecycle(0); err == nil {
		t.Fatal("generation-zero legacy config must be rejected after Managed activation")
	}
	if err := validateAgentConfigGenerationForLifecycle(2); err != nil {
		t.Fatalf("a strictly newer generation should be eligible in Managed mode: %v", err)
	}
}

func TestAgentRuntimeLifecycleInitializesOnlyCleanUnboundVolume(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MIHOMO_HOME", dir)
	if err := initializeAgentRuntimeLifecycleState(); err != nil { t.Fatal(err) }
	allowed, err := agentRuntimeBootstrapAllowed()
	if err != nil || !allowed { t.Fatalf("clean volume should bootstrap: allowed=%v err=%v", allowed, err) }

	boundDir := t.TempDir()
	t.Setenv("MIHOMO_HOME", boundDir)
	if err := os.WriteFile(filepath.Join(boundDir, "agent.json"), []byte(`{"central_url":"https://controller.example","token":"bound"}`), 0600); err != nil { t.Fatal(err) }
	if err := initializeAgentRuntimeLifecycleState(); err != nil { t.Fatal(err) }
	if allowed, err := agentRuntimeBootstrapAllowed(); err != nil || allowed { t.Fatalf("legacy bound volume must not bootstrap: allowed=%v err=%v", allowed, err) }
	state, err := readAgentRuntimeLifecycleState()
	if err != nil { t.Fatal(err) }
	if state.Mode != agentRuntimeLocked || !state.EverManaged { t.Fatalf("legacy bound volume should be locked: %+v", state) }
}

func TestAgentRuntimeLifecycleSeparatesAppliedAcknowledgedAndActivated(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MIHOMO_HOME", dir)
	if err := initializeAgentRuntimeLifecycleState(); err != nil { t.Fatal(err) }
	digest := testRuntimeDigest('a')
	smartDigest := testRuntimeDigest('b')
	if err := beginAgentManagedPolicyApply(1, "req-1", digest, smartDigest); err != nil { t.Fatal(err) }

	state, err := readAgentRuntimeLifecycleState()
	if err != nil { t.Fatal(err) }
	if state.Mode != agentRuntimeManagedPending || state.AppliedGeneration != 0 || state.AcknowledgedGeneration != 0 || state.ActivatedGeneration != 0 {
		t.Fatalf("begin must only reserve a pending generation: %+v", state)
	}
	if err := markAgentManagedPolicyApplied(1, "req-1", digest, smartDigest); err != nil { t.Fatal(err) }
	state, err = readAgentRuntimeLifecycleState()
	if err != nil { t.Fatal(err) }
	if state.AppliedGeneration != 1 || state.AcknowledgedGeneration != 0 || state.ActivatedGeneration != 0 || state.Mode != agentRuntimeManagedPending {
		t.Fatalf("Applied must not imply ACK or activation: %+v", state)
	}
	if err := activateAgentManagedPolicy(1, "req-1", digest); err == nil {
		t.Fatal("activation must require Master acknowledgement")
	}
	if err := acknowledgeAgentManagedPolicy(1, "req-1", digest); err != nil { t.Fatal(err) }
	state, err = readAgentRuntimeLifecycleState()
	if err != nil { t.Fatal(err) }
	if state.AcknowledgedGeneration != 1 || state.ActivatedGeneration != 0 || state.Mode != agentRuntimeManagedPending {
		t.Fatalf("Master ACK must not imply activation: %+v", state)
	}
	if err := activateAgentManagedPolicy(1, "req-1", digest); err != nil { t.Fatal(err) }
	state, err = readAgentRuntimeLifecycleState()
	if err != nil { t.Fatal(err) }
	if state.Mode != agentRuntimeManaged || !state.EverManaged || !state.PolicyActivated ||
		state.AppliedGeneration != 1 || state.AcknowledgedGeneration != 1 || state.ActivatedGeneration != 1 ||
		state.LastKnownGoodSHA256 != digest || state.LastKnownGoodGeneration != 1 ||
		!state.ActivationReceiptPending || state.LastActivatedRequestID != "req-1" {
		t.Fatalf("activation must persist a pending controller receipt: %+v", state)
	}
	if err := acknowledgeAgentManagedActivationReceipt(1,"req-1",digest,smartDigest); err != nil { t.Fatal(err) }
	state, err = readAgentRuntimeLifecycleState()
	if err != nil { t.Fatal(err) }
	if state.ActivationReceiptPending { t.Fatalf("receipt ACK should clear retry latch: %+v",state) }
	if err := acknowledgeAgentManagedActivationReceipt(1,"req-1",digest,smartDigest); err == nil { t.Fatal("duplicate local receipt ACK after latch cleared must be rejected") }
}

func TestAgentRuntimeLifecycleRejectsWrongIdentityDigestAndGeneration(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MIHOMO_HOME", dir)
	if err := initializeAgentRuntimeLifecycleState(); err != nil { t.Fatal(err) }
	digest := testRuntimeDigest('c')
	if err := beginAgentManagedPolicyApply(4, "req-4", digest, ""); err != nil { t.Fatal(err) }
	if err := markAgentManagedPolicyApplied(4, "wrong-request", digest, ""); err == nil { t.Fatal("wrong request ID must be rejected") }
	if err := markAgentManagedPolicyApplied(3, "req-4", digest, ""); err == nil { t.Fatal("stale generation must be rejected") }
	if err := markAgentManagedPolicyApplied(4, "req-4", testRuntimeDigest('d'), ""); err == nil { t.Fatal("wrong digest must be rejected") }
	if err := markAgentManagedPolicyApplied(4, "req-4", digest, ""); err != nil { t.Fatal(err) }
	if err := acknowledgeAgentManagedPolicy(4, "req-4", testRuntimeDigest('d')); err == nil { t.Fatal("wrong ACK digest must be rejected") }
	if err := acknowledgeAgentManagedPolicy(4, "req-4", digest); err != nil { t.Fatal(err) }
	if err := beginAgentManagedPolicyApply(4, "req-4b", digest, ""); err == nil { t.Fatal("generation replay must be rejected") }
}

func TestAgentRuntimeLifecycleBootstrapRollbackDoesNotReuseGeneration(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MIHOMO_HOME", dir)
	if err := initializeAgentRuntimeLifecycleState(); err != nil { t.Fatal(err) }
	first := testRuntimeDigest('e')
	if err := beginAgentManagedPolicyApply(7, "req-7", first, ""); err != nil { t.Fatal(err) }
	if err := abortAgentManagedPolicyApply(true, ""); err != nil { t.Fatal(err) }
	state, err := readAgentRuntimeLifecycleState()
	if err != nil { t.Fatal(err) }
	if state.Mode != agentRuntimeBootstrapDirect || state.Generation != 7 || state.AppliedGeneration != 0 {
		t.Fatalf("rollback must restore Bootstrap without lowering highest-seen generation: %+v", state)
	}
	if err := beginAgentManagedPolicyApply(7, "replay-7", first, ""); err == nil {
		t.Fatal("rolled-back generation must never be reusable")
	}
	if err := beginAgentManagedPolicyApply(8, "req-8", first, ""); err != nil {
		t.Fatalf("next higher generation should be accepted: %v", err)
	}
}

func TestAgentRuntimeLifecycleLKGRestoreRequiresVerifiedDigest(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MIHOMO_HOME", dir)
	if err := initializeAgentRuntimeLifecycleState(); err != nil { t.Fatal(err) }
	first := testRuntimeDigest('a')
	if err := beginAgentManagedPolicyApply(1, "req-1", first, ""); err != nil { t.Fatal(err) }
	if err := markAgentManagedPolicyApplied(1, "req-1", first, ""); err != nil { t.Fatal(err) }
	if err := acknowledgeAgentManagedPolicy(1, "req-1", first); err != nil { t.Fatal(err) }
	if err := activateAgentManagedPolicy(1, "req-1", first); err != nil { t.Fatal(err) }
	if err := acknowledgeAgentManagedActivationReceipt(1, "req-1", first, ""); err != nil { t.Fatal(err) }

	second := testRuntimeDigest('b')
	if err := beginAgentManagedPolicyApply(2, "req-2", second, ""); err != nil { t.Fatal(err) }
	if err := markAgentManagedPolicyApplied(2, "req-2", second, ""); err != nil { t.Fatal(err) }
	if err := abortAgentManagedPolicyApply(true, ""); err != nil { t.Fatal(err) }
	state, err := readAgentRuntimeLifecycleState()
	if err != nil { t.Fatal(err) }
	if state.Mode != agentRuntimeLocked { t.Fatalf("unverified LKG rollback must lock, got %+v", state) }

	// Re-create a known Managed state and prove only the exact restored LKG
	// digest can return the runtime to Managed after an interrupted update.
	t.Setenv("MIHOMO_HOME", t.TempDir())
	if err := initializeAgentRuntimeLifecycleState(); err != nil { t.Fatal(err) }
	if err := beginAgentManagedPolicyApply(1, "req-1", first, ""); err != nil { t.Fatal(err) }
	if err := markAgentManagedPolicyApplied(1, "req-1", first, ""); err != nil { t.Fatal(err) }
	if err := acknowledgeAgentManagedPolicy(1, "req-1", first); err != nil { t.Fatal(err) }
	if err := activateAgentManagedPolicy(1, "req-1", first); err != nil { t.Fatal(err) }
	if err := acknowledgeAgentManagedActivationReceipt(1, "req-1", first, ""); err != nil { t.Fatal(err) }
	if err := beginAgentManagedPolicyApply(2, "req-2", second, ""); err != nil { t.Fatal(err) }
	if err := abortAgentManagedPolicyApply(true, first); err != nil { t.Fatal(err) }
	state, err = readAgentRuntimeLifecycleState()
	if err != nil { t.Fatal(err) }
	if state.Mode != agentRuntimeManaged || state.Generation != 2 || state.PolicySHA256 != first || state.ActivatedGeneration != 1 {
		t.Fatalf("verified LKG rollback should restore prior Managed policy without lowering highest-seen generation: %+v", state)
	}
	if err := beginAgentManagedPolicyApply(3, "req-3", testRuntimeDigest('c'), ""); err != nil {
		t.Fatalf("next apply must advance beyond failed generation 2: %v", err)
	}
}

func TestActivationReceiptCanBeRetriedWithoutUnlockingLockedRuntime(t *testing.T) {
	t.Setenv("MIHOMO_HOME", t.TempDir())
	if err := initializeAgentRuntimeLifecycleState(); err != nil { t.Fatal(err) }
	digest := testRuntimeDigest('a')
	if err := beginAgentManagedPolicyApply(1,"req-locked",digest,""); err != nil { t.Fatal(err) }
	if err := markAgentManagedPolicyApplied(1,"req-locked",digest,""); err != nil { t.Fatal(err) }
	if err := acknowledgeAgentManagedPolicy(1,"req-locked",digest); err != nil { t.Fatal(err) }
	if err := activateAgentManagedPolicy(1,"req-locked",digest); err != nil { t.Fatal(err) }
	if err := lockAgentRuntimeLifecycle("test locked state"); err != nil { t.Fatal(err) }
	state, err := readAgentRuntimeLifecycleState()
	if err != nil { t.Fatal(err) }
	if state.Mode != agentRuntimeLocked || !state.ActivationReceiptPending { t.Fatalf("Locked must preserve the pending historical activation receipt: %+v",state) }
	if err := acknowledgeAgentManagedActivationReceipt(1,"req-locked",digest,""); err != nil { t.Fatal(err) }
	state, err = readAgentRuntimeLifecycleState()
	if err != nil { t.Fatal(err) }
	if state.Mode != agentRuntimeLocked || state.ActivationReceiptPending { t.Fatalf("receipt ACK must not unlock the runtime: %+v",state) }
}

func TestAgentRuntimeLifecycleRejectsCorruptAndSymlinkState(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MIHOMO_HOME", dir)
	path := agentRuntimeLifecycleStatePath()
	if err := os.WriteFile(path, []byte(`{"schema_version":2,"mode":"bootstrap_direct","mode":"managed","ever_managed":false,"policy_activated":false,"generation":0,"applied_generation":0,"acknowledged_generation":0,"activated_generation":0,"policy_sha256":"","last_known_good_sha256":"","last_known_good_generation":0,"capability":"smartdns"}`), 0600); err != nil { t.Fatal(err) }
	if _, err := readAgentRuntimeLifecycleState(); err == nil { t.Fatal("duplicate JSON keys must be rejected") }
	if err := os.Remove(path); err != nil { t.Fatal(err) }
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("{}"), 0600); err != nil { t.Fatal(err) }
	if err := os.Symlink(target, path); err != nil { t.Fatal(err) }
	if _, err := readAgentRuntimeLifecycleState(); err == nil { t.Fatal("symlink lifecycle state must be rejected") }
}

func TestAgentUnchangedConfigRequiresExactActivatedGenerationAndMihomoDigest(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MIHOMO_HOME", dir)
	if err := initializeAgentRuntimeLifecycleState(); err != nil { t.Fatal(err) }
	if err := validateAgentUnchangedConfigForLifecycle(0, "", ""); err != nil {
		t.Fatalf("first-install Bootstrap Direct may accept legacy unchanged response: %v", err)
	}
	policyDigest := testRuntimeDigest('a')
	smartDNSDigest := testRuntimeDigest('b')
	if err := beginAgentManagedPolicyApply(3, "req-3", policyDigest, smartDNSDigest); err != nil { t.Fatal(err) }
	if err := markAgentManagedPolicyApplied(3, "req-3", policyDigest, smartDNSDigest); err != nil { t.Fatal(err) }
	if err := acknowledgeAgentManagedPolicy(3, "req-3", policyDigest); err != nil { t.Fatal(err) }
	if err := activateAgentManagedPolicy(3, "req-3", policyDigest); err != nil { t.Fatal(err) }
	if err := validateAgentUnchangedConfigForLifecycle(3, policyDigest, smartDNSDigest); err != nil {
		t.Fatalf("exact active generation and digest set should be accepted: %v", err)
	}
	cases := []struct { name string; generation uint64; policy, smart string }{
		{name: "stale generation", generation: 2, policy: policyDigest, smart: smartDNSDigest},
		{name: "future generation", generation: 4, policy: policyDigest, smart: smartDNSDigest},
		{name: "wrong policy digest", generation: 3, policy: testRuntimeDigest('c'), smart: smartDNSDigest},
		}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateAgentUnchangedConfigForLifecycle(tc.generation, tc.policy, tc.smart); err == nil {
				t.Fatalf("mismatched unchanged snapshot was accepted: %+v", tc)
			}
		})
	}
}

func TestAgentSmartDNSSnapshotRequiresPayloadDigestPair(t *testing.T) {
	valid := testRuntimeDigest('f')
	cases := []struct { name, payload, digest string; wantErr bool }{
		{name: "both omitted"},
		{name: "both supplied", payload: "bind :6053", digest: valid},
		{name: "payload without digest", payload: "bind :6053", wantErr: true},
		{name: "digest without payload", digest: valid, wantErr: true},
		{name: "invalid digest", payload: "bind :6053", digest: "not-a-digest", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateAgentSmartDNSSnapshotPair(tc.payload, tc.digest)
			if (err != nil) != tc.wantErr { t.Fatalf("validation error=%v, wantErr=%v", err, tc.wantErr) }
		})
	}
}

func TestAgentPendingPolicyTransactionResumesOnlyExactIdentityAfterReconnect(t *testing.T) {
	t.Setenv("MIHOMO_HOME", t.TempDir())
	if err := initializeAgentRuntimeLifecycleState(); err != nil { t.Fatal(err) }
	policy := testRuntimeDigest('a')
	smart := testRuntimeDigest('b')
	if err := beginAgentManagedPolicyApply(9, "stable-request-9", policy, smart); err != nil { t.Fatal(err) }
	if err := markAgentManagedPolicyApplied(9, "stable-request-9", policy, smart); err != nil { t.Fatal(err) }
	if err := validateAgentConfigGenerationForLifecycle(9); err != nil {
		t.Fatalf("the exact pending generation must be eligible for recovery: %v", err)
	}
	if err := beginAgentManagedPolicyApply(9, "stable-request-9", policy, smart); err != nil {
		t.Fatalf("exact pending transaction must resume idempotently: %v", err)
	}
	if err := beginAgentManagedPolicyApply(9, "new-request-9", policy, smart); err == nil {
		t.Fatal("pending transaction must reject a different request ID")
	}
	if err := beginAgentManagedPolicyApply(9, "stable-request-9", testRuntimeDigest('c'), smart); err == nil {
		t.Fatal("pending transaction must reject a different policy digest")
	}
	if err := validateAgentConfigGenerationForLifecycle(10); err == nil {
		t.Fatal("pending transaction must reject a newer generation before resolution")
	}
}


func TestAgentManagedSmartDNSDigestExcludesAgentLocalConfig(t *testing.T) {
	localConfig := []byte("bind :6053\ncache-size 4096\n")
	if len(localConfig) == 0 {
		t.Fatal("fixture must represent an existing Agent-local SmartDNS config")
	}
	if got := agentManagedSmartDNSTargetDigest("", "", true); got != "" {
		t.Fatalf("omitted controller SmartDNS snapshot must have empty Managed digest, got %q", got)
	}
	if got := agentManagedSmartDNSObservedDigest(localConfig, ""); got != "" {
		t.Fatalf("Agent-local SmartDNS must not enter Managed unchanged digest, got %q", got)
	}
	managed := "bind :6054\ncache-size 8192\n"
	managedDigest := controllerConfigHash([]byte(managed))
	if got := agentManagedSmartDNSTargetDigest(managed, managedDigest, true); got != managedDigest {
		t.Fatalf("controller-managed SmartDNS snapshot digest=%q want %q", got, managedDigest)
	}
	observed := controllerConfigHash(localConfig)
	if got := agentManagedSmartDNSObservedDigest(localConfig, managedDigest); got != observed {
		t.Fatalf("managed SmartDNS must report the observed local digest=%q want %q", got, observed)
	}
	if got := agentManagedSmartDNSObservedDigest(nil, managedDigest); got != "" {
		t.Fatalf("missing local SmartDNS file must report empty observed digest, got %q", got)
	}
	if got := agentManagedSmartDNSTargetDigest(managed, managedDigest, false); got != "" {
		t.Fatalf("unsupported SmartDNS capability must not bind a Managed digest, got %q", got)
	}
}


func TestAgentRuntimeLifecycleMigratesSchemaV2AndDropsLegacySmartDNSDigests(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MIHOMO_HOME", dir)
	previous := agentSupportsSmartDNS
	agentSupportsSmartDNS = "false"
	t.Cleanup(func() { agentSupportsSmartDNS = previous })

	policyDigest := testRuntimeDigest('a')
	smartDigest := testRuntimeDigest('b')
	legacy := agentRuntimeLifecycleState{
		SchemaVersion: 2,
		Mode: agentRuntimeManaged,
		EverManaged: true,
		PolicyActivated: true,
		Generation: 12,
		AppliedGeneration: 12,
		AcknowledgedGeneration: 12,
		ActivatedGeneration: 12,
		PolicySHA256: policyDigest,
		LastKnownGoodSHA256: policyDigest,
		LastKnownGoodSmartDNSSHA256: smartDigest,
		LastKnownGoodGeneration: 12,
		AppliedSHA256: policyDigest,
		AppliedSmartDNSSHA256: smartDigest,
		LastActivatedRequestID: "legacy-request-12",
		ActivationReceiptPending: true,
		Capability: "smartdns",
	}
	data, err := json.Marshal(legacy)
	if err != nil { t.Fatal(err) }
	var legacyFields map[string]any
	if err := json.Unmarshal(data, &legacyFields); err != nil { t.Fatal(err) }
	legacyFields["last_known_good_smartdns_sha256"] = smartDigest
	legacyFields["applied_smartdns_sha256"] = smartDigest
	legacyFields["pending_smartdns_sha256"] = ""
	data, err = json.Marshal(legacyFields)
	if err != nil { t.Fatal(err) }
	if err := os.WriteFile(agentRuntimeLifecycleStatePath(), data, 0600); err != nil { t.Fatal(err) }

	got, err := readAgentRuntimeLifecycleState()
	if err != nil { t.Fatalf("legacy SmartDNS lifecycle state should migrate: %v", err) }
	if got.Capability != "mihomo_only" || got.Generation != 12 ||
		got.AppliedGeneration != 12 || got.AcknowledgedGeneration != 12 ||
		got.ActivatedGeneration != 12 || got.PolicySHA256 != policyDigest ||
		got.LastKnownGoodSHA256 != policyDigest ||
		got.ActivationReceiptPending != true || got.LastActivatedRequestID != "legacy-request-12" {
		t.Fatalf("capability migration lost lifecycle/LKG state: %+v", got)
	}
	persisted, err := os.ReadFile(agentRuntimeLifecycleStatePath())
	if err != nil { t.Fatal(err) }
	var persistedState agentRuntimeLifecycleState
	if err := json.Unmarshal(persisted, &persistedState); err != nil { t.Fatal(err) }
	if persistedState.Capability != "mihomo_only" || persistedState.SchemaVersion != 3 {
		t.Fatalf("schema/capability migration was not durably persisted: %+v", persistedState)
	}
	var persistedFields map[string]any
	if err := json.Unmarshal(persisted, &persistedFields); err != nil { t.Fatal(err) }
	for _, key := range []string{"last_known_good_smartdns_sha256", "applied_smartdns_sha256", "pending_smartdns_sha256"} {
		if _, exists := persistedFields[key]; exists { t.Fatalf("schema v3 persisted removed SmartDNS field %q", key) }
	}
}

func TestAgentRuntimeLifecycleRejectsUnrelatedCapabilityChange(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MIHOMO_HOME", dir)
	previous := agentSupportsSmartDNS
	agentSupportsSmartDNS = "false"
	t.Cleanup(func() { agentSupportsSmartDNS = previous })

	state := agentRuntimeLifecycleState{
		SchemaVersion: agentRuntimeStateSchemaVersion,
		Mode: agentRuntimeBootstrapDirect,
		Capability: "routeros",
	}
	data, err := json.Marshal(state)
	if err != nil { t.Fatal(err) }
	if err := os.WriteFile(agentRuntimeLifecycleStatePath(), data, 0600); err != nil { t.Fatal(err) }
	if _, err := readAgentRuntimeLifecycleState(); err == nil {
		t.Fatal("unrelated RouterOS capability change must remain rejected")
	}
}
