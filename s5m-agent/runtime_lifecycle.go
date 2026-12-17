package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type agentRuntimeMode string

const (
	agentRuntimeBootstrapDirect agentRuntimeMode = "bootstrap_direct"
	agentRuntimeManagedPending agentRuntimeMode = "managed_pending"
	agentRuntimeManaged agentRuntimeMode = "managed"
	agentRuntimeManagedRecovery agentRuntimeMode = "managed_recovery"
	agentRuntimeLocked agentRuntimeMode = "locked"
)

const agentRuntimeStateSchemaVersion = 2

const (
	agentRuntimeLockReasonAuthorizationRevoked = "authorization_revoked"
	agentRuntimeLockReasonTransactionRecovery = "transaction_rollback_pending_recovery"
)

type agentRuntimeLifecycleState struct {
	SchemaVersion int `json:"schema_version"`
	Mode agentRuntimeMode `json:"mode"`
	EverManaged bool `json:"ever_managed"`
	PolicyActivated bool `json:"policy_activated"`
	Generation uint64 `json:"generation"`
	AppliedGeneration uint64 `json:"applied_generation"`
	AcknowledgedGeneration uint64 `json:"acknowledged_generation"`
	ActivatedGeneration uint64 `json:"activated_generation"`
	PolicySHA256 string `json:"policy_sha256"`
	LastKnownGoodSHA256 string `json:"last_known_good_sha256"`
	LastKnownGoodSmartDNSSHA256 string `json:"last_known_good_smartdns_sha256"`
	LastKnownGoodGeneration uint64 `json:"last_known_good_generation"`
	AppliedSHA256 string `json:"applied_sha256,omitempty"`
	AppliedSmartDNSSHA256 string `json:"applied_smartdns_sha256,omitempty"`
	PendingRequestID string `json:"pending_request_id,omitempty"`
	PendingPolicySHA256 string `json:"pending_policy_sha256,omitempty"`
	PendingSmartDNSSHA256 string `json:"pending_smartdns_sha256,omitempty"`
	PendingFrom agentRuntimeMode `json:"pending_from,omitempty"`
	LastActivatedRequestID string `json:"last_activated_request_id,omitempty"`
	ActivationReceiptPending bool `json:"activation_receipt_pending,omitempty"`
	Capability string `json:"capability"`
	LockReason string `json:"lock_reason,omitempty"`
}

var errAgentRuntimeStateCorrupt = errors.New("Agent runtime lifecycle state is corrupt")

func agentRuntimeLifecycleStatePath() string {
	return filepath.Join(mihomoHome(), ".s5m-runtime-state.json")
}

func currentAgentRuntimeCapability() string {
	if isRouterOSRuntime() { return "routeros" }
	if !smartDNSFeatureSupported() { return "no_smartdns" }
	return "smartdns"
}

func validAgentRuntimeSHA256(value string, optional bool) bool {
	if value == "" { return optional }
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32 && value == stringLowerHex(value)
}

func stringLowerHex(value string) string {
	out := []byte(value)
	for i := range out {
		if out[i] >= 'A' && out[i] <= 'F' { out[i] += 'a' - 'A' }
	}
	return string(out)
}

func validateAgentRuntimeLifecycleState(s agentRuntimeLifecycleState) error {
	if s.SchemaVersion != agentRuntimeStateSchemaVersion {
		return fmt.Errorf("%w: unsupported schema version %d", errAgentRuntimeStateCorrupt, s.SchemaVersion)
	}
	switch s.Mode {
	case agentRuntimeBootstrapDirect, agentRuntimeManagedPending, agentRuntimeManaged, agentRuntimeManagedRecovery, agentRuntimeLocked:
	default:
		return fmt.Errorf("%w: unknown mode %q", errAgentRuntimeStateCorrupt, s.Mode)
	}
	if s.Capability != "smartdns" && s.Capability != "no_smartdns" && s.Capability != "routeros" {
		return fmt.Errorf("%w: invalid image capability", errAgentRuntimeStateCorrupt)
	}
	if s.PolicyActivated != s.EverManaged {
		return fmt.Errorf("%w: activation latch is inconsistent", errAgentRuntimeStateCorrupt)
	}
	if s.PolicyActivated && s.Mode == agentRuntimeBootstrapDirect {
		return fmt.Errorf("%w: activated policy cannot enter Bootstrap Direct", errAgentRuntimeStateCorrupt)
	}
	if s.ActivationReceiptPending && ((s.Mode != agentRuntimeManaged && s.Mode != agentRuntimeLocked) || s.ActivatedGeneration == 0 || s.LastActivatedRequestID == "" || s.PolicySHA256 == "") {
		return fmt.Errorf("%w: activation receipt retry state is incomplete", errAgentRuntimeStateCorrupt)
	}
	if s.AcknowledgedGeneration > s.AppliedGeneration || s.AppliedGeneration > s.Generation ||
		s.ActivatedGeneration > s.AcknowledgedGeneration || s.LastKnownGoodGeneration > s.ActivatedGeneration {
		return fmt.Errorf("%w: policy generation ordering is invalid", errAgentRuntimeStateCorrupt)
	}
	if !validAgentRuntimeSHA256(s.PolicySHA256, true) ||
		!validAgentRuntimeSHA256(s.LastKnownGoodSHA256, true) ||
		!validAgentRuntimeSHA256(s.LastKnownGoodSmartDNSSHA256, true) ||
		!validAgentRuntimeSHA256(s.AppliedSHA256, true) ||
		!validAgentRuntimeSHA256(s.AppliedSmartDNSSHA256, true) ||
		!validAgentRuntimeSHA256(s.PendingPolicySHA256, true) ||
		!validAgentRuntimeSHA256(s.PendingSmartDNSSHA256, true) {
		return fmt.Errorf("%w: invalid policy digest", errAgentRuntimeStateCorrupt)
	}
	if s.Mode == agentRuntimeManaged && (!s.PolicyActivated || s.Generation == 0 ||
		s.AppliedGeneration == 0 || s.AppliedGeneration != s.AcknowledgedGeneration ||
		s.ActivatedGeneration != s.AppliedGeneration || s.PolicySHA256 == "" ||
		s.LastKnownGoodSHA256 != s.PolicySHA256 || s.LastKnownGoodGeneration != s.ActivatedGeneration) {
		return fmt.Errorf("%w: Managed mode lacks a fully acknowledged and activated generation", errAgentRuntimeStateCorrupt)
	}
	if s.Mode == agentRuntimeManagedPending {
		if s.PendingFrom != agentRuntimeBootstrapDirect && s.PendingFrom != agentRuntimeManaged && s.PendingFrom != agentRuntimeLocked {
			return fmt.Errorf("%w: invalid pending source mode", errAgentRuntimeStateCorrupt)
		}
		if s.PendingFrom == agentRuntimeBootstrapDirect && s.EverManaged {
			return fmt.Errorf("%w: Bootstrap cannot be re-entered after activation", errAgentRuntimeStateCorrupt)
		}
		if s.Generation == 0 || s.PendingRequestID == "" || s.PendingPolicySHA256 == "" {
			return fmt.Errorf("%w: pending transaction is missing request identity or digest", errAgentRuntimeStateCorrupt)
		}
	}
	return nil
}

// activatedRuntimeConfigGeneration exposes a generation only after the full
// managed policy lifecycle has been acknowledged and activated. Bootstrap,
// pending, recovery and locked states are never DNS-ready generations.
func activatedRuntimeConfigGeneration(state agentRuntimeLifecycleState) uint64 {
	if state.Mode != agentRuntimeManaged || !state.PolicyActivated ||
		state.Generation == 0 || state.AppliedGeneration == 0 ||
		state.AppliedGeneration != state.AcknowledgedGeneration ||
		state.ActivatedGeneration != state.AppliedGeneration {
		return 0
	}
	return state.ActivatedGeneration
}

func readAgentRuntimeLifecycleState() (agentRuntimeLifecycleState, error) {
	path := agentRuntimeLifecycleStatePath()
	data, err := readTransactionFileNoFollow(path, 64<<10)
	if err != nil { return agentRuntimeLifecycleState{}, err }
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return agentRuntimeLifecycleState{}, fmt.Errorf("%w: %v", errAgentRuntimeStateCorrupt, err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var state agentRuntimeLifecycleState
	if err := decoder.Decode(&state); err != nil {
		return agentRuntimeLifecycleState{}, fmt.Errorf("%w: %v", errAgentRuntimeStateCorrupt, err)
	}
	if err := validateAgentRuntimeLifecycleState(state); err != nil { return agentRuntimeLifecycleState{}, err }
	if state.Capability != currentAgentRuntimeCapability() {
		return agentRuntimeLifecycleState{}, fmt.Errorf("%w: image capability changed from %s to %s", errAgentRuntimeStateCorrupt, state.Capability, currentAgentRuntimeCapability())
	}
	return state, nil
}

func writeAgentRuntimeLifecycleState(state agentRuntimeLifecycleState) error {
	if err := validateAgentRuntimeLifecycleState(state); err != nil { return err }
	if state.Capability != currentAgentRuntimeCapability() {
		return fmt.Errorf("refusing to write lifecycle state for a different image capability")
	}
	data, err := json.Marshal(state)
	if err != nil { return err }
	if len(data) == 0 || len(data) > 64<<10 { return fmt.Errorf("Agent runtime lifecycle state exceeds size limit") }
	return atomicWriteFile(agentRuntimeLifecycleStatePath(), data, 0600)
}

// initializeAgentRuntimeLifecycleState creates Bootstrap Direct only for a
// genuinely unbound first install. Missing state on an already-bound volume is
// ambiguous and must not grant direct egress.
func initializeAgentRuntimeLifecycleState() error {
	if err := os.MkdirAll(mihomoHome(), 0700); err != nil { return err }
	state, err := readAgentRuntimeLifecycleState()
	if err == nil { return nil }
	if !os.IsNotExist(err) { return fmt.Errorf("refusing to replace invalid Agent runtime state: %w", err) }
	_, bindingErr := readSmartDNSFileNoFollow(filepath.Join(mihomoHome(), "agent.json"), 64<<10)
	if bindingErr != nil && !os.IsNotExist(bindingErr) {
		return fmt.Errorf("cannot establish clean unbound installation: %w", bindingErr)
	}
	state = agentRuntimeLifecycleState{SchemaVersion: agentRuntimeStateSchemaVersion, Capability: currentAgentRuntimeCapability()}
	if bindingErr == nil {
		state.Mode = agentRuntimeLocked
		state.EverManaged = true
		state.PolicyActivated = true
	} else {
		state.Mode = agentRuntimeBootstrapDirect
	}
	return writeAgentRuntimeLifecycleState(state)
}

func agentRuntimeBootstrapAllowed() (bool, error) {
	state, err := readAgentRuntimeLifecycleState()
	if err != nil { return false, err }
	return state.Mode == agentRuntimeBootstrapDirect && !state.EverManaged && !state.PolicyActivated, nil
}


// validateAgentConfigGenerationForLifecycle keeps legacy generation-zero
// compatibility limited to a never-managed Bootstrap Direct installation.
// Once an Agent has entered Managed (or is recovering/locked/pending), an old
// controller must not be able to bypass the generation and ACK protocol.
func validateAgentConfigGenerationForLifecycle(generation uint64) error {
	state, err := readAgentRuntimeLifecycleState()
	if err != nil {
		return fmt.Errorf("cannot validate controller config generation against Agent lifecycle state: %w", err)
	}
	if generation == 0 {
		if state.Mode != agentRuntimeBootstrapDirect || state.EverManaged || state.PolicyActivated {
			return fmt.Errorf("legacy generation-zero config is forbidden outside first-install Bootstrap Direct mode")
		}
		return nil
	}
	if state.Mode == agentRuntimeManagedPending && generation != state.Generation {
		return fmt.Errorf("Agent has an unresolved policy transaction; only its exact generation may be resumed")
	}
	if state.Mode == agentRuntimeLocked && generation <= state.Generation {
		return fmt.Errorf("Agent runtime is Locked; recovery requires a strictly newer authenticated policy generation")
	}
	// This validator is reached only inside an authenticated Master WebSocket
	// session. A Locked Agent may therefore begin recovery with a strictly newer
	// generation; beginAgentManagedPolicyApply additionally records PendingFrom
	// as Locked and preserves the immutable ever-managed latch. Legacy generation
	// zero and stale/replayed generations remain rejected above.
	return nil
}

// validateAgentUnchangedConfigForLifecycle prevents an unchanged response from
// acknowledging a controller snapshot that is not the Agent's durably activated
// Managed generation. Bootstrap compatibility is limited to generation zero.
// validateAgentSmartDNSSnapshotPair rejects partial SmartDNS snapshots. A
// digest without bytes (or bytes without a digest) cannot be part of an immutable
// cross-component Apply transaction.
func validateAgentSmartDNSSnapshotPair(yamlPayload, digest string) error {
	hasPayload := strings.TrimSpace(yamlPayload) != ""
	hasDigest := strings.TrimSpace(digest) != ""
	if hasPayload != hasDigest {
		return fmt.Errorf("SmartDNS YAML and SHA-256 must be supplied together")
	}
	if hasDigest && !validAgentRuntimeSHA256(strings.TrimSpace(digest), false) {
		return fmt.Errorf("SmartDNS snapshot SHA-256 is invalid")
	}
	return nil
}

func validateAgentUnchangedConfigForLifecycle(generation uint64, policyDigest, smartDNSDigest string) error {
	state, err := readAgentRuntimeLifecycleState()
	if err != nil {
		return fmt.Errorf("cannot validate unchanged config against Agent lifecycle state: %w", err)
	}
	if generation == 0 {
		if state.Mode != agentRuntimeBootstrapDirect || state.EverManaged || state.PolicyActivated {
			return fmt.Errorf("generation-zero unchanged config is forbidden outside first-install Bootstrap Direct mode")
		}
		return nil
	}
	if state.Mode != agentRuntimeManaged || state.Generation != generation ||
		state.AppliedGeneration != generation || state.AcknowledgedGeneration != generation ||
		state.ActivatedGeneration != generation || state.PolicySHA256 != policyDigest ||
		state.LastKnownGoodSHA256 != policyDigest || state.LastKnownGoodSmartDNSSHA256 != smartDNSDigest {
		return fmt.Errorf("controller unchanged response does not match the durably active Agent generation and digest set")
	}
	return nil
}

// beginAgentManagedPolicyApply durably reserves a strictly newer generation
// and binds it to one request and both canonical payload digests before mutation.
func beginAgentManagedPolicyApply(generation uint64, requestID, policyDigest, smartDNSDigest string) error {
	state, err := readAgentRuntimeLifecycleState()
	if err != nil { return err }
	if requestID == "" || len(requestID) > 128 || !validAgentRuntimeSHA256(policyDigest, false) ||
		!validAgentRuntimeSHA256(smartDNSDigest, true) {
		return fmt.Errorf("policy transaction request identity or digest is invalid")
	}
	if state.Mode == agentRuntimeManagedPending {
		if state.Generation == generation && state.PendingRequestID == requestID &&
			state.PendingPolicySHA256 == policyDigest && state.PendingSmartDNSSHA256 == smartDNSDigest {
			return nil // Resume only the exact durable transaction after reconnect/restart.
		}
		return fmt.Errorf("a different Agent policy transaction is already pending")
	}
	if generation == 0 || generation <= state.Generation {
		return fmt.Errorf("policy generation must be strictly greater than the persisted generation")
	}
	if state.Mode != agentRuntimeBootstrapDirect && state.Mode != agentRuntimeManaged && state.Mode != agentRuntimeLocked {
		return fmt.Errorf("Agent lifecycle mode %q does not accept a policy apply", state.Mode)
	}
	if state.Mode == agentRuntimeBootstrapDirect && state.EverManaged {
		return fmt.Errorf("Bootstrap Direct is permanently disabled after Managed activation")
	}
	state.PendingFrom = state.Mode
	state.Mode = agentRuntimeManagedPending
	state.Generation = generation
	state.PendingRequestID = requestID
	state.PendingPolicySHA256 = policyDigest
	state.PendingSmartDNSSHA256 = smartDNSDigest
	return writeAgentRuntimeLifecycleState(state)
}

// markAgentManagedPolicyApplied records a successful local transaction only;
// it does not imply Master acknowledgement or Managed activation.
func markAgentManagedPolicyApplied(generation uint64, requestID, policyDigest, smartDNSDigest string) error {
	state, err := readAgentRuntimeLifecycleState()
	if err != nil { return err }
	if state.Mode != agentRuntimeManagedPending || state.Generation != generation ||
		state.PendingRequestID != requestID || state.PendingPolicySHA256 != policyDigest ||
		state.PendingSmartDNSSHA256 != smartDNSDigest {
		return fmt.Errorf("Applied transition does not match the pending Agent transaction")
	}
	state.AppliedGeneration = generation
	state.AppliedSHA256 = policyDigest
	state.AppliedSmartDNSSHA256 = smartDNSDigest
	return writeAgentRuntimeLifecycleState(state)
}

// acknowledgeAgentManagedPolicy records the Master-side durable receipt for
// the exact locally applied transaction.
func acknowledgeAgentManagedPolicy(generation uint64, requestID, policyDigest string) error {
	state, err := readAgentRuntimeLifecycleState()
	if err != nil { return err }
	if state.Mode != agentRuntimeManagedPending || state.AppliedGeneration != generation ||
		state.PendingRequestID != requestID || state.AppliedSHA256 != policyDigest ||
		state.AppliedSmartDNSSHA256 != state.PendingSmartDNSSHA256 {
		return fmt.Errorf("Master acknowledgement does not match the applied Agent transaction")
	}
	state.AcknowledgedGeneration = generation
	return writeAgentRuntimeLifecycleState(state)
}

// activateAgentManagedPolicy is a separate transition after the matching
// Applied acknowledgement and the caller's Managed readiness probes.
func activateAgentManagedPolicy(generation uint64, requestID, digest string) error {
	state, err := readAgentRuntimeLifecycleState()
	if err != nil { return err }
	if state.Mode != agentRuntimeManagedPending || state.Generation != generation ||
		state.AcknowledgedGeneration != generation || state.PendingRequestID != requestID ||
		state.AppliedSHA256 != digest || state.PendingPolicySHA256 != digest {
		return fmt.Errorf("Managed activation does not match the acknowledged pending generation")
	}
	state.Mode = agentRuntimeManaged
	state.PendingFrom = ""
	state.LockReason = ""
	state.EverManaged = true
	state.PolicyActivated = true
	state.ActivatedGeneration = generation
	state.PolicySHA256 = digest
	state.LastKnownGoodSHA256 = digest
	state.LastKnownGoodSmartDNSSHA256 = state.AppliedSmartDNSSHA256
	state.LastKnownGoodGeneration = generation
	state.LastActivatedRequestID = requestID
	state.ActivationReceiptPending = true
	state.PendingRequestID = ""
	state.PendingPolicySHA256 = ""
	state.PendingSmartDNSSHA256 = ""
	return writeAgentRuntimeLifecycleState(state)
}

// acknowledgeAgentManagedActivationReceipt clears the retry latch only after the
// controller confirms this exact locally activated generation and digest pair.
func acknowledgeAgentManagedActivationReceipt(generation uint64, requestID, policyDigest, smartDNSDigest string) error {
	state, err := readAgentRuntimeLifecycleState()
	if err != nil { return err }
	if (state.Mode != agentRuntimeManaged && state.Mode != agentRuntimeLocked) || !state.ActivationReceiptPending ||
		state.ActivatedGeneration != generation || state.LastActivatedRequestID != requestID ||
		state.PolicySHA256 != policyDigest || state.LastKnownGoodSmartDNSSHA256 != smartDNSDigest {
		return fmt.Errorf("controller activation receipt acknowledgement does not match the locally activated generation")
	}
	state.ActivationReceiptPending = false
	return writeAgentRuntimeLifecycleState(state)
}

// abortAgentManagedPolicyApply restores Bootstrap only before first activation.
// A previously Managed policy returns to Managed only if the caller supplies
// the exact verified LKG digest; otherwise the runtime remains Locked.
func abortAgentManagedPolicyApply(rollbackSucceeded bool, restoredDigest string) error {
	state, err := readAgentRuntimeLifecycleState()
	if err != nil { return err }
	if state.Mode != agentRuntimeManagedPending { return fmt.Errorf("no Managed policy apply is pending") }
	pendingFrom := state.PendingFrom
	if !rollbackSucceeded {
		state.Mode = agentRuntimeLocked
	} else if state.PendingFrom == agentRuntimeBootstrapDirect && !state.EverManaged {
		state.Mode = agentRuntimeBootstrapDirect
	} else if state.PendingFrom == agentRuntimeManaged && state.LastKnownGoodSHA256 != "" &&
		restoredDigest == state.LastKnownGoodSHA256 {
		state.Mode = agentRuntimeManaged
		state.AppliedGeneration = state.LastKnownGoodGeneration
		state.AppliedSHA256 = state.LastKnownGoodSHA256
		state.AppliedSmartDNSSHA256 = state.LastKnownGoodSmartDNSSHA256
		state.AcknowledgedGeneration = state.LastKnownGoodGeneration
		state.ActivatedGeneration = state.LastKnownGoodGeneration
		state.PolicySHA256 = state.LastKnownGoodSHA256
	} else {
		state.Mode = agentRuntimeLocked
	}
	if state.Mode == agentRuntimeLocked && state.LockReason == "" && pendingFrom == agentRuntimeManaged {
		// A failed rollback from a previously Managed update may be unlocked
		// after startup recovery proves the exact durable LKG snapshots. This
		// classification is never assigned to a lock originating from revoke.
		state.LockReason = agentRuntimeLockReasonTransactionRecovery
	}
	if state.Mode == agentRuntimeManaged {
		state.LockReason = ""
	}
	state.PendingFrom = ""
	state.PendingRequestID = ""
	state.PendingPolicySHA256 = ""
	state.PendingSmartDNSSHA256 = ""
	return writeAgentRuntimeLifecycleState(state)
}

// recoverLockedAgentRuntimeAfterConfigTransactionRecovery returns a previously
// Managed Agent to its exact LKG only after startup recovery has restored the
// prepared transaction's file snapshots and those snapshots match the durable
// LKG digest pair. This narrowly repairs a lock caused by an interrupted
// rollback; unrelated Locked states without a recovered prepared journal stay
// Locked.
func recoverLockedAgentRuntimeAfterConfigTransactionRecovery(record configTransactionRecoveryRecord) error {
	state, err := readAgentRuntimeLifecycleState()
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if state.Mode != agentRuntimeLocked || state.LockReason != agentRuntimeLockReasonTransactionRecovery ||
		!state.EverManaged || state.LastKnownGoodGeneration == 0 || state.LastKnownGoodSHA256 == "" ||
		state.Generation <= state.LastKnownGoodGeneration || !record.Mihomo.Existed {
		return nil
	}
	if controllerConfigHash(record.Mihomo.Data) != state.LastKnownGoodSHA256 {
		return nil
	}
	restoredSmartDNSHash := ""
	if record.SmartDNS.Existed {
		restoredSmartDNSHash = controllerConfigHash(record.SmartDNS.Data)
	}
	if restoredSmartDNSHash != state.LastKnownGoodSmartDNSSHA256 {
		return nil
	}
	currentMihomo, err := os.ReadFile(mihomoConfigPath())
	if err != nil || controllerConfigHash(currentMihomo) != state.LastKnownGoodSHA256 {
		return nil
	}
	currentSmartDNS, err := readSmartDNSFileNoFollow(smartDNSConfigPath, 8<<10)
	if err != nil && !os.IsNotExist(err) {
		return nil
	}
	currentSmartDNSHash := ""
	if len(currentSmartDNS) > 0 {
		currentSmartDNSHash = controllerConfigHash(currentSmartDNS)
	}
	if currentSmartDNSHash != state.LastKnownGoodSmartDNSSHA256 {
		return nil
	}

	state.Mode = agentRuntimeManaged
	state.LockReason = ""
	state.Generation = state.LastKnownGoodGeneration
	state.AppliedGeneration = state.LastKnownGoodGeneration
	state.AcknowledgedGeneration = state.LastKnownGoodGeneration
	state.ActivatedGeneration = state.LastKnownGoodGeneration
	state.PolicySHA256 = state.LastKnownGoodSHA256
	state.AppliedSHA256 = state.LastKnownGoodSHA256
	state.AppliedSmartDNSSHA256 = state.LastKnownGoodSmartDNSSHA256
	state.PendingFrom = ""
	state.PendingRequestID = ""
	state.PendingPolicySHA256 = ""
	state.PendingSmartDNSSHA256 = ""
	return writeAgentRuntimeLifecycleState(state)
}

func lockAgentRuntimeLifecycle(reason string) error {
	state, err := readAgentRuntimeLifecycleState()
	if err != nil { return err }
	state.Mode = agentRuntimeLocked
	state.PendingFrom = ""
	state.PendingRequestID = ""
	state.PendingPolicySHA256 = ""
	state.PendingSmartDNSSHA256 = ""
	if reason == "" { reason = "unspecified" }
	state.LockReason = reason
	return writeAgentRuntimeLifecycleState(state)
}
