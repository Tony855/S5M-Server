package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const hostEgressTrustDirectory = "/run/s5m-host-egress"

func hostEgressAttestationEnabled(routerOS bool, trustDirectory string) bool {
	if routerOS {
		return false
	}
	// A mounted trust directory is the opt-in signal that a Linux host
	// reconciler is managing Host Egress for this container. If the path is
	// absent, do not run Linux host-proof verification on ordinary router
	// containers (OpenWrt/iKuai) or generic Docker deployments.
	_, err := os.Lstat(trustDirectory)
	return err == nil || !errors.Is(err, os.ErrNotExist)
}

func hostEgressAttestationRuntimeEnabled() bool {
	return hostEgressAttestationEnabled(isRouterOSRuntime(), hostEgressTrustDirectory)
}

func readHostEgressTrustFile(path string, limit int64) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 || info.Size() < 0 || info.Size() > limit {
		return nil, fmt.Errorf("Host Egress trust file ownership, mode, type, or size is invalid")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("Host Egress trust file exceeds %d bytes", limit)
	}
	return data, nil
}

func verifyCurrentHostEgressAttestation(now time.Time) (hostEgressVerifiedAttestation, error) {
	var zero hostEgressVerifiedAttestation
	dirInfo, err := os.Lstat(hostEgressTrustDirectory)
	if err != nil {
		return zero, err
	}
	dirStat, ok := dirInfo.Sys().(*syscall.Stat_t)
	if !ok || !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 || dirStat.Uid != 0 || dirInfo.Mode().Perm()&0o022 != 0 {
		return zero, fmt.Errorf("Host Egress trust directory ownership or mode is invalid")
	}
	publicKey, err := readHostEgressTrustFile(filepath.Join(hostEgressTrustDirectory, "ed25519-public.pem"), 4096)
	if err != nil {
		return zero, fmt.Errorf("read Host Egress public key: %w", err)
	}
	fingerprintBytes, err := readHostEgressTrustFile(filepath.Join(hostEgressTrustDirectory, "ed25519-public-fingerprint.sha256"), 128)
	if err != nil {
		return zero, fmt.Errorf("read Host Egress public-key fingerprint: %w", err)
	}
	if len(fingerprintBytes) != 65 || fingerprintBytes[64] != '\n' {
		return zero, fmt.Errorf("Host Egress public-key fingerprint format is invalid")
	}
	fingerprint := strings.TrimSuffix(string(fingerprintBytes), "\n")
	if !hostEgressDigestRE.MatchString(fingerprint) {
		return zero, fmt.Errorf("Host Egress public-key fingerprint format is invalid")
	}
	identityData, err := readHostEgressTrustFile(filepath.Join(hostEgressTrustDirectory, "current-identity.json"), 16*1024)
	if err != nil {
		return zero, fmt.Errorf("read Host Egress identity snapshot: %w", err)
	}
	attestationData, err := readHostEgressTrustFile(filepath.Join(hostEgressTrustDirectory, "current-attestation.json"), 16*1024)
	if err != nil {
		return zero, fmt.Errorf("read Host Egress signed attestation: %w", err)
	}

	lifecycle, err := readAgentRuntimeLifecycleState()
	if err != nil {
		return zero, fmt.Errorf("read Agent runtime lifecycle: %w", err)
	}
	if lifecycle.Mode != agentRuntimeManaged || !lifecycle.PolicyActivated || lifecycle.ActivatedGeneration == 0 || lifecycle.LastActivatedRequestID == "" {
		return zero, fmt.Errorf("Agent runtime lifecycle is not fully activated in Managed mode")
	}
	activeConfig, err := configHashSource()
	if err != nil {
		return zero, fmt.Errorf("read active Agent config for Host Egress binding: %w", err)
	}
	if len(activeConfig) == 0 {
		return zero, fmt.Errorf("active Agent config for Host Egress binding is empty")
	}
	runtimeSHA := controllerConfigHash(activeConfig)
	if runtimeSHA == "" || lifecycle.PolicySHA256 != runtimeSHA || lifecycle.LastKnownGoodSHA256 != runtimeSHA {
		return zero, fmt.Errorf("active Agent config does not match the activated lifecycle generation")
	}
	expected := hostEgressAttestationExpected{
		ConfigRequestID: lifecycle.LastActivatedRequestID,
		ConfigGeneration: lifecycle.ActivatedGeneration,
		RuntimeConfigSHA256: runtimeSHA,
	}
	verified, err := verifyHostEgressAttestationWithIdentity(attestationData, publicKey, fingerprint, identityData, expected, now)
	if err != nil {
		return zero, fmt.Errorf("verify Host Egress signed evidence: %w", err)
	}
	return verified, nil
}

func applyHostEgressAttestationStatus(status map[string]any, now time.Time) (hostEgressVerifiedAttestation, error) {
	verified, err := verifyCurrentHostEgressAttestation(now)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			status["host_egress_attestation_verified"] = false
			status["host_egress_attestation_error"] = "Host Egress signed evidence is unavailable or failed verification"
		}
		return hostEgressVerifiedAttestation{}, err
	}
	status["host_egress_attestation_verified"] = true
	status["host_egress_attestation_schema"] = verified.Payload.Schema
	status["host_egress_transaction_id"] = verified.Payload.TransactionID
	status["host_egress_generation"] = verified.Payload.HostEgressGeneration
	status["host_attestation_sha256"] = verified.PayloadSHA256
	if verified.Payload.Schema == "s5m.host-egress.payload.v2" {
		status["plan_generation"] = verified.Payload.PlanGeneration
		status["plan_sha256"] = verified.Payload.PlanSHA256
		status["policy_sha256"] = verified.Payload.PolicySHA256
	} else {
		delete(status, "plan_generation")
		delete(status, "plan_sha256")
		delete(status, "policy_sha256")
	}
	return verified, nil
}
