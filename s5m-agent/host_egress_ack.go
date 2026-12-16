package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const hostEgressAckMaxBytes = 16 * 1024

type pendingHostEgressAck struct {
	ID string `json:"id"`
	ConfigGeneration uint64 `json:"config_generation"`
	HostEgressTransactionID string `json:"host_egress_transaction_id"`
	HostEgressGeneration uint64 `json:"host_egress_generation"`
	PlanGeneration uint64 `json:"plan_generation,omitempty"`
	PlanSHA256 string `json:"plan_sha256,omitempty"`
	PolicySHA256 string `json:"policy_sha256,omitempty"`
	HostEgressState string `json:"host_egress_state"`
	HostAttestationSHA256 string `json:"host_attestation_sha256"`
	NetworkIdentitySHA256 string `json:"network_identity_sha256"`
	RuntimeConfigSHA256 string `json:"runtime_config_sha256"`
	NFTExpectedSHA256 string `json:"nft_expected_sha256"`
	NFTReadbackSHA256 string `json:"nft_readback_sha256"`
	HostEgressObservedAt int64 `json:"host_egress_observed_at"`
	HostEgressExpiresAt int64 `json:"host_egress_expires_at"`
}

func hostEgressAckPath() string {
	return filepath.Join(filepath.Dir(agentRuntimeLifecycleStatePath()), ".s5m-host-egress-ack.json")
}

func lastHostEgressAckPath() string {
	return filepath.Join(filepath.Dir(agentRuntimeLifecycleStatePath()), ".s5m-host-egress-acknowledged.json")
}

func validatePendingHostEgressAck(ack pendingHostEgressAck) error {
	if strings.TrimSpace(ack.ID)=="" || ack.ConfigGeneration==0 || ack.HostEgressGeneration==0 ||
		ack.HostEgressState!="acknowledged" || ack.HostEgressObservedAt<=0 ||
		ack.HostEgressExpiresAt<=ack.HostEgressObservedAt ||
		ack.HostEgressExpiresAt-ack.HostEgressObservedAt>300 {
		return fmt.Errorf("pending Host Egress ACK identity or state is invalid")
	}
	match:=hostEgressTxnRE.FindStringSubmatch(ack.HostEgressTransactionID)
	if len(match)!=2 || match[1]!=fmt.Sprint(ack.HostEgressGeneration) {
		return fmt.Errorf("pending Host Egress ACK transaction generation is invalid")
	}
	for _,digest:=range []string{ack.HostAttestationSHA256,ack.NetworkIdentitySHA256,ack.RuntimeConfigSHA256,ack.NFTExpectedSHA256,ack.NFTReadbackSHA256} {
		if !hostEgressDigestRE.MatchString(digest) { return fmt.Errorf("pending Host Egress ACK digest is invalid") }
	}
	if ack.NFTExpectedSHA256!=ack.NFTReadbackSHA256 {
		return fmt.Errorf("pending Host Egress ACK nft readback does not match")
	}
	if ack.PlanGeneration == 0 {
		if ack.PlanSHA256 != "" || ack.PolicySHA256 != "" {
			return fmt.Errorf("pending Host Egress ACK has Plan v2 digests without a Plan generation")
		}
	} else if !hostEgressDigestRE.MatchString(ack.PlanSHA256) || !hostEgressDigestRE.MatchString(ack.PolicySHA256) {
		return fmt.Errorf("pending Host Egress ACK Plan v2 digest is invalid")
	}
	return nil
}

func pendingHostEgressAckFromVerified(verified hostEgressVerifiedAttestation) pendingHostEgressAck {
	p:=verified.Payload
	return pendingHostEgressAck{
		ID:p.ConfigRequestID, ConfigGeneration:p.ConfigGeneration,
		HostEgressTransactionID:p.TransactionID, HostEgressGeneration:p.HostEgressGeneration,
		PlanGeneration:p.PlanGeneration, PlanSHA256:p.PlanSHA256, PolicySHA256:p.PolicySHA256,
		HostEgressState:"acknowledged", HostAttestationSHA256:verified.PayloadSHA256,
		NetworkIdentitySHA256:p.NetworkIdentitySHA256, RuntimeConfigSHA256:p.RuntimeConfigSHA256,
		NFTExpectedSHA256:p.NFTExpectedSHA256, NFTReadbackSHA256:p.NFTReadbackSHA256,
		HostEgressObservedAt:p.ObservedAt, HostEgressExpiresAt:p.ExpiresAt,
	}
}

func readPendingHostEgressAck(path string) (*pendingHostEgressAck,error) {
	data,err:=readTransactionFileNoFollow(path,hostEgressAckMaxBytes)
	if os.IsNotExist(err) { return nil,nil }
	if err!=nil { return nil,err }
	if err:=rejectDuplicateJSONKeys(data);err!=nil { return nil,err }
	var ack pendingHostEgressAck
	decoder:=json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err:=decoder.Decode(&ack);err!=nil { return nil,err }
	if err:=validatePendingHostEgressAck(ack);err!=nil { return nil,err }
	return &ack,nil
}

func persistPendingHostEgressAck(path string, ack pendingHostEgressAck) error {
	if err:=validatePendingHostEgressAck(ack);err!=nil { return err }
	data,err:=json.Marshal(ack)
	if err!=nil { return err }
	if len(data)==0 || len(data)>hostEgressAckMaxBytes { return fmt.Errorf("pending Host Egress ACK exceeds size limit") }
	return atomicWriteFile(path,data,0600)
}

func clearPendingHostEgressAck(path string) error {
	if err:=os.Remove(path);err!=nil && !os.IsNotExist(err) { return err }
	dir,err:=os.Open(filepath.Dir(path))
	if err!=nil { return err }
	defer dir.Close()
	return dir.Sync()
}
