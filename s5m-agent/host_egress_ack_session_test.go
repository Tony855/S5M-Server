package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/websocket"
)

func TestSendPendingHostEgressAckReplaysExactPersistedTuple(t *testing.T) {
	home:=t.TempDir()
	t.Setenv("MIHOMO_HOME",home)
	hash:=validPendingHostEgressAck().RuntimeConfigSHA256
	state:=agentRuntimeLifecycleState{
		SchemaVersion:agentRuntimeStateSchemaVersion, Mode:agentRuntimeManaged,
		EverManaged:true, PolicyActivated:true, Generation:7, AppliedGeneration:7,
		AcknowledgedGeneration:7, ActivatedGeneration:7,
		PolicySHA256:hash, LastKnownGoodSHA256:hash, LastKnownGoodGeneration:7,
		LastActivatedRequestID:"cfg-123456", Capability:currentAgentRuntimeCapability(),
	}
	if err:=writeAgentRuntimeLifecycleState(state);err!=nil { t.Fatal(err) }
	want:=validPendingHostEgressAck()
	want.PlanGeneration=12
	want.PlanSHA256=strings.Repeat("e",64)
	want.PolicySHA256=strings.Repeat("f",64)
	if err:=persistPendingHostEgressAck(hostEgressAckPath(),want);err!=nil { t.Fatal(err) }

	var received map[string]any
	upgrader:=websocket.Upgrader{CheckOrigin:func(*http.Request)bool{return true}}
	server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		conn,err:=upgrader.Upgrade(w,r,nil);if err!=nil{return};defer conn.Close()
		if err:=conn.ReadJSON(&received);err!=nil{return}
		_ = conn.WriteJSON(map[string]any{
			"type":"host_egress.acknowledged","id":want.ID,
			"config_generation":want.ConfigGeneration,"host_egress_generation":want.HostEgressGeneration,
			"plan_generation":want.PlanGeneration,"plan_sha256":want.PlanSHA256,"policy_sha256":want.PolicySHA256,
			"state":want.HostEgressState,"ok":true,
		})
	}))
	defer server.Close()
	conn,_,err:=websocket.DefaultDialer.Dial("ws"+server.URL[len("http"):],nil)
	if err!=nil { t.Fatal(err) }
	defer conn.Close()
	if err:=sendPendingHostEgressAck(conn,hostEgressVerifiedAttestation{},errors.New("current evidence temporarily unavailable"));err!=nil { t.Fatal(err) }
	if received["type"]!="host_egress.ack" || received["id"]!=want.ID ||
		received["host_egress_transaction_id"]!=want.HostEgressTransactionID ||
		received["host_egress_generation"]!=float64(want.HostEgressGeneration) ||
		received["plan_generation"]!=float64(want.PlanGeneration) ||
		received["plan_sha256"]!=want.PlanSHA256 || received["policy_sha256"]!=want.PolicySHA256 ||
		received["host_attestation_sha256"]!=want.HostAttestationSHA256 {
		t.Fatalf("sent ACK does not match persisted tuple: %#v",received)
	}
	pending,err:=readPendingHostEgressAck(hostEgressAckPath())
	if err!=nil { t.Fatal(err) }
	if pending!=nil { t.Fatalf("pending ACK was not cleared after matching server confirmation: %+v",pending) }
	last,err:=readPendingHostEgressAck(lastHostEgressAckPath())
	if err!=nil { t.Fatal(err) }
	if last==nil || *last!=want { t.Fatalf("last acknowledged tuple was not persisted: %+v",last) }
	verified:=hostEgressVerifiedAttestation{
		Payload:hostEgressAttestationPayload{
			TransactionID:want.HostEgressTransactionID,HostEgressGeneration:want.HostEgressGeneration,
			PlanGeneration:want.PlanGeneration,PlanSHA256:want.PlanSHA256,PolicySHA256:want.PolicySHA256,
			ConfigRequestID:want.ID,ConfigGeneration:want.ConfigGeneration,
			RuntimeConfigSHA256:want.RuntimeConfigSHA256,NetworkIdentitySHA256:want.NetworkIdentitySHA256,
			NFTExpectedSHA256:want.NFTExpectedSHA256,NFTReadbackSHA256:want.NFTReadbackSHA256,
			ObservedAt:want.HostEgressObservedAt,ExpiresAt:want.HostEgressExpiresAt,
		},
		PayloadSHA256:want.HostAttestationSHA256,
	}
	// The same proof must not be sent again on every heartbeat after confirmation.
	if err:=sendPendingHostEgressAck(nil,verified,nil);err!=nil { t.Fatalf("already acknowledged proof should be skipped: %v",err) }
}

func TestSendPendingHostEgressAckKeepsRecordWhenConfigGenerationChanges(t *testing.T) {
	home:=t.TempDir()
	t.Setenv("MIHOMO_HOME",home)
	hash:=validPendingHostEgressAck().RuntimeConfigSHA256
	state:=agentRuntimeLifecycleState{
		SchemaVersion:agentRuntimeStateSchemaVersion, Mode:agentRuntimeManaged,
		EverManaged:true, PolicyActivated:true, Generation:8, AppliedGeneration:8,
		AcknowledgedGeneration:8, ActivatedGeneration:8,
		PolicySHA256:hash, LastKnownGoodSHA256:hash, LastKnownGoodGeneration:8,
		LastActivatedRequestID:"cfg-newer", Capability:currentAgentRuntimeCapability(),
	}
	if err:=writeAgentRuntimeLifecycleState(state);err!=nil { t.Fatal(err) }
	want:=validPendingHostEgressAck()
	if err:=persistPendingHostEgressAck(hostEgressAckPath(),want);err!=nil { t.Fatal(err) }
	if err:=sendPendingHostEgressAck(nil,hostEgressVerifiedAttestation{},errors.New("not available"));err==nil {
		t.Fatal("stale pending ACK was sent for a different Activated generation")
	}
	pending,err:=readPendingHostEgressAck(hostEgressAckPath())
	if err!=nil { t.Fatal(err) }
	if pending==nil || *pending!=want { t.Fatal("stale pending ACK was not preserved for explicit recovery") }
}
