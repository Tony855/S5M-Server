package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validPendingHostEgressAck() pendingHostEgressAck {
	return pendingHostEgressAck{
		ID: "cfg-123456", ConfigGeneration: 7,
		HostEgressTransactionID: "heg-4-0123456789abcdef0123456789abcdef",
		HostEgressGeneration: 4, HostEgressState: "acknowledged",
		HostAttestationSHA256: strings.Repeat("a",64),
		NetworkIdentitySHA256: strings.Repeat("b",64),
		RuntimeConfigSHA256: strings.Repeat("c",64),
		NFTExpectedSHA256: strings.Repeat("d",64),
		NFTReadbackSHA256: strings.Repeat("d",64),
		HostEgressObservedAt: 1_900_000_000,
		HostEgressExpiresAt: 1_900_000_200,
	}
}

func TestPendingHostEgressAckPersistsAndReplaysExactTuple(t *testing.T) {
	dir:=t.TempDir()
	path:=filepath.Join(dir,"pending.json")
	want:=validPendingHostEgressAck()
	if err:=persistPendingHostEgressAck(path,want);err!=nil { t.Fatal(err) }
	got,err:=readPendingHostEgressAck(path)
	if err!=nil { t.Fatal(err) }
	if got==nil || *got!=want { t.Fatalf("pending ACK mismatch: got=%+v want=%+v",got,want) }
	info,err:=os.Stat(path)
	if err!=nil { t.Fatal(err) }
	if info.Mode().Perm()!=0600 { t.Fatalf("pending ACK mode=%o want 600",info.Mode().Perm()) }
	if err:=clearPendingHostEgressAck(path);err!=nil { t.Fatal(err) }
	if _,err:=os.Lstat(path);!os.IsNotExist(err) { t.Fatalf("pending ACK remains after clear: %v",err) }
}

func TestPendingHostEgressAckRejectsUnsafeOrMalformedState(t *testing.T) {
	dir:=t.TempDir()
	path:=filepath.Join(dir,"pending.json")
	want:=validPendingHostEgressAck()
	want.NFTReadbackSHA256=strings.Repeat("e",64)
	if err:=persistPendingHostEgressAck(path,want);err==nil { t.Fatal("accepted mismatched nft readback") }
	if err:=os.WriteFile(path,[]byte(`{"id":"a","id":"b"}`),0600);err!=nil { t.Fatal(err) }
	if _,err:=readPendingHostEgressAck(path);err==nil { t.Fatal("accepted duplicate JSON members") }
	if err:=os.Remove(path);err!=nil { t.Fatal(err) }
	target:=filepath.Join(dir,"target")
	if err:=os.WriteFile(target,[]byte("{}"),0600);err!=nil { t.Fatal(err) }
	if err:=os.Symlink(target,path);err!=nil { t.Fatal(err) }
	if _,err:=readPendingHostEgressAck(path);err==nil { t.Fatal("followed pending ACK symlink") }
}

func TestValidatePendingHostEgressAckPlanV2Bindings(t *testing.T) {
	ack := validPendingHostEgressAck()
	ack.PlanGeneration = 17
	ack.PlanSHA256 = strings.Repeat("e",64)
	ack.PolicySHA256 = strings.Repeat("f",64)
	if err := validatePendingHostEgressAck(ack); err != nil {
		t.Fatalf("valid Plan v2 ACK rejected: %v",err)
	}
	missing := ack
	missing.PlanSHA256 = ""
	if err := validatePendingHostEgressAck(missing); err == nil {
		t.Fatal("Plan v2 ACK without Plan digest was accepted")
	}
	orphan := validPendingHostEgressAck()
	orphan.PlanSHA256 = strings.Repeat("e",64)
	if err := validatePendingHostEgressAck(orphan); err == nil {
		t.Fatal("Plan digest without Plan generation was accepted")
	}
}
