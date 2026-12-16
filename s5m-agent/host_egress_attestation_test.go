package main
import ("bytes";"crypto/ed25519";"crypto/rand";"crypto/sha256";"crypto/x509";"encoding/base64";"encoding/hex";"encoding/json";"encoding/pem";"testing";"time")
func fixture(t *testing.T)([]byte,[]byte,string,hostEgressAttestationExpected,[]byte){
 t.Helper();pub,priv,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)};der,e:=x509.MarshalPKIXPublicKey(pub);if e!=nil{t.Fatal(e)};key:=pem.EncodeToMemory(&pem.Block{Type:"PUBLIC KEY",Bytes:der});fh:=sha256.Sum256(der);fp:=hex.EncodeToString(fh[:]);
 containerID:=string(bytes.Repeat([]byte{'b'},64))
 identity:=map[string]any{
  "container_id":containerID,"name":"s5m-agent","running":true,"privileged":false,"network_mode":"bridge",
  "networks":[]any{map[string]any{"name":"agent-net","network_id":string(bytes.Repeat([]byte{'e'},64)),"driver":"bridge","addresses":[]string{"172.18.0.2"}}},
 }
 identityData,e:=json.Marshal(identity);if e!=nil{t.Fatal(e)};identityHash:=sha256.Sum256(identityData)
 ex:=hostEgressAttestationExpected{ConfigRequestID:"cfg-1",ConfigGeneration:9,RuntimeConfigSHA256:string(bytes.Repeat([]byte{'a'},64)),ContainerID:containerID,NetworkIdentitySHA256:hex.EncodeToString(identityHash[:])}
 p:=hostEgressAttestationPayload{Schema:"s5m.host-egress.payload.v1",TransactionID:"heg-4-0123456789abcdef0123456789abcdef",HostEgressGeneration:4,ConfigRequestID:ex.ConfigRequestID,ConfigGeneration:9,RuntimeConfigSHA256:ex.RuntimeConfigSHA256,ContainerID:ex.ContainerID,NetworkIdentitySHA256:ex.NetworkIdentitySHA256,NFTExpectedSHA256:string(bytes.Repeat([]byte{'d'},64)),NFTReadbackSHA256:string(bytes.Repeat([]byte{'d'},64)),ObservedAt:1899999990,ExpiresAt:1900000200};raw,e:=json.Marshal(p);if e!=nil{t.Fatal(e)};sig:=ed25519.Sign(priv,append([]byte(hostEgressAttestationPrefix),raw...));env,e:=json.Marshal(hostEgressAttestationEnvelope{Schema:"s5m.host-egress.attestation.v1",Payload:raw,SignatureEd25519:base64.StdEncoding.EncodeToString(sig)});if e!=nil{t.Fatal(e)};return env,key,fp,ex,identityData
}
func TestVerifyHostEgressAttestation(t *testing.T){data,key,fp,ex,_:=fixture(t);got,e:=verifyHostEgressAttestation(data,key,fp,ex,time.Unix(1900000000,0));if e!=nil{t.Fatal(e)};if got.PayloadSHA256==""{t.Fatal("missing payload digest")}}
func TestVerifyHostEgressAttestationRejectsBindingAndSignatureFailures(t *testing.T){data,key,fp,ex,_:=fixture(t);ex.ConfigGeneration++;if _,e:=verifyHostEgressAttestation(data,key,fp,ex,time.Unix(1900000000,0));e==nil{t.Fatal("accepted config mismatch")};data[len(data)-5]^=1;if _,e:=verifyHostEgressAttestation(data,key,fp,ex,time.Unix(1900000000,0));e==nil{t.Fatal("accepted tampered envelope")}}
func TestVerifyHostEgressAttestationWithIdentitySnapshot(t *testing.T){
 data,key,fp,ex,identity:=fixture(t)
 got,err:=verifyHostEgressAttestationWithIdentity(data,key,fp,identity,ex,time.Unix(1900000000,0))
 if err!=nil{t.Fatal(err)}
 if got.PayloadSHA256==""{t.Fatal("missing verified payload digest")}
 changed:=bytes.Replace(identity,[]byte("172.18.0.2"),[]byte("172.18.0.3"),1)
 if _,err:=verifyHostEgressAttestationWithIdentity(data,key,fp,changed,ex,time.Unix(1900000000,0));err==nil{t.Fatal("accepted identity snapshot with a different signed digest")}
}
func TestVerifyHostEgressAttestationWithIdentityRejectsNonCanonicalAndDuplicateJSON(t *testing.T){
 data,key,fp,ex,identity:=fixture(t)
 nonCanonical:=append([]byte(" "),identity...)
 if _,err:=verifyHostEgressAttestationWithIdentity(data,key,fp,nonCanonical,ex,time.Unix(1900000000,0));err==nil{t.Fatal("accepted non-canonical identity JSON")}
 duplicate:=[]byte(`{"container_id":"a","container_id":"b"}`)
 if _,err:=verifyHostEgressAttestationWithIdentity(data,key,fp,duplicate,ex,time.Unix(1900000000,0));err==nil{t.Fatal("accepted duplicate identity members")}
}

func TestRejectDuplicateJSONMembers(t *testing.T){if e:=rejectDuplicateJSONMembers([]byte(`{"schema":"a","schema":"b"}`));e==nil{t.Fatal("accepted duplicate key")}}
func TestVerifyHostEgressAttestationV2BindsPlanAndPolicy(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil { t.Fatal(err) }
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil { t.Fatal(err) }
	key := pem.EncodeToMemory(&pem.Block{Type:"PUBLIC KEY", Bytes:der})
	fingerprint := sha256.Sum256(der)
	containerID := string(bytes.Repeat([]byte{'b'}, 64))
	identity := map[string]any{"container_id":containerID,"name":"s5m-agent","running":true,"privileged":false,"network_mode":"bridge","networks":[]any{map[string]any{"name":"agent-net","network_id":string(bytes.Repeat([]byte{'e'},64)),"driver":"bridge","addresses":[]string{"172.18.0.2"}}}}
	identityData, err := json.Marshal(identity)
	if err != nil { t.Fatal(err) }
	identityHash := sha256.Sum256(identityData)
	expected := hostEgressAttestationExpected{ConfigRequestID:"cfg-1",ConfigGeneration:9,RuntimeConfigSHA256:string(bytes.Repeat([]byte{'a'},64)),ContainerID:containerID,NetworkIdentitySHA256:hex.EncodeToString(identityHash[:])}
	payload := hostEgressAttestationPayload{Schema:"s5m.host-egress.payload.v2",TransactionID:"heg-5-0123456789abcdef0123456789abcdef",HostEgressGeneration:5,PlanGeneration:12,PlanSHA256:string(bytes.Repeat([]byte{'c'},64)),PolicySHA256:string(bytes.Repeat([]byte{'f'},64)),ConfigRequestID:expected.ConfigRequestID,ConfigGeneration:9,RuntimeConfigSHA256:expected.RuntimeConfigSHA256,ContainerID:containerID,NetworkIdentitySHA256:expected.NetworkIdentitySHA256,NFTExpectedSHA256:string(bytes.Repeat([]byte{'d'},64)),NFTReadbackSHA256:string(bytes.Repeat([]byte{'d'},64)),ObservedAt:1899999990,ExpiresAt:1900000200}
	raw, err := json.Marshal(payload)
	if err != nil { t.Fatal(err) }
	signed := append([]byte("S5M-HOST-EGRESS-ATTESTATION-V2\n"), raw...)
	signature := ed25519.Sign(priv, signed)
	envelope, err := json.Marshal(hostEgressAttestationEnvelope{Schema:"s5m.host-egress.attestation.v2",Payload:raw,SignatureEd25519:base64.StdEncoding.EncodeToString(signature)})
	if err != nil { t.Fatal(err) }
	verified, err := verifyHostEgressAttestationWithIdentity(envelope,key,hex.EncodeToString(fingerprint[:]),identityData,expected,time.Unix(1900000000,0))
	if err != nil { t.Fatal(err) }
	if verified.Payload.PlanGeneration != 12 || verified.Payload.PlanSHA256 != payload.PlanSHA256 || verified.Payload.PolicySHA256 != payload.PolicySHA256 { t.Fatalf("v2 proof bindings not retained: %+v", verified.Payload) }
}

func TestVerifyHostEgressAttestationV2RejectsMissingPlanBindings(t *testing.T) {
	data,key,fp,expected,_ := fixture(t)
	var env hostEgressAttestationEnvelope
	if err:=json.Unmarshal(data,&env);err!=nil { t.Fatal(err) }
	var payload hostEgressAttestationPayload
	if err:=json.Unmarshal(env.Payload,&payload);err!=nil { t.Fatal(err) }
	payload.Schema="s5m.host-egress.payload.v2"
	payload.PlanGeneration=0
	raw,err:=json.Marshal(payload);if err!=nil { t.Fatal(err) }
	env.Schema="s5m.host-egress.attestation.v2";env.Payload=raw
	data,err:=json.Marshal(env);if err!=nil { t.Fatal(err) }
	if _,err:=verifyHostEgressAttestation(data,key,fp,expected,time.Unix(1900000000,0));err==nil { t.Fatal("accepted v2 proof without Plan generation and digests") }
}
