package main

import (
 "bytes"; "crypto/ed25519"; "crypto/sha256"; "crypto/x509"; "encoding/base64"; "encoding/hex"; "encoding/json"; "encoding/pem"; "errors"; "fmt"; "io"; "regexp"; "time"
)

const hostEgressAttestationPrefix = "S5M-HOST-EGRESS-ATTESTATION-V1\n"
type hostEgressAttestationEnvelope struct { Schema string `json:"schema"`; Payload json.RawMessage `json:"payload"`; SignatureEd25519 string `json:"signature_ed25519"` }
type hostEgressAttestationPayload struct {
 Schema string `json:"schema"`; TransactionID string `json:"transaction_id"`; HostEgressGeneration uint64 `json:"host_egress_generation"`;
 PlanGeneration uint64 `json:"plan_generation,omitempty"`; PlanSHA256 string `json:"plan_sha256,omitempty"`; PolicySHA256 string `json:"policy_sha256,omitempty"`
 ConfigRequestID string `json:"config_request_id"`; ConfigGeneration uint64 `json:"config_generation"`; RuntimeConfigSHA256 string `json:"runtime_config_sha256"`;
 ContainerID string `json:"container_id"`; NetworkIdentitySHA256 string `json:"network_identity_sha256"`; NFTExpectedSHA256 string `json:"nft_expected_sha256"`; NFTReadbackSHA256 string `json:"nft_readback_sha256"`; ObservedAt int64 `json:"observed_at"`; ExpiresAt int64 `json:"expires_at"`
}
type hostEgressAttestationExpected struct { ConfigRequestID string; ConfigGeneration uint64; RuntimeConfigSHA256, ContainerID, NetworkIdentitySHA256 string }
type hostEgressVerifiedAttestation struct { Payload hostEgressAttestationPayload; PayloadSHA256 string }

type hostEgressIdentityNetwork struct {
 Name string `json:"name"`
 NetworkID string `json:"network_id"`
 Driver string `json:"driver"`
 Addresses []string `json:"addresses"`
}
type hostEgressIdentitySnapshot struct {
 ContainerID string `json:"container_id"`
 Name string `json:"name"`
 Running bool `json:"running"`
 Privileged bool `json:"privileged"`
 NetworkMode string `json:"network_mode"`
 Networks []hostEgressIdentityNetwork `json:"networks"`
}

// verifyHostEgressAttestationWithIdentity binds the signature to the separately
// mounted canonical Docker identity snapshot. The snapshot is not trusted alone:
// its exact byte digest must be covered by the host Ed25519 signature.
func verifyHostEgressAttestationWithIdentity(data, publicKeyPEM []byte, pinnedFingerprint string, identityData []byte, expected hostEgressAttestationExpected, now time.Time) (hostEgressVerifiedAttestation, error) {
 var zero hostEgressVerifiedAttestation
 if len(identityData)==0 || len(identityData)>16*1024 { return zero, errors.New("identity snapshot size invalid") }
 if err:=rejectDuplicateJSONMembers(identityData); err!=nil { return zero, err }
 var canonicalValue any
 canonicalDecoder:=json.NewDecoder(bytes.NewReader(identityData))
 canonicalDecoder.UseNumber()
 if err:=canonicalDecoder.Decode(&canonicalValue); err!=nil { return zero, err }
 canonicalBytes,err:=json.Marshal(canonicalValue)
 if err!=nil || !bytes.Equal(canonicalBytes,identityData) { return zero, errors.New("identity snapshot is not canonical JSON") }
 var identity hostEgressIdentitySnapshot
 decoder:=json.NewDecoder(bytes.NewReader(identityData))
 decoder.DisallowUnknownFields()
 if err:=decoder.Decode(&identity); err!=nil { return zero, err }
 if !hostEgressDigestRE.MatchString(identity.ContainerID) || identity.Name=="" || !identity.Running || identity.Privileged || identity.NetworkMode=="host" || len(identity.Networks)==0 {
  return zero, errors.New("identity snapshot fields invalid")
 }
 for _,network:=range identity.Networks {
  if network.Name=="" || !hostEgressDigestRE.MatchString(network.NetworkID) || network.Driver!="bridge" || len(network.Addresses)==0 {
   return zero, errors.New("identity snapshot network invalid")
  }
  for _,address:=range network.Addresses { if address=="" { return zero, errors.New("identity snapshot address invalid") } }
 }
 digest:=sha256.Sum256(identityData)
 identitySHA:=hex.EncodeToString(digest[:])
 if expected.ContainerID!="" && expected.ContainerID!=identity.ContainerID { return zero, errors.New("identity snapshot container ID mismatch") }
 if expected.NetworkIdentitySHA256!="" && expected.NetworkIdentitySHA256!=identitySHA { return zero, errors.New("identity snapshot digest mismatch") }
 expected.ContainerID=identity.ContainerID
 expected.NetworkIdentitySHA256=identitySHA
 return verifyHostEgressAttestation(data,publicKeyPEM,pinnedFingerprint,expected,now)
}
var hostEgressDigestRE=regexp.MustCompile(`^[0-9a-f]{64}$`)
var hostEgressTxnRE=regexp.MustCompile(`^heg-([1-9][0-9]*)-[0-9a-f]{32}$`)

// rejectDuplicateJSONMembers rejects duplicate object keys at every nesting level.
func rejectDuplicateJSONMembers(data []byte) error {
 d:=json.NewDecoder(bytes.NewReader(data)); var walk func() error
 walk=func() error { t,e:=d.Token(); if e!=nil{return e}; x,ok:=t.(json.Delim); if !ok{return nil};
 switch x { case '{': seen:=map[string]bool{}; for d.More(){k,e:=d.Token();if e!=nil{return e};s,ok:=k.(string);if !ok||seen[s]{return errors.New("duplicate or invalid JSON member")};seen[s]=true;if e=walk();e!=nil{return e}}; end,e:=d.Token();if e!=nil||end!=json.Delim('}'){return errors.New("malformed object")}
 case '[': for d.More(){if e:=walk();e!=nil{return e}};end,e:=d.Token();if e!=nil||end!=json.Delim(']'){return errors.New("malformed array")}
 default:return errors.New("unexpected JSON delimiter") };return nil }
 if e:=walk();e!=nil{return e};if _,e:=d.Token();e!=io.EOF{return errors.New("trailing JSON data")};return nil
}

// verifyHostEgressAttestation verifies signed bytes and binds them to independently observed active Agent state.
func verifyHostEgressAttestation(data, publicKeyPEM []byte, pinnedFingerprint string, expected hostEgressAttestationExpected, now time.Time) (hostEgressVerifiedAttestation,error) {
 var zero hostEgressVerifiedAttestation; if len(data)==0||len(data)>16*1024{return zero,errors.New("attestation size invalid")};if e:=rejectDuplicateJSONMembers(data);e!=nil{return zero,e}
 var env hostEgressAttestationEnvelope; d:=json.NewDecoder(bytes.NewReader(data));d.DisallowUnknownFields();if e:=d.Decode(&env);e!=nil{return zero,e};if len(env.Payload)==0{return zero,errors.New("envelope schema invalid")}
 var signingPrefix string
 switch env.Schema {
 case "s5m.host-egress.attestation.v1": signingPrefix = hostEgressAttestationPrefix
 case "s5m.host-egress.attestation.v2": signingPrefix = "S5M-HOST-EGRESS-ATTESTATION-V2\\n"
 default: return zero,errors.New("envelope schema invalid")
 }
 if e:=rejectDuplicateJSONMembers(env.Payload);e!=nil{return zero,e};var p hostEgressAttestationPayload;pd:=json.NewDecoder(bytes.NewReader(env.Payload));pd.DisallowUnknownFields();if e:=pd.Decode(&p);e!=nil{return zero,e};canonical,e:=json.Marshal(p);if e!=nil||!bytes.Equal(canonical,env.Payload){return zero,errors.New("payload is not canonical or member order is invalid")}
 if p.HostEgressGeneration==0||p.ConfigGeneration==0{return zero,errors.New("payload schema or generation invalid")}
 if env.Schema=="s5m.host-egress.attestation.v1" {
  if p.Schema!="s5m.host-egress.payload.v1"||p.PlanGeneration!=0||p.PlanSHA256!=""||p.PolicySHA256!="" { return zero,errors.New("v1 payload schema or downgrade fields invalid") }
 } else {
  if p.Schema!="s5m.host-egress.payload.v2"||p.PlanGeneration==0||!hostEgressDigestRE.MatchString(p.PlanSHA256)||!hostEgressDigestRE.MatchString(p.PolicySHA256) { return zero,errors.New("v2 payload schema, Plan generation or digest invalid") }
 }
 m:=hostEgressTxnRE.FindStringSubmatch(p.TransactionID);if len(m)!=2||m[1]!=fmt.Sprint(p.HostEgressGeneration){return zero,errors.New("transaction generation mismatch")}
 for _,v:=range []string{p.RuntimeConfigSHA256,p.NetworkIdentitySHA256,p.NFTExpectedSHA256,p.NFTReadbackSHA256}{if !hostEgressDigestRE.MatchString(v){return zero,errors.New("invalid digest")}};if p.NFTExpectedSHA256!=p.NFTReadbackSHA256{return zero,errors.New("nft readback mismatch")}
 if !hostEgressDigestRE.MatchString(p.ContainerID)||p.ConfigRequestID==""||p.ConfigRequestID!=expected.ConfigRequestID||p.ConfigGeneration!=expected.ConfigGeneration||p.RuntimeConfigSHA256!=expected.RuntimeConfigSHA256||p.ContainerID!=expected.ContainerID||p.NetworkIdentitySHA256!=expected.NetworkIdentitySHA256{return zero,errors.New("active Agent binding mismatch")}
 if p.ObservedAt<=0||p.ExpiresAt<=p.ObservedAt||p.ExpiresAt-p.ObservedAt>300||p.ExpiresAt<=now.Unix()||p.ObservedAt>now.Unix()||now.Unix()-p.ObservedAt>120{return zero,errors.New("attestation expired, stale, or invalid")}
 block,rest:=pem.Decode(publicKeyPEM);if block==nil||len(bytes.TrimSpace(rest))!=0{return zero,errors.New("public key PEM invalid")};parsed,e:=x509.ParsePKIXPublicKey(block.Bytes);if e!=nil{return zero,e};pub,ok:=parsed.(ed25519.PublicKey);if !ok||len(pub)!=ed25519.PublicKeySize{return zero,errors.New("public key is not Ed25519")}
 fp:=sha256.Sum256(block.Bytes);if pinnedFingerprint==""||hex.EncodeToString(fp[:])!=pinnedFingerprint{return zero,errors.New("pinned fingerprint mismatch")};sig,e:=base64.StdEncoding.DecodeString(env.SignatureEd25519);if e!=nil||len(sig)!=ed25519.SignatureSize{return zero,errors.New("signature encoding invalid")}
 signed:=append([]byte(signingPrefix),env.Payload...);if !ed25519.Verify(pub,signed,sig){return zero,errors.New("signature verification failed")};h:=sha256.Sum256(env.Payload);return hostEgressVerifiedAttestation{Payload:p,PayloadSHA256:hex.EncodeToString(h[:])},nil
}