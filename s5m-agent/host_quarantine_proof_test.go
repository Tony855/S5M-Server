package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func validQuarantinePayload(now time.Time) hostQuarantineProofPayload {
	return hostQuarantineProofPayload{
		Schema: hostQuarantineProofSchema,
		Generation: 17,
		HostBootID: "01234567-89ab-cdef-0123-456789abcdef",
		ContainerID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		NetworkIdentitySHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		PolicySHA256: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
		NFTReadbackSHA256: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
		NetNSInode: 777,
		Interfaces: []hostQuarantineInterface{{
			Name: "eth0", IfIndex: 2, Addresses: []string{"172.18.0.2", "fd00:1::2"},
		}},
		ObservedAt: now.Unix(),
		ExpiresAt: now.Unix() + 60,
	}
}

func writeSignedQuarantineProof(t *testing.T, dir string, payload hostQuarantineProofPayload) (string, string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil { t.Fatal(err) }
	payloadBytes, err := canonicalHostQuarantinePayload(payload)
	if err != nil { t.Fatal(err) }
	message := append([]byte(hostQuarantineSigningPrefix), payloadBytes...)
	signature := ed25519.Sign(private, message)
	envelope := hostQuarantineProofEnvelope{
		Schema: hostQuarantineProofSchema,
		Payload: payload,
		SignatureEd25519: base64.StdEncoding.EncodeToString(signature),
	}
	raw, err := json.Marshal(envelope)
	if err != nil { t.Fatal(err) }
	proofPath := filepath.Join(dir, "proof.json")
	publicPath := filepath.Join(dir, "public.pem")
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil { t.Fatal(err) }
	if err := os.WriteFile(proofPath, raw, 0644); err != nil { t.Fatal(err) }
	if err := os.WriteFile(publicPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0644); err != nil { t.Fatal(err) }
	return proofPath, publicPath
}

func TestCanonicalHostQuarantinePayloadRejectsInvalidOrUnsortedIdentity(t *testing.T) {
	now := time.Unix(1800000000, 0)
	payload := validQuarantinePayload(now)
	if _, err := canonicalHostQuarantinePayload(payload); err != nil { t.Fatalf("valid payload rejected: %v", err) }

	cases := []struct {
		name string
		mutate func(*hostQuarantineProofPayload)
	}{
		{"zero generation", func(p *hostQuarantineProofPayload) { p.Generation = 0 }},
		{"invalid container id", func(p *hostQuarantineProofPayload) { p.ContainerID = "abc" }},
		{"missing IPv6", func(p *hostQuarantineProofPayload) { p.Interfaces[0].Addresses = []string{"172.18.0.2"} }},
		{"unsorted interfaces", func(p *hostQuarantineProofPayload) { p.Interfaces = append([]hostQuarantineInterface{{Name:"eth1", IfIndex:3, Addresses:[]string{"172.19.0.3", "fd00:2::3"}}}, p.Interfaces...) }},
		{"duplicate interface", func(p *hostQuarantineProofPayload) { p.Interfaces = []hostQuarantineInterface{p.Interfaces[0], p.Interfaces[0]} }},
		{"invalid address", func(p *hostQuarantineProofPayload) { p.Interfaces[0].Addresses[0] = "127.0.0.1" }},
		{"excessive lifetime", func(p *hostQuarantineProofPayload) { p.ExpiresAt = p.ObservedAt + 61 }},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			candidate := validQuarantinePayload(now)
			item.mutate(&candidate)
			if _, err := canonicalHostQuarantinePayload(candidate); err == nil {
				t.Fatal("invalid payload unexpectedly accepted")
			}
		})
	}
}

func TestVerifyHostQuarantineProofRejectsTamperingAndWrongBoot(t *testing.T) {
	now := time.Unix(1800000000, 0)
	dir := t.TempDir()
	payload := validQuarantinePayload(now)
	proofPath, publicPath := writeSignedQuarantineProof(t, dir, payload)
	bootPath := filepath.Join(dir, "boot-id")
	if err := os.WriteFile(bootPath, []byte(payload.HostBootID+"\n"), 0444); err != nil { t.Fatal(err) }

	// A valid signature and current boot still cannot authorize another network namespace.
	if _, err := VerifyHostQuarantineProof(proofPath, publicPath, bootPath, "/proc/self/ns/net", now); err == nil {
		t.Fatal("proof for another network namespace unexpectedly accepted")
	}

	if err := os.Chmod(bootPath, 0644); err != nil { t.Fatal(err) }
	if err := os.WriteFile(bootPath, []byte("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n"), 0444); err != nil { t.Fatal(err) }
	if _, err := VerifyHostQuarantineProof(proofPath, publicPath, bootPath, "/proc/self/ns/net", now); err == nil {
		t.Fatal("proof from another host boot unexpectedly accepted")
	}
}

func TestVerifyHostQuarantineProofRejectsExpiredProofBeforeIdentityCheck(t *testing.T) {
	now := time.Unix(1800000000, 0)
	dir := t.TempDir()
	payload := validQuarantinePayload(now.Add(-2 * time.Minute))
	proofPath, publicPath := writeSignedQuarantineProof(t, dir, payload)
	bootPath := filepath.Join(dir, "boot-id")
	if err := os.WriteFile(bootPath, []byte(payload.HostBootID+"\n"), 0444); err != nil { t.Fatal(err) }
	if _, err := VerifyHostQuarantineProof(proofPath, publicPath, bootPath, "/proc/self/ns/net", now); err == nil {
		t.Fatal("expired proof unexpectedly accepted")
	}
}

func TestVerifyHostQuarantineContainerIdentityRejectsNamespaceAndInterfaceMismatch(t *testing.T) {
	now := time.Now()
	payload := validQuarantinePayload(now)
	inode, err := currentNetNSInode("/proc/self/ns/net")
	if err != nil { t.Fatal(err) }
	if payload.NetNSInode == inode {
		payload.NetNSInode++
	}
	if err := verifyHostQuarantineContainerIdentity(payload, "/proc/self/ns/net"); err == nil {
		t.Fatal("wrong namespace inode unexpectedly accepted")
	}

	payload.NetNSInode = inode
	payload.Interfaces[0].Name = "interface-that-does-not-exist"
	if err := verifyHostQuarantineContainerIdentity(payload, "/proc/self/ns/net"); err == nil {
		t.Fatal("missing interface unexpectedly accepted")
	}
}

func TestReadBoundedRegularFileRejectsSymlinkAndOversize(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	link := filepath.Join(dir, "link")
	if err := os.WriteFile(target, []byte("safe"), 0600); err != nil { t.Fatal(err) }
	if err := os.Symlink(target, link); err != nil { t.Fatal(err) }
	if _, err := readBoundedRegularFile(link, 16); err == nil { t.Fatal("symlink unexpectedly accepted") }
	if _, err := readBoundedRegularFile(target, 2); err == nil { t.Fatal("oversized file unexpectedly accepted") }
}
