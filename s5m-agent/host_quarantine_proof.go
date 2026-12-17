package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

const (
	hostQuarantineProofSchema = "s5m.agent-quarantine.attestation.v1"
	hostQuarantineSigningPrefix = "S5M-AGENT-QUARANTINE-ATTESTATION-V1\n"
	maxHostQuarantineProofBytes = 16 * 1024
	maxHostQuarantineProofAge = 60 * time.Second
)

var (
	hostQuarantineDigestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hostQuarantineBootIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	hostQuarantineInterfacePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)
)

type hostQuarantineInterface struct {
	Name      string   `json:"name"`
	IfIndex   int      `json:"ifindex"`
	Addresses []string `json:"addresses"`
}

type hostQuarantineProofPayload struct {
	Schema                  string                    `json:"schema"`
	Generation              uint64                    `json:"generation"`
	HostBootID              string                    `json:"host_boot_id"`
	ContainerID             string                    `json:"container_id"`
	NetworkIdentitySHA256   string                    `json:"network_identity_sha256"`
	PolicySHA256             string                    `json:"policy_sha256"`
	NFTReadbackSHA256        string                    `json:"nft_readback_sha256"`
	NetNSInode               uint64                    `json:"netns_inode"`
	Interfaces               []hostQuarantineInterface `json:"interfaces"`
	ObservedAt               int64                     `json:"observed_at"`
	ExpiresAt                int64                     `json:"expires_at"`
}

type hostQuarantineProofEnvelope struct {
	Schema           string                     `json:"schema"`
	Payload          hostQuarantineProofPayload `json:"payload"`
	SignatureEd25519 string                     `json:"signature_ed25519"`
}

func openNoFollowRegularFile(path string, limit int64, requireNonEmpty bool) (*os.File, os.FileInfo, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open %s without following symlinks: %w", path, err)
	}
	file := os.NewFile(uintptr(fd), path)
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, nil, fmt.Errorf("stat %s: %w", path, err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 ||
		(requireNonEmpty && info.Size() <= 0) || (info.Size() > 0 && info.Size() > limit) {
		file.Close()
		return nil, nil, fmt.Errorf("%s must be a bounded regular non-symlink file", path)
	}
	return file, info, nil
}

func readBoundedRegularFile(path string, limit int64) ([]byte, error) {
	file, info, err := openNoFollowRegularFile(path, limit, true)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if int64(len(data)) > limit || (info.Size() > 0 && int64(len(data)) != info.Size()) {
		return nil, fmt.Errorf("%s changed or exceeded its size limit", path)
	}
	return data, nil
}

func readHostBootID(path string) (string, error) {
	file, _, err := openNoFollowRegularFile(path, 128, false)
	if err != nil {
		return "", err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 129))
	if err != nil || len(data) == 0 || len(data) > 128 {
		return "", fmt.Errorf("host boot ID file is unavailable or exceeds its size limit")
	}
	value := strings.TrimSpace(string(data))
	if !hostQuarantineBootIDPattern.MatchString(value) {
		return "", fmt.Errorf("host boot ID file is malformed")
	}
	return value, nil
}

func canonicalHostQuarantinePayload(payload hostQuarantineProofPayload) ([]byte, error) {
	if payload.Schema != hostQuarantineProofSchema {
		return nil, fmt.Errorf("unsupported host quarantine proof payload schema")
	}
	if payload.Generation == 0 || payload.NetNSInode == 0 {
		return nil, fmt.Errorf("host quarantine proof generation or namespace inode is invalid")
	}
	if !hostQuarantineBootIDPattern.MatchString(payload.HostBootID) {
		return nil, fmt.Errorf("host boot ID is invalid")
	}
	for name, value := range map[string]string{
		"container_id": payload.ContainerID,
		"network_identity_sha256": payload.NetworkIdentitySHA256,
		"policy_sha256": payload.PolicySHA256,
		"nft_readback_sha256": payload.NFTReadbackSHA256,
	} {
		if !hostQuarantineDigestPattern.MatchString(value) {
			return nil, fmt.Errorf("%s must be a lowercase SHA-256 digest", name)
		}
	}
	if payload.ObservedAt <= 0 || payload.ExpiresAt <= payload.ObservedAt ||
		payload.ExpiresAt-payload.ObservedAt > int64(maxHostQuarantineProofAge/time.Second) {
		return nil, fmt.Errorf("host quarantine proof freshness window is invalid")
	}
	if len(payload.Interfaces) == 0 || len(payload.Interfaces) > 16 {
		return nil, fmt.Errorf("host quarantine proof must bind one or more container interfaces")
	}
	seenNames := map[string]bool{}
	seenIndexes := map[int]bool{}
	families := map[int]bool{}
	lastName := ""
	for _, item := range payload.Interfaces {
		if !hostQuarantineInterfacePattern.MatchString(item.Name) || item.IfIndex <= 0 ||
			seenNames[item.Name] || seenIndexes[item.IfIndex] || item.Name <= lastName {
			return nil, fmt.Errorf("host quarantine proof interface identity is invalid or unsorted")
		}
		seenNames[item.Name] = true
		seenIndexes[item.IfIndex] = true
		lastName = item.Name
		if len(item.Addresses) == 0 {
			return nil, fmt.Errorf("host quarantine proof interface %s has no addresses", item.Name)
		}
		lastAddress := ""
		for _, raw := range item.Addresses {
			ip := net.ParseIP(raw)
			if ip == nil || ip.String() != raw || ip.IsUnspecified() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
				return nil, fmt.Errorf("host quarantine proof contains an invalid interface address")
			}
			if lastAddress != "" && compareIPStrings(lastAddress, raw) >= 0 {
				return nil, fmt.Errorf("host quarantine proof interface addresses must be unique and sorted")
			}
			lastAddress = raw
			if ip.To4() != nil {
				families[4] = true
			} else {
				families[6] = true
			}
		}
	}
	if !families[4] || !families[6] {
		return nil, fmt.Errorf("host quarantine proof must bind both IPv4 and IPv6 container addresses")
	}
	return json.Marshal(payload)
}

func compareIPStrings(a, b string) int {
	left, right := net.ParseIP(a), net.ParseIP(b)
	if left == nil || right == nil {
		return strings.Compare(a, b)
	}
	if left.To4() != nil && right.To4() == nil { return -1 }
	if left.To4() == nil && right.To4() != nil { return 1 }
	return bytes.Compare(left, right)
}

func currentNetNSInode(path string) (uint64, error) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, fmt.Errorf("inspect current network namespace: %w", err)
	}
	statInfo, ok := info.Sys().(*syscall.Stat_t)
	if !ok || statInfo.Ino == 0 {
		return 0, fmt.Errorf("current network namespace inode is unavailable")
	}
	return statInfo.Ino, nil
}

func currentInterfaceAddresses(iface *net.Interface) ([]string, error) {
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, err
	}
	values := []string{}
	for _, item := range addrs {
		ip, _, err := net.ParseCIDR(item.String())
		if err != nil {
			return nil, fmt.Errorf("parse address on %s: %w", iface.Name, err)
		}
		if ip == nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
			continue
		}
		values = append(values, ip.String())
	}
	sort.Slice(values, func(i, j int) bool { return compareIPStrings(values[i], values[j]) < 0 })
	return values, nil
}

func verifyHostQuarantineContainerIdentity(payload hostQuarantineProofPayload, netNSPath string) error {
	inode, err := currentNetNSInode(netNSPath)
	if err != nil { return err }
	if inode != payload.NetNSInode {
		return fmt.Errorf("host quarantine proof belongs to another network namespace")
	}
	for _, expected := range payload.Interfaces {
		iface, err := net.InterfaceByName(expected.Name)
		if err != nil { return fmt.Errorf("required container interface %s is unavailable: %w", expected.Name, err) }
		if iface.Index != expected.IfIndex {
			return fmt.Errorf("container interface %s index does not match host quarantine proof", expected.Name)
		}
		actual, err := currentInterfaceAddresses(iface)
		if err != nil { return err }
		if len(actual) != len(expected.Addresses) {
			return fmt.Errorf("container interface %s address set does not match host quarantine proof", expected.Name)
		}
		for i := range actual {
			if actual[i] != expected.Addresses[i] {
				return fmt.Errorf("container interface %s address set does not match host quarantine proof", expected.Name)
			}
		}
	}
	return nil
}

// VerifyHostQuarantineProof verifies a host-signed proof against the current
// boot ID, this container's network namespace and its exact Docker interfaces.
// It is a verification primitive only; service-start integration is separate.
func VerifyHostQuarantineProof(proofPath, publicKeyPath, bootIDPath, netNSPath string, now time.Time) (hostQuarantineProofPayload, error) {
	return verifyHostQuarantineProofWithIdentity(proofPath, publicKeyPath, bootIDPath, netNSPath, now, verifyHostQuarantineContainerIdentity)
}

func verifyHostQuarantineProofWithIdentity(
	proofPath, publicKeyPath, bootIDPath, netNSPath string,
	now time.Time,
	verifyIdentity func(hostQuarantineProofPayload, string) error,
) (hostQuarantineProofPayload, error) {
	var zero hostQuarantineProofPayload
	if verifyIdentity == nil {
		return zero, fmt.Errorf("host quarantine identity verifier is required")
	}
	raw, err := readBoundedRegularFile(proofPath, maxHostQuarantineProofBytes)
	if err != nil { return zero, err }
	var envelope hostQuarantineProofEnvelope
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&envelope); err != nil { return zero, fmt.Errorf("decode host quarantine proof: %w", err) }
	if err := decoder.Decode(new(any)); err != io.EOF { return zero, fmt.Errorf("host quarantine proof has trailing JSON data") }
	if envelope.Schema != hostQuarantineProofSchema || envelope.Payload.Schema != hostQuarantineProofSchema {
		return zero, fmt.Errorf("host quarantine proof envelope schema is invalid")
	}
	payloadBytes, err := canonicalHostQuarantinePayload(envelope.Payload)
	if err != nil { return zero, err }
	signature, err := base64.StdEncoding.DecodeString(envelope.SignatureEd25519)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return zero, fmt.Errorf("host quarantine proof signature encoding is invalid")
	}
	keyPEM, err := readBoundedRegularFile(publicKeyPath, 16*1024)
	if err != nil { return zero, err }
	block, _ := pem.Decode(keyPEM)
	if block == nil || block.Type != "PUBLIC KEY" {
		return zero, fmt.Errorf("host quarantine public key PEM is invalid")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil { return zero, fmt.Errorf("parse host quarantine public key: %w", err) }
	publicKey, ok := parsed.(ed25519.PublicKey)
	if !ok { return zero, fmt.Errorf("host quarantine public key is not Ed25519") }
	message := append([]byte(hostQuarantineSigningPrefix), payloadBytes...)
	if !ed25519.Verify(publicKey, message, signature) {
		return zero, fmt.Errorf("host quarantine proof signature verification failed")
	}
	bootIDBytes, err := readBoundedRegularFile(bootIDPath, 128)
	if err != nil { return zero, err }
	if strings.TrimSpace(string(bootIDBytes)) != envelope.Payload.HostBootID {
		return zero, fmt.Errorf("host quarantine proof belongs to another host boot")
	}
	unixNow := now.Unix()
	if envelope.Payload.ObservedAt > unixNow+5 || envelope.Payload.ExpiresAt <= unixNow ||
		unixNow-envelope.Payload.ObservedAt > int64(maxHostQuarantineProofAge/time.Second) {
		return zero, fmt.Errorf("host quarantine proof is future-dated, expired, or stale")
	}
	if err := verifyIdentity(envelope.Payload, netNSPath); err != nil {
		return zero, err
	}
	return envelope.Payload, nil
}


func hostQuarantineProofPathFromEnvironment(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}

func verifyHostQuarantineProofFromEnvironment(now time.Time) error {
	_, err := VerifyHostQuarantineProof(
		hostQuarantineProofPathFromEnvironment("S5M_HOST_QUARANTINE_PROOF_PATH", "/run/s5m-agent-quarantine/proof.json"),
		hostQuarantineProofPathFromEnvironment("S5M_HOST_QUARANTINE_PUBLIC_KEY_PATH", "/run/s5m-agent-quarantine/ed25519-public.pem"),
		hostQuarantineProofPathFromEnvironment("S5M_HOST_QUARANTINE_BOOT_ID_PATH", "/run/s5m-agent-quarantine/host-boot-id"),
		"/proc/self/ns/net",
		now,
	)
	return err
}

func hostQuarantineProofDigest(payload hostQuarantineProofPayload) (string, error) {
	raw, err := canonicalHostQuarantinePayload(payload)
	if err != nil { return "", err }
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
