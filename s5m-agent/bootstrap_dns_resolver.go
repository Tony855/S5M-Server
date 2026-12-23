package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const bootstrapDNSConfigMaxBytes = 4096

// agentBootstrapDNSConfig is the Master-issued, immutable DoH bootstrap
// endpoint. The endpoint IP is dialed directly; TLS still authenticates the
// configured DNS hostname. This avoids a DNS lookup dependency on itself.
type agentBootstrapDNSConfig struct {
	SchemaVersion int    `json:"schema_version"`
	Generation    uint64 `json:"generation"`
	EndpointIP    string `json:"endpoint_ip"`
	TLSServerName string `json:"tls_server_name"`
	Port          int    `json:"port"`
	Path          string `json:"path"`
	SHA256        string `json:"sha256"`
}

func bootstrapDNSConfigPath() string {
	return filepath.Join(mihomoHome(), ".s5m-bootstrap-dns.json")
}

func bootstrapDNSPendingConfigPath() string {
	return filepath.Join(mihomoHome(), ".s5m-bootstrap-dns.pending.json")
}

func readAgentBootstrapDNSConfigAt(path string) (agentBootstrapDNSConfig, error) {
	var config agentBootstrapDNSConfig
	data, err := readTransactionFileNoFollow(path, bootstrapDNSConfigMaxBytes)
	if err != nil { return config, err }
	if err := rejectDuplicateJSONKeys(data); err != nil { return config, fmt.Errorf("Bootstrap DNS config JSON invalid: %w", err) }
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil { return config, fmt.Errorf("Bootstrap DNS config decode failed: %w", err) }
	if err := decoder.Decode(new(any)); err != io.EOF { return config, fmt.Errorf("Bootstrap DNS config has trailing data") }
	if err := validateAgentBootstrapDNSConfig(config); err != nil { return config, err }
	return config, nil
}

func bootstrapDNSConfigDigest(config agentBootstrapDNSConfig) string {
	config.SHA256 = ""
	data, _ := json.Marshal(config)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func validBootstrapDNSTLSName(name string) bool {
	if len(name) == 0 || len(name) > 253 || strings.HasSuffix(name, ".") {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

func validateAgentBootstrapDNSConfig(config agentBootstrapDNSConfig) error {
	if config.SchemaVersion != 1 || config.Generation == 0 {
		return fmt.Errorf("Bootstrap DNS schema version or generation is invalid")
	}
	if net.ParseIP(config.EndpointIP) == nil {
		return fmt.Errorf("Bootstrap DNS endpoint_ip must be a literal IP address")
	}
	if !validBootstrapDNSTLSName(config.TLSServerName) {
		return fmt.Errorf("Bootstrap DNS TLS server name is invalid")
	}
	if config.Port != 443 {
		return fmt.Errorf("Bootstrap DNS must use HTTPS/443")
	}
	if config.Path == "" || !strings.HasPrefix(config.Path, "/") ||
		strings.ContainsAny(config.Path, "?#\r\n") || len(config.Path) > 256 {
		return fmt.Errorf("Bootstrap DNS DoH path is invalid")
	}
	if !validAgentRuntimeSHA256(config.SHA256, false) || config.SHA256 != bootstrapDNSConfigDigest(config) {
		return fmt.Errorf("Bootstrap DNS configuration digest mismatch")
	}
	return nil
}

func readAgentBootstrapDNSConfig() (agentBootstrapDNSConfig, error) {
	return readAgentBootstrapDNSConfigAt(bootstrapDNSConfigPath())
}

func readPendingAgentBootstrapDNSConfig() (agentBootstrapDNSConfig, error) {
	return readAgentBootstrapDNSConfigAt(bootstrapDNSPendingConfigPath())
}

// stageAgentBootstrapDNSConfig stores a validated candidate separately from
// the active LKG; control-plane lookups continue using only the LKG path.
func stageAgentBootstrapDNSConfig(config agentBootstrapDNSConfig) error {
	if err := validateAgentBootstrapDNSConfig(config); err != nil { return err }
	current, currentErr := readAgentBootstrapDNSConfig()
	if currentErr == nil {
		if config.Generation < current.Generation { return fmt.Errorf("Bootstrap DNS generation rollback is forbidden") }
		if config.Generation == current.Generation && config.SHA256 != current.SHA256 {
			return fmt.Errorf("Bootstrap DNS generation is already bound to a different digest")
		}
	} else if !os.IsNotExist(currentErr) {
		return fmt.Errorf("refusing to stage over invalid Bootstrap DNS LKG: %w", currentErr)
	}
	if pending, err := readPendingAgentBootstrapDNSConfig(); err == nil {
		if pending.Generation > config.Generation || (pending.Generation == config.Generation && pending.SHA256 != config.SHA256) {
			return fmt.Errorf("Bootstrap DNS pending generation conflicts with candidate")
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("refusing to replace invalid Bootstrap DNS pending file: %w", err)
	}
	data, err := json.Marshal(config)
	if err != nil { return err }
	if len(data) > bootstrapDNSConfigMaxBytes { return fmt.Errorf("Bootstrap DNS config exceeds size limit") }
	return atomicWriteFile(bootstrapDNSPendingConfigPath(), data, 0600)
}

// promoteAgentBootstrapDNSPending is called only after the existing activation
// receipt is acknowledged. It is idempotent if a crash occurs before pending
// cleanup because the same generation/digest may safely be promoted again.
func promoteAgentBootstrapDNSPending(generation uint64, digest string) error {
	pending, err := readPendingAgentBootstrapDNSConfig()
	if err != nil {
		if os.IsNotExist(err) {
			current, currentErr := readAgentBootstrapDNSConfig()
			if currentErr == nil && current.Generation == generation && current.SHA256 == digest {
				return nil // Crash recovery after promotion but before receipt cleanup.
			}
		}
		return fmt.Errorf("读取 Bootstrap DNS pending 配置失败: %w", err)
	}
	if pending.Generation != generation || pending.SHA256 != digest {
		return fmt.Errorf("Bootstrap DNS activation receipt does not match pending generation/digest")
	}
	current, currentErr := readAgentBootstrapDNSConfig()
	if currentErr == nil {
		if pending.Generation < current.Generation { return fmt.Errorf("Bootstrap DNS pending generation is older than active LKG") }
		if pending.Generation == current.Generation && pending.SHA256 != current.SHA256 {
			return fmt.Errorf("Bootstrap DNS active generation is bound to a different digest")
		}
	} else if !os.IsNotExist(currentErr) {
		return fmt.Errorf("refusing to promote over invalid Bootstrap DNS LKG: %w", currentErr)
	}
	data, err := json.Marshal(pending)
	if err != nil { return err }
	if err := atomicWriteFile(bootstrapDNSConfigPath(), data, 0600); err != nil {
		return fmt.Errorf("persist activated Bootstrap DNS LKG: %w", err)
	}
	if err := os.Remove(bootstrapDNSPendingConfigPath()); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove promoted Bootstrap DNS pending file: %w", err)
	}
	return syncTransactionDirectory(filepath.Dir(bootstrapDNSPendingConfigPath()))
}

// discardPendingAgentBootstrapDNSConfig removes only the exact candidate owned
// by a failed Mihomo generation. It never touches the active LKG.
func discardPendingAgentBootstrapDNSConfig(generation uint64, digest string) error {
	pending, err := readPendingAgentBootstrapDNSConfig()
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("读取待清理 Bootstrap DNS 配置失败: %w", err)
	}
	if pending.Generation != generation || pending.SHA256 != digest {
		return fmt.Errorf("拒绝清理不属于当前事务的 Bootstrap DNS pending 配置")
	}
	if err := os.Remove(bootstrapDNSPendingConfigPath()); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("删除 Bootstrap DNS pending 配置失败: %w", err)
	}
	return syncTransactionDirectory(filepath.Dir(bootstrapDNSPendingConfigPath()))
}

// promotePendingAgentBootstrapDNSForGeneration is safe to replay after a
// reconnect: a missing pending file means no candidate was staged, while an
// already-promoted exact LKG is accepted by promoteAgentBootstrapDNSPending.
func promotePendingAgentBootstrapDNSForGeneration(generation uint64) error {
	pending, err := readPendingAgentBootstrapDNSConfig()
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("读取待激活 Bootstrap DNS 配置失败: %w", err)
	}
	if pending.Generation != generation {
		return fmt.Errorf("待激活 Bootstrap DNS generation 与 Mihomo generation 不匹配")
	}
	return promoteAgentBootstrapDNSPending(generation, pending.SHA256)
}

func discardPendingAgentBootstrapDNSForGeneration(generation uint64) error {
	pending, err := readPendingAgentBootstrapDNSConfig()
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("读取待回滚 Bootstrap DNS 配置失败: %w", err)
	}
	if pending.Generation != generation {
		return fmt.Errorf("待回滚 Bootstrap DNS generation 与 Mihomo generation 不匹配")
	}
	return discardPendingAgentBootstrapDNSConfig(generation, pending.SHA256)
}

func agentBootstrapDNSDigestForGeneration(generation uint64) (string, error) {
	if pending, err := readPendingAgentBootstrapDNSConfig(); err == nil {
		if pending.Generation != generation {
			return "", fmt.Errorf("pending Bootstrap DNS generation does not match activated Mihomo generation")
		}
		return pending.SHA256, nil
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("读取 Bootstrap DNS pending 摘要失败: %w", err)
	}
	if active, err := readAgentBootstrapDNSConfig(); err == nil {
		if active.Generation == generation {
			return active.SHA256, nil
		}
		return "", nil
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("读取 Bootstrap DNS LKG 摘要失败: %w", err)
	}
	return "", nil
}

func encodeBootstrapDNSQuery(id uint16, host string, qtype uint16) ([]byte, error) {
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" || len(host) > 253 || (qtype != 1 && qtype != 28) {
		return nil, fmt.Errorf("invalid Bootstrap DNS query")
	}
	packet := make([]byte, 12)
	binary.BigEndian.PutUint16(packet[0:2], id)
	binary.BigEndian.PutUint16(packet[2:4], 0x0100)
	binary.BigEndian.PutUint16(packet[4:6], 1)
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("invalid DNS label")
		}
		packet = append(packet, byte(len(label)))
		packet = append(packet, label...)
	}
	packet = append(packet, 0, byte(qtype>>8), byte(qtype), 0, 1)
	if len(packet) > 512 {
		return nil, fmt.Errorf("DNS query exceeds classic UDP size")
	}
	return packet, nil
}

func decodeBootstrapDNSName(packet []byte, offset int) (string, int, error) {
	if offset < 0 || offset >= len(packet) {
		return "", 0, fmt.Errorf("DNS name offset is out of bounds")
	}
	position := offset
	nextOffset := -1
	labels := make([]string, 0, 8)
	seen := make(map[int]struct{})
	wireLength := 1
	for steps := 0; steps < 128; steps++ {
		if position >= len(packet) {
			return "", 0, fmt.Errorf("truncated DNS name")
		}
		length := int(packet[position])
		if length&0xc0 == 0xc0 {
			if position+1 >= len(packet) {
				return "", 0, fmt.Errorf("truncated DNS compression pointer")
			}
			target := ((length & 0x3f) << 8) | int(packet[position+1])
			if target >= position || target >= len(packet) {
				return "", 0, fmt.Errorf("invalid DNS compression pointer")
			}
			if _, exists := seen[target]; exists {
				return "", 0, fmt.Errorf("DNS compression pointer loop")
			}
			seen[target] = struct{}{}
			if nextOffset < 0 {
				nextOffset = position + 2
			}
			position = target
			continue
		}
		if length&0xc0 != 0 || length > 63 {
			return "", 0, fmt.Errorf("invalid DNS label length")
		}
		position++
		if length == 0 {
			if nextOffset < 0 {
				nextOffset = position
			}
			return strings.Join(labels, "."), nextOffset, nil
		}
		if position+length > len(packet) {
			return "", 0, fmt.Errorf("truncated DNS label")
		}
		wireLength += length + 1
		if wireLength > 255 {
			return "", 0, fmt.Errorf("DNS name exceeds 255-byte wire limit")
		}
		labels = append(labels, string(packet[position:position+length]))
		position += length
	}
	return "", 0, fmt.Errorf("DNS name exceeds compression traversal limit")
}

func parseBootstrapDNSAnswers(packet []byte, expectedID, expectedType uint16, expectedHost string) ([]net.IP, error) {
	if len(packet) < 12 || binary.BigEndian.Uint16(packet[:2]) != expectedID {
		return nil, fmt.Errorf("Bootstrap DNS response ID mismatch")
	}
	flags := binary.BigEndian.Uint16(packet[2:4])
	if flags&0x8000 == 0 || flags&0x7800 != 0 || flags&0x0200 != 0 ||
		flags&0x0070 != 0 || flags&0x000f != 0 {
		return nil, fmt.Errorf("Bootstrap DNS response flags or rcode invalid")
	}
	qd := int(binary.BigEndian.Uint16(packet[4:6]))
	an := int(binary.BigEndian.Uint16(packet[6:8]))
	if qd != 1 || an > 128 || expectedHost == "" || (expectedType != 1 && expectedType != 28) {
		return nil, fmt.Errorf("Bootstrap DNS response section counts or expected question invalid")
	}
	offset := 12
	questionName, next, err := decodeBootstrapDNSName(packet, offset)
	if err != nil || next+4 > len(packet) {
		return nil, fmt.Errorf("Bootstrap DNS question is malformed")
	}
	questionType := binary.BigEndian.Uint16(packet[next:next+2])
	questionClass := binary.BigEndian.Uint16(packet[next+2:next+4])
	if !strings.EqualFold(strings.TrimSuffix(questionName, "."), strings.TrimSuffix(expectedHost, ".")) ||
		questionType != expectedType || questionClass != 1 {
		return nil, fmt.Errorf("Bootstrap DNS response question does not match request")
	}
	offset = next + 4
	ips := make([]net.IP, 0, an)
	for i := 0; i < an; i++ {
		_, next, err = decodeBootstrapDNSName(packet, offset)
		if err != nil || next+10 > len(packet) {
			return nil, fmt.Errorf("Bootstrap DNS answer is malformed")
		}
		rrType := binary.BigEndian.Uint16(packet[next : next+2])
		class := binary.BigEndian.Uint16(packet[next+2 : next+4])
		rdLength := int(binary.BigEndian.Uint16(packet[next+8 : next+10]))
		offset = next + 10
		if offset+rdLength > len(packet) {
			return nil, fmt.Errorf("Bootstrap DNS answer data is truncated")
		}
		if class == 1 && rrType == expectedType {
			if expectedType == 1 && rdLength == net.IPv4len {
				ips = append(ips, net.IPv4(packet[offset], packet[offset+1], packet[offset+2], packet[offset+3]))
			} else if expectedType == 28 && rdLength == net.IPv6len {
				ips = append(ips, append(net.IP(nil), packet[offset:offset+rdLength]...))
			}
		}
		offset += rdLength
	}
	return ips, nil
}

func lookupAgentBootstrapDoHIP(ctx context.Context, host string) ([]net.IP, error) {
	config, err := readAgentBootstrapDNSConfig()
	if err != nil {
		return nil, fmt.Errorf("读取 Agent Bootstrap DNS LKG 失败: %w", err)
	}
	endpoint := (&url.URL{
		Scheme: "https",
		Host: net.JoinHostPort(config.EndpointIP, fmt.Sprint(config.Port)),
		Path: config.Path,
	})
	transport := &http.Transport{
		Proxy: nil,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: config.TLSServerName},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, net.JoinHostPort(config.EndpointIP, fmt.Sprint(config.Port)))
		},
	}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	defer transport.CloseIdleConnections()

	var all []net.IP
	var errs []error
	for _, qtype := range []uint16{1, 28} {
		var idBytes [2]byte
		if _, err := rand.Read(idBytes[:]); err != nil {
			return nil, err
		}
		id := binary.BigEndian.Uint16(idBytes[:])
		query, err := encodeBootstrapDNSQuery(id, host, qtype)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(query))
		if err != nil {
			return nil, err
		}
		req.Host = config.TLSServerName
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := client.Do(req)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 65537))
		_ = resp.Body.Close()
		if readErr != nil || resp.StatusCode != http.StatusOK || len(body) == 0 || len(body) > 65536 {
			errs = append(errs, fmt.Errorf("Bootstrap DoH returned HTTP %d or invalid body", resp.StatusCode))
			continue
		}
		ips, parseErr := parseBootstrapDNSAnswers(body, id, qtype, host)
		if parseErr != nil {
			errs = append(errs, parseErr)
			continue
		}
		all = append(all, ips...)
	}
	if len(all) == 0 {
		if len(errs) > 0 {
			return nil, fmt.Errorf("Bootstrap DoH A/AAAA lookup failed: %w", errors.Join(errs...))
		}
		return nil, fmt.Errorf("Bootstrap DoH returned no A/AAAA records")
	}
	return all, nil
}

