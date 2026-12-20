package app

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strings"
	"unicode/utf8"
)

// rejectDuplicateAgentJSONMembers rejects ambiguous object members before
// encoding/json can collapse duplicates or case-fold struct field names.
func rejectDuplicateAgentJSONMembers(data []byte) error {
	if !utf8.Valid(data) {
		return fmt.Errorf("Agent JSON message is not valid UTF-8")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	root, err := decoder.Token()
	if err != nil {
		return err
	}
	if root != json.Delim('{') {
		return fmt.Errorf("Agent JSON message must be an object")
	}
	var consume func(json.Token) error
	consume = func(token json.Token) error {
		delim, isDelimiter := token.(json.Delim)
		if !isDelimiter {
			return nil
		}
		switch delim {
		case '{':
			seen := make(map[string]struct{})
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return err
				}
				key, ok := keyToken.(string)
				if !ok || !isCanonicalAgentJSONMemberName(key) {
					return fmt.Errorf("Agent JSON member name is not canonical ASCII snake_case")
				}
				if _, duplicate := seen[key]; duplicate {
					return fmt.Errorf("duplicate Agent JSON member %q", key)
				}
				seen[key] = struct{}{}
				value, err := decoder.Token()
				if err != nil {
					return err
				}
				if err := consume(value); err != nil {
					return err
				}
			}
			end, err := decoder.Token()
			if err != nil {
				return err
			}
			if end != json.Delim('}') {
				return fmt.Errorf("unterminated Agent JSON object")
			}
		case '[':
			for decoder.More() {
				value, err := decoder.Token()
				if err != nil {
					return err
				}
				if err := consume(value); err != nil {
					return err
				}
			}
			end, err := decoder.Token()
			if err != nil {
				return err
			}
			if end != json.Delim(']') {
				return fmt.Errorf("unterminated Agent JSON array")
			}
		default:
			return fmt.Errorf("unexpected Agent JSON delimiter %q", delim)
		}
		return nil
	}
	if err := consume(root); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		if err == nil {
			return fmt.Errorf("multiple Agent JSON values")
		}
		return fmt.Errorf("invalid trailing Agent JSON data: %w", err)
	}
	return nil
}

func isCanonicalAgentJSONMemberName(value string) bool {
	if value == "" {
		return false
	}
	for _, char := range value {
		if !((char >= 'a' && char <= 'z') || (char >= '0' && char <= '9') || char == '_') {
			return false
		}
	}
	return true
}

func decodeAgentWSMessage(data []byte) (agentWSMessage, error) {
	var message agentWSMessage
	if err := rejectDuplicateAgentJSONMembers(data); err != nil {
		return message, err
	}
	if err := json.Unmarshal(data, &message); err != nil {
		return message, err
	}
	return message, nil
}

// validateAgentWSStatus rejects malformed telemetry before it reaches persistent
// node status. JSON numbers decode as float64, so integer counters are bounded
// to the exact-integer range supported by float64.
func validateAgentWSStatus(status map[string]any) error {
	required := []string{
		"mihomo_version", "mihomo_healthy", "upload_total",
		"download_total", "upload_speed", "download_speed",
		"connections", "config_sha256", "last_error",
	}
	for _, key := range required {
		if _, ok := status[key]; !ok {
			return fmt.Errorf("心跳缺少必需字段: %s", key)
		}
	}

	version, ok := status["mihomo_version"].(string)
	if !ok || len(version) > agentWSMaxVersionBytes {
		return fmt.Errorf("mihomo_version 必须是长度不超过 %d 字节的字符串", agentWSMaxVersionBytes)
	}
	if healthy, ok := status["mihomo_healthy"].(bool); !ok {
		return fmt.Errorf("mihomo_healthy 必须是布尔值")
	} else if healthy && strings.TrimSpace(version) == "" {
		return fmt.Errorf("mihomo_healthy 为 true 时 mihomo_version 不能为空")
	}

	for _, key := range []string{"upload_total", "download_total", "upload_speed", "download_speed"} {
		value, ok := status[key].(float64)
		if !ok || math.IsNaN(value) || math.IsInf(value, 0) || value < 0 || value > 9.0e15 {
			return fmt.Errorf("%s 必须是有限的非负数且不超过 9e15", key)
		}
		if strings.HasSuffix(key, "_total") && math.Trunc(value) != value {
			return fmt.Errorf("%s 必须是整数", key)
		}
	}
	connections, ok := status["connections"].(float64)
	if !ok || math.IsNaN(connections) || math.IsInf(connections, 0) ||
		connections < 0 || connections > 9.0e15 || math.Trunc(connections) != connections {
		return fmt.Errorf("connections 必须是有限的非负整数且不超过 9e15")
	}

	configHash, ok := status["config_sha256"].(string)
	if !ok {
		return fmt.Errorf("config_sha256 必须是字符串")
	}
	if configHash != "" {
		decoded, err := hex.DecodeString(configHash)
		if err != nil || len(decoded) != 32 {
			return fmt.Errorf("config_sha256 必须为空或 64 位十六进制 SHA-256")
		}
	}
	lastError, ok := status["last_error"].(string)
	if !ok || len(lastError) > agentWSMaxErrorBytes {
		return fmt.Errorf("last_error 必须是长度不超过 %d 字节的字符串", agentWSMaxErrorBytes)
	}
	if value, exists := status["mihomo_runtime_rules_readback"]; exists {
		if _, ok := value.(bool); !ok {
			return fmt.Errorf("mihomo_runtime_rules_readback 必须是布尔值")
		}
	}
	rulesVerified := false
	if value, exists := status["mihomo_runtime_rules_verified"]; exists {
		var ok bool
		rulesVerified, ok = value.(bool)
		if !ok {
			return fmt.Errorf("mihomo_runtime_rules_verified 必须是布尔值")
		}
	}
	runtimeHashValid := false
	if value, exists := status["runtime_config_sha256"]; exists {
		hash, ok := value.(string)
		if !ok {
			return fmt.Errorf("runtime_config_sha256 必须是字符串")
		}
		if hash != "" {
			decoded, err := hex.DecodeString(hash)
			if err != nil || len(decoded) != 32 {
				return fmt.Errorf("runtime_config_sha256 必须为空或 64 位十六进制 SHA-256")
			}
			runtimeHashValid = true
		}
	}
	runtimeGenerationValid := false
	if value, exists := status["runtime_config_generation"]; exists {
		generation, ok := value.(float64)
		if !ok || math.IsNaN(generation) || math.IsInf(generation, 0) ||
			generation < 0 || generation > 9.0e15 || math.Trunc(generation) != generation {
			return fmt.Errorf("runtime_config_generation 必须是有限的非负整数")
		}
		runtimeGenerationValid = generation > 0
	}
	// A positive runtime-rule attestation must bind both the exact on-disk
	// config snapshot and the acknowledged/activated managed policy generation.
	// Legacy Agents may omit the fields, but remain unverified.
	if configReadback, exists := status["mihomo_runtime_config_readback"]; exists {
		verified, ok := configReadback.(bool)
		if !ok {
			return fmt.Errorf("mihomo_runtime_config_readback 必须是布尔值")
		}
		if rulesVerified && !verified {
			return fmt.Errorf("mihomo_runtime_rules_verified=true 时 DNS/TUN 运行配置回读也必须通过")
		}
	}
	if rulesVerified && !runtimeHashValid {
		return fmt.Errorf("mihomo_runtime_rules_verified=true 时必须提供有效 runtime_config_sha256")
	}
	if rulesVerified && !runtimeGenerationValid {
		return fmt.Errorf("mihomo_runtime_rules_verified=true 时必须提供正数 runtime_config_generation")
	}
	if schemaValue, exists := status["host_egress_attestation_schema"]; exists {
		schema, ok := schemaValue.(string)
		if !ok { return fmt.Errorf("host_egress_attestation_schema 必须是字符串") }
		switch schema {
		case "s5m.host-egress.payload.v1":
			if _, exists := status["plan_generation"]; exists { return fmt.Errorf("v1 Host Egress heartbeat 不得携带 Plan v2 字段") }
			if _, exists := status["plan_sha256"]; exists { return fmt.Errorf("v1 Host Egress heartbeat 不得携带 Plan v2 字段") }
			if _, exists := status["policy_sha256"]; exists { return fmt.Errorf("v1 Host Egress heartbeat 不得携带 Plan v2 字段") }
		case "s5m.host-egress.payload.v2":
			generation, ok := status["plan_generation"].(float64)
			if !ok || math.IsNaN(generation) || math.IsInf(generation, 0) || generation <= 0 || generation > 9.0e15 || math.Trunc(generation) != generation {
				return fmt.Errorf("plan_generation 必须是有限的正整数")
			}
			for _, key := range []string{"plan_sha256", "policy_sha256"} {
				hash, ok := status[key].(string)
				if !ok { return fmt.Errorf("%s 必须是 SHA-256 字符串", key) }
				decoded, err := hex.DecodeString(hash)
				if err != nil || len(decoded) != 32 || hash != strings.ToLower(hash) { return fmt.Errorf("%s 必须是小写 64 位 SHA-256", key) }
			}
		default:
			return fmt.Errorf("不支持的 Host Egress attestation schema")
		}
	} else {
		for _, key := range []string{"plan_generation", "plan_sha256", "policy_sha256"} {
			if _, exists := status[key]; exists { return fmt.Errorf("Plan v2 字段缺少 Host Egress attestation schema") }
		}
	}
	return nil
}


// validateAgentWSTelemetry validates high-frequency runtime metrics separately
// from the slower, richer Agent heartbeat payload.
func validateAgentWSTelemetry(status map[string]any) error {
	if status == nil { return fmt.Errorf("telemetry 缺少 status") }
	for _, key := range []string{"upload_speed", "download_speed", "upload_total", "download_total", "connections"} {
		value, ok := status[key].(float64)
		if !ok || math.IsNaN(value) || math.IsInf(value, 0) || value < 0 || value > 9.0e15 {
			return fmt.Errorf("telemetry %s 必须是有限的非负数", key)
		}
		if (key == "upload_total" || key == "download_total" || key == "connections") && math.Trunc(value) != value {
			return fmt.Errorf("telemetry %s 必须是整数", key)
		}
	}
	for _, key := range []string{"traffic_error", "connections_error"} {
		value, ok := status[key].(string)
		if !ok || len(value) > 512 {
			return fmt.Errorf("telemetry %s 必须是长度不超过 512 字节的字符串", key)
		}
	}
	if value, exists := status["telemetry_stale"]; exists {
		if _, ok := value.(bool); !ok {
			return fmt.Errorf("telemetry telemetry_stale 必须是布尔值")
		}
	}
	if value, exists := status["telemetry_sampled_at_ms"]; exists {
		timestamp, ok := value.(float64)
		if !ok || math.IsNaN(timestamp) || math.IsInf(timestamp, 0) ||
			timestamp < 0 || timestamp > 9.0e15 || math.Trunc(timestamp) != timestamp {
			return fmt.Errorf("telemetry telemetry_sampled_at_ms 必须是有限的非负整数")
		}
	}
	return nil
}

func newAgentCommandID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", fmt.Errorf("生成 Agent 命令 ID 失败: %w", err)
	}
	return hex.EncodeToString(id[:]), nil
}
