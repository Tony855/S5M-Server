package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

type agentConfigApplyAuthorization struct {
	NodeYAMLSHA256  string `json:"node_yaml_sha256"`
	SmartDNSSHA256  string `json:"smartdns_sha256"`
	SmartDNSRoutingSHA256 string `json:"smartdns_routing_sha256,omitempty"`
	BaseGeneration  uint64 `json:"base_generation"`
	IssuedAt        int64  `json:"issued_at"`
}

func agentConfigApplyAuthorizationKey(machineCode string) string {
	return "agent_config_apply_authorization_" + machineCode
}

func agentConfigSourceHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// An absent/empty routing draft has the same legacy meaning. Non-empty policy
// bytes are bound exactly so any post-Apply edit invalidates the authorization.
func agentSmartDNSRoutingSourceHash(value string) string {
	if strings.TrimSpace(value) == "" {
		return ""
	}
	return agentConfigSourceHash(value)
}

// authorizeAgentConfigApply records a one-shot authorization for the exact
// saved node/SmartDNS source documents and current generation. It is called
// only by an authenticated administrator's explicit Apply operation.
func (a *App) authorizeAgentConfigApply(machineCode string, expectedYAML ...string) error {
	machineCode = strings.TrimSpace(machineCode)
	if machineCode == "" {
		return fmt.Errorf("机器码不能为空")
	}
	unlock := a.lockAgentWSCommand(machineCode)
	defer unlock()

	settings, err := a.store.GetSettings()
	if err != nil {
		return fmt.Errorf("读取 Agent Apply 授权状态失败: %w", err)
	}
	token := strings.TrimSpace(settings["agent_machine_"+machineCode])
	if token == "" || token == strings.TrimSpace(settings["agent_token"]) {
		return fmt.Errorf("目标 Agent 未授权")
	}
	nodeConfig, err := a.store.GetNodeConfig(machineCode)
	if err != nil {
		return fmt.Errorf("读取待 Apply 的节点配置失败: %w", err)
	}
	if nodeConfig == nil || strings.TrimSpace(nodeConfig.YAML) == "" {
		return fmt.Errorf("节点配置尚未保存，不能授权 Apply")
	}
	if len(expectedYAML) > 1 {
		return fmt.Errorf("Apply 请求包含多个配置快照")
	}
	if len(expectedYAML) == 1 {
		normalizedExpected, normalizeErr := normalizeAgentProxyConfig(expectedYAML[0])
		if normalizeErr != nil {
			return fmt.Errorf("校验 Apply 请求配置失败: %w", normalizeErr)
		}
		if normalizedExpected != nodeConfig.YAML {
			return fmt.Errorf("节点配置在保存与授权之间发生变化；请重新读取并再次显式 Apply")
		}
	}
	if review, reviewErr := a.store.AgentPolicyReview(machineCode); reviewErr != nil {
		return fmt.Errorf("读取节点策略复核状态失败: %w", reviewErr)
	} else if strings.TrimSpace(review) != "" {
		return fmt.Errorf("节点策略仍待复核，完成复核并保存后才能 Apply")
	}

	generation := uint64(0)
	if raw := strings.TrimSpace(settings["agent_config_generation_"+machineCode]); raw != "" {
		generation, err = strconv.ParseUint(raw, 10, 64)
		if err != nil {
			return fmt.Errorf("当前配置 generation 已损坏，拒绝授权 Apply")
		}
	}
	var transaction agentWSConfigTransaction
	if raw := strings.TrimSpace(settings["agent_config_transaction_"+machineCode]); raw != "" {
		if err := json.Unmarshal([]byte(raw), &transaction); err != nil {
			return fmt.Errorf("当前配置事务记录损坏，拒绝授权 Apply")
		}
		switch transaction.State {
		case "pending", "applied":
			return fmt.Errorf("上一配置事务尚未完成 Activated 确认，暂不能创建新 Apply")
		case "failed":
			if transaction.RollbackState != "succeeded" {
				return fmt.Errorf("上一配置事务尚未验证回滚成功，暂不能创建新 Apply")
			}
		case "", "activated":
		default:
			return fmt.Errorf("当前配置事务状态无效，拒绝授权 Apply")
		}
	}

	smartDNS := settings["smartdns_config_"+machineCode]
	authorization := agentConfigApplyAuthorization{
		NodeYAMLSHA256: agentConfigSourceHash(nodeConfig.YAML),
		SmartDNSSHA256: agentConfigSourceHash(smartDNS),
		SmartDNSRoutingSHA256: agentSmartDNSRoutingSourceHash(settings["smartdns_routing_config_"+machineCode]),
		BaseGeneration: generation,
		IssuedAt: time.Now().Unix(),
	}
	encoded, err := json.Marshal(authorization)
	if err != nil {
		return fmt.Errorf("序列化 Apply 授权失败: %w", err)
	}
	if err := a.store.UpdateSettings(map[string]string{
		agentConfigApplyAuthorizationKey(machineCode): string(encoded),
	}); err != nil {
		return fmt.Errorf("持久化显式 Apply 授权失败: %w", err)
	}
	return nil
}

func validAgentConfigApplyAuthorization(raw, nodeYAML, smartDNS, smartDNSRouting string, generation uint64) bool {
	if strings.TrimSpace(raw) == "" {
		return false
	}
	var authorization agentConfigApplyAuthorization
	if err := json.Unmarshal([]byte(raw), &authorization); err != nil {
		return false
	}
	now := time.Now().Unix()
	return authorization.IssuedAt > 0 &&
		authorization.IssuedAt <= now+60 &&
		now-authorization.IssuedAt <= 24*60*60 &&
		authorization.NodeYAMLSHA256 == agentConfigSourceHash(nodeYAML) &&
		authorization.SmartDNSSHA256 == agentConfigSourceHash(smartDNS) &&
		authorization.SmartDNSRoutingSHA256 == agentSmartDNSRoutingSourceHash(smartDNSRouting) &&
		authorization.BaseGeneration == generation
}
