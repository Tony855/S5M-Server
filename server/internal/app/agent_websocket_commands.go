package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

func (a *App) queueAgentMihomoUpdate(machineCode, version, sha256sum string) error {
	machineCode = strings.TrimSpace(machineCode)
	version = strings.TrimSpace(version)
	sha256sum = strings.ToLower(strings.TrimSpace(sha256sum))
	if !regexp.MustCompile("^[A-Za-z0-9_-]{1,64}$").MatchString(machineCode) ||
		!regexp.MustCompile("^v[0-9]+\\.[0-9]+\\.[0-9]+$").MatchString(version) ||
		!regexp.MustCompile("^[a-f0-9]{64}$").MatchString(sha256sum) {
		return fmt.Errorf("机器码、版本号或 SHA-256 格式无效")
	}
	commandID, err := newAgentCommandID()
	if err != nil {
		return err
	}
	command := map[string]string{"id": commandID, "type": "update_mihomo", "version": version, "sha256": sha256sum}
	payload, err := json.Marshal(command)
	if err != nil {
		return fmt.Errorf("生成内核更新命令失败")
	}
	if err := a.store.QueueAuthorizedAgentCommand(machineCode, string(payload)); err != nil {
		if errors.Is(err, ErrAgentCommandPending) {
			return fmt.Errorf("该 Agent 已有待执行命令，请等待完成后重试")
		}
		return fmt.Errorf("Agent 未授权或保存内核更新命令失败: %w", err)
	}
	now := time.Now()
	a.publishBrowserEvent(map[string]any{"type": "agent.command.queued", "machine_code": machineCode, "command_id": command["id"], "command_type": command["type"], "version": version, "at": now.Unix(), "at_ms": now.UnixMilli()})
	return nil
}

// requireAgentSmartDNSControlCapability prevents SmartDNS-only commands from
// being queued for offline, legacy, or no-SmartDNS Agent images.
func (a *App) requireAgentSmartDNSControlCapability(machineCode string) error {
	settings, err := a.store.GetSettings()
	if err != nil {
		return fmt.Errorf("读取 Agent 状态失败: %w", err)
	}
	token := strings.TrimSpace(settings["agent_machine_"+machineCode])
	if token == "" || token == settings["agent_token"] {
		return fmt.Errorf("目标 Agent 未授权")
	}
	var status map[string]any
	if err := json.Unmarshal([]byte(settings["agent_status_"+machineCode]), &status); err != nil || status == nil {
		return fmt.Errorf("尚未收到目标 Agent 的有效能力心跳，暂不能执行 SmartDNS 操作")
	}
	receivedAt, ok := status["received_at"].(float64)
	if !ok || receivedAt <= 0 || receivedAt > 9.0e15 {
		return fmt.Errorf("目标 Agent 尚未上报有效心跳时间，暂不能执行 SmartDNS 操作")
	}
	age := time.Since(time.Unix(int64(receivedAt), 0))
	if age > 90*time.Second || age < -30*time.Second {
		return fmt.Errorf("目标 Agent 心跳已过期，请等待 Agent 重新上报后再执行 SmartDNS 操作")
	}
	if included, reported := status["smartdns_image_included"].(bool); !reported {
		return fmt.Errorf("目标 Agent 未上报 SmartDNS 镜像能力，请先升级 Agent")
	} else if !included {
		return fmt.Errorf("目标节点使用无 SmartDNS 镜像，不支持 SmartDNS 操作")
	}
	if status["smartdns_available"] != true {
		return fmt.Errorf("目标镜像包含 SmartDNS，但未检测到可用程序，不能执行操作")
	}
	if status["smartdns_control_supported"] != true {
		return fmt.Errorf("目标 Agent 版本不支持 SmartDNS 远程管理，请先升级 Agent")
	}
	return nil
}

func (a *App) queueAgentSmartDNSRead(machineCode string) error {
	machineCode = strings.TrimSpace(machineCode)
	if !regexp.MustCompile("^[A-Za-z0-9_-]{1,64}$").MatchString(machineCode) {
		return fmt.Errorf("机器码格式无效")
	}

	if err := a.requireAgentSmartDNSControlCapability(machineCode); err != nil {
		return err
	}

	commandID, err := newAgentCommandID()
	if err != nil {
		return err
	}
	command, marshalErr := json.Marshal(map[string]string{
		"id": commandID, "type": "read_smartdns_config",
	})
	if marshalErr != nil {
		return fmt.Errorf("生成 SmartDNS 读取命令失败: %w", marshalErr)
	}
	if err := a.store.QueueAgentSmartDNSReadCommand(machineCode, string(command)); err != nil {
		if errors.Is(err, ErrAgentCommandPending) {
			return fmt.Errorf("该 Agent 已有待执行命令，请等待完成后重试")
		}
		return fmt.Errorf("Agent 授权已失效或读取命令排队失败: %w", err)
	}
	now := time.Now()
	a.publishBrowserEvent(map[string]any{
		"type": "agent.command.queued", "machine_code": machineCode,
		"command_id": commandID, "command_type": "read_smartdns_config",
		"at": now.Unix(), "at_ms": now.UnixMilli(),
	})
	return nil
}

func (a *App) queueAgentSmartDNSEnabled(machineCode string, enabled bool) error {
	machineCode = strings.TrimSpace(machineCode)
	if !regexp.MustCompile("^[A-Za-z0-9_-]{1,64}$").MatchString(machineCode) {
		return fmt.Errorf("机器码格式无效")
	}
	settings, err := a.store.GetSettings()
	if err != nil { return fmt.Errorf("读取 Agent 状态失败: %w", err) }
	token := strings.TrimSpace(settings["agent_machine_"+machineCode])
	if token == "" || token == settings["agent_token"] { return fmt.Errorf("目标 Agent 未授权") }
	var receivedAt int64
	if statusRaw := settings["agent_status_"+machineCode]; statusRaw != "" {
		var latest map[string]any
		if json.Unmarshal([]byte(statusRaw), &latest) == nil {
			if value, ok := latest["received_at"].(float64); ok && value > 0 && value <= 9.0e15 { receivedAt = int64(value) }
		}
	}
	age := time.Since(time.Unix(receivedAt, 0))
	if receivedAt <= 0 || age > 90*time.Second || age < -30*time.Second {
		return fmt.Errorf("目标 Agent 离线或心跳已超时，不能切换 SmartDNS")
	}
	var status map[string]any
	if err := json.Unmarshal([]byte(settings["agent_status_"+machineCode]), &status); err != nil {
		return fmt.Errorf("读取节点 SmartDNS 能力状态失败")
	}
	if status["smartdns_available"] != true {
		return fmt.Errorf("目标节点未安装 SmartDNS；普通 Agent 镜像不支持此操作")
	}
	if status["smartdns_control_supported"] != true {
		return fmt.Errorf("目标节点已安装 SmartDNS，但 Agent 版本过旧，请先升级 Agent")
	}
	perClient := false
	if rawRouting := strings.TrimSpace(settings["smartdns_routing_config_"+machineCode]); rawRouting != "" {
		var routing SmartDNSRoutingConfig
		if err := json.Unmarshal([]byte(rawRouting), &routing); err != nil {
			return fmt.Errorf("SmartDNS 路由设置 JSON 无效: %w", err)
		}
		perClient = strings.EqualFold(strings.TrimSpace(routing.Mode), SmartDNSProxyModePerClient)
	}
	if enabled && !perClient && status["smartdns_domestic_listener"] != true {
		return fmt.Errorf("目标节点 SmartDNS 未配置完整的 UDP/TCP china-dot 6054 国内监听，不能启用")
	}
	config := strings.TrimSpace(settings["smartdns_config_"+machineCode])
	if enabled && config == "" && !perClient {
		return fmt.Errorf("该节点尚无已保存的 SmartDNS 配置，请先读取并保存 SmartDNS 配置")
	}
	if len(config) > 8<<10 { return fmt.Errorf("SmartDNS 配置超过 Agent 允许的 8 KiB 限制") }
	var ingressContract *SmartDNSAgentIngressContract
	if enabled && perClient {
		ingressContract, err = a.smartDNSIngressProvisioningContractForMachine(machineCode)
		if err != nil { return err }
		if ingressContract == nil { return fmt.Errorf("per-client SmartDNS 启用缺少 ingress contract") }
	}
	// Build routing for the requested state without persisting it before ACK.
	var generated string
	if perClient {
		generated, err = a.buildConfigForMachineWithSmartDNSOverrideAndPerClient(machineCode, &enabled, true)
	} else {
		generated, err = a.buildConfigForMachineWithSmartDNSOverride(machineCode, &enabled)
	}
	if err != nil { return fmt.Errorf("生成目标 SmartDNS 状态的节点配置失败: %w", err) }
	nodeConfig, err := a.store.GetNodeConfig(machineCode)
	if err != nil { return fmt.Errorf("读取节点配置失败: %w", err) }
	yml := generated
	if nodeConfig != nil && strings.TrimSpace(nodeConfig.YAML) != "" {
		saved, normalizeErr := normalizeAgentProxyConfig(nodeConfig.YAML)
		if normalizeErr != nil { return fmt.Errorf("校验节点 Mihomo 配置失败: %w", normalizeErr) }
		yml, err = mergeManagedProxySections(saved, generated)
		if err != nil { return fmt.Errorf("合并节点托管代理路由失败: %w", err) }
	}
	normalized, err := normalizeAgentProxyConfig(yml)
	if err != nil { return fmt.Errorf("校验节点 Mihomo 配置失败: %w", err) }
	yml = normalized
	if enabled && perClient {
		var routing SmartDNSRoutingConfig
		if err := json.Unmarshal([]byte(settings["smartdns_routing_config_"+machineCode]), &routing); err != nil {
			return fmt.Errorf("解析 per-client SmartDNS 路由设置失败: %w", err)
		}
		proxies, err := a.store.ListProxies()
		if err != nil { return fmt.Errorf("读取 per-client 代理列表失败: %w", err) }
		refs := make([]SmartDNSProxyRef, 0, len(proxies))
		for _, proxy := range proxies {
			owner := strings.TrimSpace(proxy.MachineCode)
			if strings.TrimSpace(machineCode) != "" && owner == strings.TrimSpace(machineCode) {
				refs = append(refs, SmartDNSProxyRef{Name: proxy.Name, Enabled: proxy.Enabled})
			}
		}
		var mappings []SmartDNSClientRuntimeMapping
		yml, config, mappings, err = buildSmartDNSPerClientRuntimeConfigsWithIngress(yml, routing, refs, ingressContract.IPv4Address, ingressContract.IPv6Address)
		if err != nil { return fmt.Errorf("生成 per-client SmartDNS 启用配置失败: %w", err) }
		if len(mappings) != len(ingressContract.ClientCIDRs)*2 {
			return fmt.Errorf("per-client 代理映射与 ingress CIDR 数量不一致")
		}
		ingressContract.Mappings = smartDNSAgentIngressMappingsFromRuntime(mappings)
	}
	yml, err = applyAgentRuntimeDNS(yml, enabled, enabled)
	if err != nil { return fmt.Errorf("生成 SmartDNS 切换 DNS 配置失败: %w", err) }
	commandID, err := newAgentCommandID()
	if err != nil { return err }
	command := map[string]any{
		"id": commandID, "type": "set_smartdns_enabled", "enabled": enabled,
		"config": config, "mihomo_config": yml,
	}
	if ingressContract != nil {
		command["ingress_contract"] = ingressContract
	}
	payload, err := json.Marshal(command)
	if err != nil { return fmt.Errorf("生成 SmartDNS 启停命令失败: %w", err) }
	if err := a.store.QueueAuthorizedAgentCommand(machineCode, string(payload)); err != nil {
		if errors.Is(err, ErrAgentCommandPending) { return fmt.Errorf("该 Agent 已有待执行命令，请等待完成后重试") }
		return fmt.Errorf("保存 SmartDNS 启停命令失败: %w", err)
	}
	a.publishBrowserEvent(map[string]any{
		"type": "agent.command.queued", "machine_code": machineCode,
		"command_id": commandID, "command_type": "set_smartdns_enabled",
		"enabled": enabled, "at": time.Now().Unix(),
	})
	return nil
}

func (a *App) queueAgentSmartDNSConfig(machineCode, config string) error {
	machineCode = strings.TrimSpace(machineCode)
	if !regexp.MustCompile("^[A-Za-z0-9_-]{1,64}$").MatchString(machineCode) {
		return fmt.Errorf("机器码格式无效")
	}
	ingressContract, err := a.smartDNSIngressContractForMachine(machineCode)
	if err != nil {
		return err
	}
	if ingressContract != nil {
		return fmt.Errorf("per-client SmartDNS 配置必须通过主控生成的 Mihomo/SmartDNS 联合配置同步，不能单独排队")
	}
	if strings.TrimSpace(config) == "" || len(config) > 8<<10 {
		return fmt.Errorf("SmartDNS 配置不能为空且不能超过 8 KiB（Agent 安全限制）")
	}
	if err := a.requireAgentSmartDNSControlCapability(machineCode); err != nil {
		return err
	}

	commandID, err := newAgentCommandID()
	if err != nil {
		return err
	}
	command := map[string]string{"id": commandID, "type": "configure_smartdns", "config": config}
	payload, err := json.Marshal(command)
	if err != nil {
		return fmt.Errorf("生成 SmartDNS 配置命令失败")
	}
	if err := a.store.QueueAgentSmartDNSCommand(machineCode, string(payload)); err != nil {
		if errors.Is(err, ErrAgentCommandPending) {
			return fmt.Errorf("该 Agent 已有待执行命令，请等待完成后重试")
		}
		return fmt.Errorf("原子保存 SmartDNS 配置和命令失败: %w", err)
	}
	a.publishBrowserEvent(map[string]any{"type": "agent.command.queued", "machine_code": machineCode, "command_id": command["id"], "command_type": command["type"], "at": time.Now().Unix()})
	return nil
}

// writeAgentWSJSON applies a bounded write deadline to every server-to-Agent
// frame. Without this, a slow or half-open peer can stall command/config handling
// indefinitely and make the control channel appear unresponsive.
