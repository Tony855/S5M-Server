package app

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

type SmartDNSAgentIngressMapping struct {
	ClientCIDR string `json:"client_cidr"`
	Family string `json:"family"`
	GroupName string `json:"group_name"`
	ProxyName string `json:"proxy_name"`
	ListenerName string `json:"listener_name"`
	ListenerAddress string `json:"listener_address"`
	ListenerPort int `json:"listener_port"`
}

type SmartDNSAgentIngressContract struct {
	Version int `json:"version"`
	MappingVersion int `json:"mapping_version,omitempty"`
	Ready bool `json:"ready"`
	IPv4Address string `json:"ipv4_address,omitempty"`
	IPv6Address string `json:"ipv6_address,omitempty"`
	ClientCIDRs []string `json:"client_cidrs"`
	Mappings []SmartDNSAgentIngressMapping `json:"mappings"`
	Generation uint64 `json:"generation,omitempty"`
	MihomoSHA256 string `json:"mihomo_sha256,omitempty"`
	SmartDNSSHA256 string `json:"smartdns_sha256,omitempty"`
	MappingSHA256 string `json:"mapping_sha256,omitempty"`
}

func smartDNSAgentIngressMappingsFromRuntime(mappings []SmartDNSClientRuntimeMapping) []SmartDNSAgentIngressMapping {
	result := make([]SmartDNSAgentIngressMapping, 0, len(mappings))
	for _, mapping := range mappings {
		result = append(result, SmartDNSAgentIngressMapping{
			ClientCIDR: mapping.ClientCIDR, Family: mapping.Family, GroupName: mapping.GroupName,
			ProxyName: mapping.ProxyName, ListenerName: mapping.ListenerName, ListenerAddress: mapping.ListenerAddress,
			ListenerPort: mapping.ListenerPort,
		})
	}
	return result
}

func buildSmartDNSAgentIngressContract(settings map[string]string, machineCode string, routing SmartDNSRoutingConfig, now time.Time) (SmartDNSAgentIngressContract, error) {
	return buildSmartDNSAgentIngressContractWithReadiness(settings, machineCode, routing, now, true)
}

func buildSmartDNSAgentIngressProvisioningContract(settings map[string]string, machineCode string, routing SmartDNSRoutingConfig, now time.Time) (SmartDNSAgentIngressContract, error) {
	return buildSmartDNSAgentIngressContractWithReadiness(settings, machineCode, routing, now, false)
}

func buildSmartDNSAgentIngressContractWithReadiness(settings map[string]string, machineCode string, routing SmartDNSRoutingConfig, now time.Time, requireRuntimeListener bool) (SmartDNSAgentIngressContract, error) {
	var contract SmartDNSAgentIngressContract
	validate := validateSmartDNSIngressProvisioning
	if requireRuntimeListener { validate = validateSmartDNSIngressReadiness }
	if err := validate(settings, machineCode, routing, now); err != nil { return contract, err }
	var status map[string]any
	if err := json.Unmarshal([]byte(settings["agent_status_"+strings.TrimSpace(machineCode)]), &status); err != nil {
		return contract, fmt.Errorf("解析 Agent DNS ingress 状态失败: %w", err)
	}
	contract.Version = smartDNSIngressReadinessContractVersion
	if strings.EqualFold(strings.TrimSpace(routing.Mode), SmartDNSProxyModePerClient) {
		contract.MappingVersion = 2
	}
	contract.Ready = true
	hasIPv4, hasIPv6 := false, false
	for _, route := range routing.Clients {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(route.ClientCIDR))
		if err != nil { return SmartDNSAgentIngressContract{}, fmt.Errorf("DNS ingress 映射 CIDR 无效") }
		prefix = prefix.Masked()
		contract.ClientCIDRs = append(contract.ClientCIDRs, prefix.String())
		if prefix.Addr().Is4() { hasIPv4 = true } else { hasIPv6 = true }
	}
	if hasIPv4 {
		value, ok := status["dns_ingress_ipv4_address"].(string)
		if !ok || strings.TrimSpace(value) == "" { return SmartDNSAgentIngressContract{}, fmt.Errorf("Agent DNS ingress IPv4 地址缺失") }
		contract.IPv4Address = strings.TrimSpace(value)
	}
	if hasIPv6 {
		value, ok := status["dns_ingress_ipv6_address"].(string)
		if !ok || strings.TrimSpace(value) == "" { return SmartDNSAgentIngressContract{}, fmt.Errorf("Agent DNS ingress IPv6 地址缺失") }
		contract.IPv6Address = strings.TrimSpace(value)
	}
	return contract, nil
}

// smartDNSIngressContractForMachine returns a fully ready contract for publication.
func (a *App) smartDNSIngressContractForMachine(machineCode string) (*SmartDNSAgentIngressContract, error) {
	return a.smartDNSIngressContractForMachineMode(machineCode, true)
}

// smartDNSIngressProvisioningContractForMachine is used by explicit enable
// and config-sync recovery. It attests host routing/firewall readiness before
// Agent applies or repairs SmartDNS listeners; the Agent transaction must
// bind/probe 6055 before it commits.
func (a *App) smartDNSIngressProvisioningContractForMachine(machineCode string) (*SmartDNSAgentIngressContract, error) {
	return a.smartDNSIngressContractForMachineMode(machineCode, false)
}

func (a *App) smartDNSIngressContractForMachineMode(machineCode string, requireRuntimeListener bool) (*SmartDNSAgentIngressContract, error) {
	raw, err := a.store.GetSetting("smartdns_routing_config_" + strings.TrimSpace(machineCode))
	if err != nil && err != sql.ErrNoRows { return nil, fmt.Errorf("读取 SmartDNS 路由模式失败: %w", err) }
	if err == sql.ErrNoRows || strings.TrimSpace(raw) == "" { return nil, nil }
	var routing SmartDNSRoutingConfig
	if err := json.Unmarshal([]byte(raw), &routing); err != nil { return nil, fmt.Errorf("SmartDNS 路由设置 JSON 无效: %w", err) }
	if !strings.EqualFold(strings.TrimSpace(routing.Mode), SmartDNSProxyModePerClient) { return nil, nil }
	settings, err := a.store.GetSettings()
	if err != nil { return nil, fmt.Errorf("读取 Agent DNS ingress 就绪状态失败: %w", err) }
	var contract SmartDNSAgentIngressContract
	if requireRuntimeListener {
		contract, err = buildSmartDNSAgentIngressContract(settings, machineCode, routing, time.Now())
	} else {
		contract, err = buildSmartDNSAgentIngressProvisioningContract(settings, machineCode, routing, time.Now())
	}
	if err != nil { return nil, fmt.Errorf("Agent DNS ingress 尚未通过生产就绪校验，拒绝 per-client 操作: %w", err) }
	return &contract, nil
}

// requireSmartDNSIngressReady is retained for callers that only need the gate.
func (a *App) requireSmartDNSIngressReady(machineCode string) error {
	_, err := a.smartDNSIngressContractForMachine(machineCode)
	return err
}
