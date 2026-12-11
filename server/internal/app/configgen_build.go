package app

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

func (a *App) BuildConfigForMachine(machineCode string) (string, error) {
	return a.buildConfigForMachineWithSmartDNSOverride(machineCode, nil)
}

// buildConfigForMachineWithSmartDNSOverride evaluates a requested node SmartDNS
// state without committing that desired state before the Agent acknowledges it.
func (a *App) buildConfigForMachineWithSmartDNSOverride(machineCode string, smartDNSEnabled *bool) (string, error) {
	return a.buildConfigForMachineWithSmartDNSOverrideAndPerClient(machineCode, smartDNSEnabled, false)
}

// The WebSocket publisher may request the pre-rendered Mihomo document only
// after it has a fresh ingress contract; all other callers remain fail-closed.
func (a *App) buildConfigForMachineWithSmartDNSOverrideAndPerClient(machineCode string, smartDNSEnabled *bool, allowPerClient bool) (string, error) {
	proxies, err := a.store.ListProxies()
	if err != nil {
		return "", err
	}
	secretKey := "mihomo_secret_controller"
	if machineCode != "" {
		secretKey = "agent_mihomo_secret_" + machineCode
	}
	secret, err := a.getOrCreateMihomoSecret(secretKey)
	if err != nil {
		return "", err
	}
	settings, err := a.store.GetSettings()
	if err != nil {
		return "", fmt.Errorf("读取 Mihomo 设置失败: %w", err)
	}
	if smartDNSEnabled != nil && strings.TrimSpace(machineCode) != "" {
		settings["smartdns_enabled_"+machineCode] = fmt.Sprint(*smartDNSEnabled)
	}
	mode := "rule"
	if strings.TrimSpace(machineCode) != "" {
		mode, err = a.store.GetMachineProxyMode(machineCode)
		if err != nil { return "", fmt.Errorf("读取机器代理模式失败: %w", err) }
	}
	controllerHost := controllerHostFromSettings(settings)
	yml, err := buildConfigFromProxiesWithMode(proxies, machineCode, secret, mode, controllerHost)
	if err != nil {
		return "", err
	}
	// An explicit negative capability report identifies the no-SmartDNS image.
	// Older Agents omit this field, so absence remains backward compatible.
	noSmartDNSAgent := false
	if strings.TrimSpace(machineCode) != "" {
		var status map[string]any
		if raw := strings.TrimSpace(settings["agent_status_"+machineCode]); raw != "" &&
			json.Unmarshal([]byte(raw), &status) == nil {
			if available, reported := status["smartdns_available"].(bool); reported && !available {
				noSmartDNSAgent = true
			}
		}
	}
	// Capability, desired state, and routing strategy are per Agent. An explicit node disable wins
	// over any stale global strategy or healthy heartbeat.
	nodeSmartDNSDisabled := strings.TrimSpace(machineCode) != "" &&
		strings.EqualFold(strings.TrimSpace(settings["smartdns_enabled_"+machineCode]), "false")
		if strings.TrimSpace(machineCode) == "" || nodeSmartDNSDisabled || noSmartDNSAgent {
			yml, err = removeGeneratedSmartDNSProcessRules(yml)
			if err != nil { return "", err }
		}
	routingKey := "smartdns_routing_config_" + strings.TrimSpace(machineCode)
	rawRouting, routingSettingExists := settings[routingKey]
	applySharedFallback := false
	var routing SmartDNSRoutingConfig
	if routingSettingExists && strings.TrimSpace(rawRouting) != "" {
		if err := json.Unmarshal([]byte(rawRouting), &routing); err != nil {
			return "", fmt.Errorf("SmartDNS 路由设置 JSON 无效: %w", err)
		}
		if strings.EqualFold(strings.TrimSpace(routing.Mode), SmartDNSProxyModePerClient) && !allowPerClient {
			return "", fmt.Errorf("按客户端独立出口尚未接入隔离 DNS 运行时或通过 Agent ingress 合同发布，拒绝生成普通配置")
		}
		applySharedFallback = strings.TrimSpace(machineCode) != "" && !nodeSmartDNSDisabled && !noSmartDNSAgent
	} else if strings.TrimSpace(machineCode) != "" &&
		strings.EqualFold(strings.TrimSpace(settings["smartdns_enabled_"+machineCode]), "true") && !noSmartDNSAgent {
		routing = SmartDNSRoutingConfig{Mode: SmartDNSProxyModeShared, Strategy: SmartDNSDefaultStrategy}
		applySharedFallback = true
	}
	if applySharedFallback {
		routing.Mode = strings.ToLower(strings.TrimSpace(routing.Mode))
		routing.Strategy = strings.ToLower(strings.TrimSpace(routing.Strategy))
		if routing.Mode == "" {
			routing = SmartDNSRoutingConfig{Mode: SmartDNSProxyModeShared, Strategy: SmartDNSDefaultStrategy}
		}
		if routing.Mode == SmartDNSProxyModePerClient && !allowPerClient {
			return "", fmt.Errorf("按客户端独立出口尚未接入隔离 DNS 运行时或通过 Agent ingress 合同发布，拒绝生成普通配置")
		}
		refs := make([]SmartDNSProxyRef, 0, len(proxies))
		for _, p := range proxies {
			machine := strings.TrimSpace(p.MachineCode)
			matches := machine == "__GLOBAL__" || (machineCode != "" && machine == machineCode)
			if matches { refs = append(refs, SmartDNSProxyRef{Name: p.Name, Enabled: p.Enabled}) }
		}
		hasEnabledProxy := false
		for _, ref := range refs { if ref.Enabled { hasEnabledProxy = true; break } }
		if routing.Mode == SmartDNSProxyModeShared {
			if !hasEnabledProxy {
				// No eligible outbound means SmartDNS must be rejected, never sent direct.
				yml, err = applySmartDNSSharedFallback(yml, SmartDNSRoutingPlan{
					Mode: SmartDNSProxyModeShared, Strategy: SmartDNSDefaultStrategy,
				})
			} else {
				plan, planErr := BuildSmartDNSRoutingPlan(routing, refs)
				if planErr != nil { return "", fmt.Errorf("SmartDNS 路由计划无效: %w", planErr) }
				yml, err = applySmartDNSSharedFallback(yml, plan)
			}
			if err != nil { return "", err }
		} else {
			if _, planErr := BuildSmartDNSRoutingPlan(routing, refs); planErr != nil {
				return "", fmt.Errorf("SmartDNS 路由计划无效: %w", planErr)
			}
		}
	}
	// Controller configs keep their separate listener; Agent configs expose no explicit proxy listener.
	if strings.TrimSpace(machineCode) != "" {
		yml, err = normalizeAgentProxyConfig(yml)
		if err != nil {
			return "", err
		}
		if noSmartDNSAgent || nodeSmartDNSDisabled {
			// An unavailable daemon or an explicit node-level disable must never
			// receive loopback DNS endpoints; switch to normal Mihomo upstreams.
			yml, err = routeAgentDNSFallbackIfSmartDNS(yml)
			if err != nil { return "", fmt.Errorf("清理不可用 SmartDNS Agent 的 DNS 配置失败: %w", err) }
		}
		// All Agent DNS endpoints must follow Mihomo's generated routing rules.
		// Do not inherit respect-rules=false from a controller/global template:
		// that would bypass the proxy policy for DoT/DoH/DoQ fallback resolvers.
		yml, err = setAgentDNSRespectRules(yml)
		if err != nil { return "", fmt.Errorf("设置 Agent DNS 规则路由失败: %w", err) }
	}
	// Validate the complete proxy graph only after all managed routing and
	// Agent-specific DNS transformations have been applied. Shared SmartDNS must
	// have one explicit non-DIRECT process route; per-client routing is validated
	// by its separate ingress/listener contract before publication.
	requireSmartDNSRoute := strings.TrimSpace(machineCode) != "" &&
		!nodeSmartDNSDisabled && !noSmartDNSAgent && applySharedFallback &&
		strings.EqualFold(strings.TrimSpace(routing.Mode), SmartDNSProxyModeShared)
	if err := validateMihomoProxyGraph(yml, requireSmartDNSRoute); err != nil {
		return "", fmt.Errorf("Mihomo 代理图安全校验失败: %w", err)
	}
	// SmartDNS is applied only to the runtime WebSocket payload. Never persist
	// the Agent-local 127.0.0.1:6053 resolver into the operator's source YAML.
	// TUN and DNS remain owned by each node's saved YAML configuration.
	return yml, nil
}

// getOrCreateMihomoSecret creates a cryptographically random API secret once per controller/Agent.
func (a *App) getOrCreateMihomoSecret(key string) (string, error) {
	settings, err := a.store.GetSettings()
	if err != nil {
		return "", fmt.Errorf("读取 Mihomo 密钥失败: %w", err)
	}
	if secret := strings.TrimSpace(settings[key]); secret != "" {
		return secret, nil
	}
	secret := strings.TrimSpace(a.cfg.MihomoSecret)
	if secret == "" {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return "", fmt.Errorf("生成 Mihomo 随机密钥失败: %w", err)
		}
		secret = hex.EncodeToString(buf)
	}
	created, err := a.store.CreateSettingIfAbsent(key, secret)
	if err != nil {
		return "", fmt.Errorf("保存 Mihomo 密钥失败: %w", err)
	}
	if created {
		return secret, nil
	}
	settings, err = a.store.GetSettings()
	if err != nil {
		return "", fmt.Errorf("回读 Mihomo 密钥失败: %w", err)
	}
	if secret = strings.TrimSpace(settings[key]); secret == "" {
		return "", fmt.Errorf("Mihomo 密钥保存后仍不存在")
	}
	return secret, nil
}

// syncAuthorizedNodeConfigs refreshes cached YAML for machines with dedicated tokens.
// It does not publish or reload the controller's own Mihomo configuration.
func (a *App) syncAuthorizedNodeConfigs() error {
	settings, err := a.store.GetSettings()
	if err != nil { return fmt.Errorf("读取机器授权失败: %w",err) }
	const prefix = "agent_machine_"
	reviewUpdates := make(map[string]string)
	for key, token := range settings {
		if !strings.HasPrefix(key,prefix) || strings.TrimSpace(token)=="" { continue }
		machineCode := strings.TrimSpace(strings.TrimPrefix(key,prefix))
		if machineCode=="" { continue }
		generated,err := a.BuildConfigForMachine(machineCode)
		if err!=nil { return fmt.Errorf("为机器 %s 生成配置失败: %w",machineCode,err) }
		existing,err := a.store.GetNodeConfig(machineCode)
		if err!=nil { return fmt.Errorf("读取机器 %s 的独立配置失败: %w",machineCode,err) }
		if existing!=nil && strings.TrimSpace(existing.YAML)!="" {
			var currentDoc,generatedDoc map[string]any
			if err:=yaml.Unmarshal([]byte(existing.YAML),&currentDoc);err!=nil{return fmt.Errorf("机器 %s 的独立 YAML 无效: %w",machineCode,err)}
			if len(currentDoc)==0{return fmt.Errorf("机器 %s 的独立 YAML 必须是非空映射",machineCode)}
			if err:=yaml.Unmarshal([]byte(generated),&generatedDoc);err!=nil{return fmt.Errorf("机器 %s 的生成 YAML 无效: %w",machineCode,err)}
			if value,ok:=generatedDoc["mode"];ok{currentDoc["mode"]=value}
			if value,ok:=generatedDoc["proxies"];ok{currentDoc["proxies"]=value}
			mergedGroups,mergeErr:=mergeManagedProxyGroupValues(currentDoc["proxy-groups"],generatedDoc["proxy-groups"])
			if mergeErr!=nil{return fmt.Errorf("合并机器 %s 的自定义代理分组失败: %w",machineCode,mergeErr)}
			if len(mergedGroups)>0{currentDoc["proxy-groups"]=mergedGroups}
			mergedRules,mergeErr:=mergeManagedRuleValues(currentDoc["rules"],generatedDoc["rules"])
			if mergeErr!=nil{return fmt.Errorf("合并机器 %s 的自定义规则失败: %w",machineCode,mergeErr)}
			// Keep cached-Agent sync consistent with the full custom-YAML merge path.
			// The generated inventory is authoritative after a proxy is deleted or
			// disabled; stale group members are pruned and stale rule targets fail closed.
			mergedGroups,mergedRules,mergeErr=pruneDanglingProxyReferences(currentDoc["proxies"],mergedGroups,mergedRules)
			if mergeErr!=nil{return fmt.Errorf("清理机器 %s 的失效代理引用失败: %w",machineCode,mergeErr)}
			if len(mergedGroups)>0{currentDoc["proxy-groups"]=mergedGroups}
			currentDoc["rules"]=mergedRules
			marshaled,marshalErr:=yaml.Marshal(currentDoc)
			if marshalErr!=nil{return fmt.Errorf("序列化机器 %s 的独立配置失败: %w",machineCode,marshalErr)}
			generated=string(marshaled)
		}
		generated,err=normalizeAgentProxyConfig(generated)
		if err!=nil{return fmt.Errorf("机器 %s 的透明代理配置校正失败: %w",machineCode,err)}
		generated,err=setAgentDNSRespectRules(generated)
		if err!=nil{return fmt.Errorf("机器 %s 的 DNS 规则路由校正失败: %w",machineCode,err)}
		if err:=validateMihomoProxyGraph(generated,false);err!=nil{return fmt.Errorf("机器 %s 的最终 Mihomo 代理图无效: %w",machineCode,err)}
		var doc map[string]any
		if err:=yaml.Unmarshal([]byte(generated),&doc);err!=nil{return fmt.Errorf("机器 %s 的 YAML 校验失败: %w",machineCode,err)}
		if len(doc)==0{return fmt.Errorf("机器 %s 的 YAML 内容为空",machineCode)}
		if existing==nil || strings.TrimSpace(existing.YAML)=="" {
			reviewUpdates[machineCode]="尚无管理员批准的 Agent YAML；请复核初始策略并显式保存后再 Apply"
		} else if strings.TrimSpace(generated)!=strings.TrimSpace(existing.YAML) {
			reviewUpdates[machineCode]="代理授权或路由输入已变化；请复核并显式保存该 Agent 的完整 YAML 后再 Apply"
		} else { reviewUpdates[machineCode]="" }
	}
	// Persist all review markers in one transaction. A partial batch could leave
	// some stale Agent policies unmarked after a binding change.
	reviewSettings := make(map[string]string,len(reviewUpdates))
	for machineCode,reason:=range reviewUpdates {
		reviewSettings[agentPolicyReviewSettingPrefix+machineCode]=reason
	}
	if len(reviewSettings)>0 {
		if err:=a.store.UpdateSettings(reviewSettings);err!=nil{return fmt.Errorf("原子更新 Agent 策略复核状态失败: %w",err)}
	}
	return nil
}

