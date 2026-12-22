package app

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

func (a *App) BuildConfigForMachine(machineCode string) (string, error) {
	return a.buildMihomoOnlyConfigForMachine(machineCode)
}

// Compatibility wrappers for callers compiled against the previous builder
// signatures. SmartDNS state and per-client resolver modes no longer affect
// the generated Mihomo document.
func (a *App) buildConfigForMachineWithSmartDNSOverride(machineCode string, _ *bool) (string, error) {
	return a.buildMihomoOnlyConfigForMachine(machineCode)
}

func (a *App) buildConfigForMachineWithSmartDNSOverrideAndPerClient(machineCode string, _ *bool, _ bool) (string, error) {
	return a.buildMihomoOnlyConfigForMachine(machineCode)
}

func (a *App) buildMihomoOnlyConfigForMachine(machineCode string) (string, error) {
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
	mode := "rule"
	if strings.TrimSpace(machineCode) != "" {
		mode, err = a.store.GetMachineProxyMode(machineCode)
		if err != nil {
			return "", fmt.Errorf("读取机器代理模式失败: %w", err)
		}
	}
	yml, err := buildConfigFromProxiesWithMode(proxies, machineCode, secret, mode, controllerHostFromSettings(settings))
	if err != nil {
		return "", err
	}
	// Drop generated SmartDNS-only process/bootstrap routing regardless of
	// stale capability telemetry or old desired-state settings.
	yml, err = removeGeneratedSmartDNSProcessRules(yml)
	if err != nil {
		return "", fmt.Errorf("清理旧 DNS 进程路由失败: %w", err)
	}
	if strings.TrimSpace(machineCode) != "" {
		yml, err = normalizeAgentProxyConfig(yml)
		if err != nil {
			return "", err
		}
		yml, err = applyAgentRuntimeDNS(yml, false)
		if err != nil {
			return "", fmt.Errorf("生成 Mihomo 原生 DNS 配置失败: %w", err)
		}
	}
	if err := validateMihomoProxyGraph(yml, false); err != nil {
		return "", fmt.Errorf("Mihomo 代理图安全校验失败: %w", err)
	}
	return yml, nil
}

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
