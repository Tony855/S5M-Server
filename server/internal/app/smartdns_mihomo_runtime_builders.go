package app

import "fmt"

func buildSmartDNSPerClientRuntimeConfigs(document string, cfg SmartDNSRoutingConfig, proxies []SmartDNSProxyRef) (string, string, []SmartDNSClientRuntimeMapping, error) {
	return buildSmartDNSPerClientRuntimeConfigsInternal(document, cfg, proxies, "", "", false)
}

func buildSmartDNSPerClientRuntimeConfigsWithIngress(document string, cfg SmartDNSRoutingConfig, proxies []SmartDNSProxyRef, ingressIPv4, ingressIPv6 string) (string, string, []SmartDNSClientRuntimeMapping, error) {
	return buildSmartDNSPerClientRuntimeConfigsInternal(document, cfg, proxies, ingressIPv4, ingressIPv6, true)
}

func buildSmartDNSPerClientRuntimeConfigsInternal(document string, cfg SmartDNSRoutingConfig, proxies []SmartDNSProxyRef, ingressIPv4, ingressIPv6 string, requireIngress bool) (string, string, []SmartDNSClientRuntimeMapping, error) {
	plan, err := BuildSmartDNSRoutingPlan(cfg, proxies)
	if err != nil {
		return "", "", nil, fmt.Errorf("SmartDNS per-client 路由计划无效: %w", err)
	}
	if plan.Mode != SmartDNSProxyModePerClient {
		return "", "", nil, fmt.Errorf("SmartDNS per-client 运行时构建要求 per_client 模式")
	}
	mihomoYAML, mappings, err := applySmartDNSPerClientListenersWithMappings(document, plan)
	if err != nil {
		return "", "", nil, fmt.Errorf("生成 Mihomo per-client Listener 失败: %w", err)
	}
	var smartDNSYAML string
	if requireIngress {
		smartDNSYAML, err = buildSmartDNSPerClientConfigWithIngress(mappings, ingressIPv4, ingressIPv6)
	} else {
		smartDNSYAML, err = buildSmartDNSPerClientConfig(mappings)
	}
	if err != nil {
		return "", "", nil, fmt.Errorf("生成 SmartDNS per-client 上游配置失败: %w", err)
	}
	return mihomoYAML, smartDNSYAML, mappings, nil
}
