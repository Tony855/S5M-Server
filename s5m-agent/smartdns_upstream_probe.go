package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	smartDNSUpstreamProbeURL     = "http://1.1.1.1/cdn-cgi/trace"
	smartDNSUpstreamProbeTimeout = 5 * time.Second
)

type smartDNSMihomoProxyConfig struct {
	ExternalController string   `yaml:"external-controller"`
	Secret             string   `yaml:"secret"`
	Proxies            []struct {
		Name string `yaml:"name"`
	} `yaml:"proxies"`
	ProxyGroups []struct {
		Name           string      `yaml:"name"`
		Proxies        []string    `yaml:"proxies"`
		URL            string      `yaml:"url"`
		Timeout        int         `yaml:"timeout"`
		ExpectedStatus interface{} `yaml:"expected-status"`
	} `yaml:"proxy-groups"`
	Rules []string `yaml:"rules"`
}

func probeSmartDNSUpstreamRouteBeforeServiceStart() error {
	data, err := os.ReadFile(mihomoConfigPath())
	if err != nil {
		return fmt.Errorf("读取 Mihomo 配置失败: %w", err)
	}
	if err := validateSmartDNSUpstreamRouteForServiceStart(data); err != nil {
		return err
	}
	return probeSmartDNSUpstreamRoute(data, nil)
}

// probeSmartDNSUpstreamRoute verifies the currently selected SmartDNS proxy
// through Mihomo's loopback controller API. A syntactically valid proxy group
// is not enough: the selected node must pass an egress probe before SmartDNS
// starts. The default probe uses a literal IP so it cannot depend on Mihomo DNS
// forwarding to the not-yet-started SmartDNS; groups may override URL/status.
func probeSmartDNSUpstreamRoute(data []byte, client *http.Client) error {
	var config smartDNSMihomoProxyConfig
	if err := yaml.Unmarshal(data, &config); err != nil {
		return fmt.Errorf("%w: 解析 Mihomo 代理探测配置失败: %v", errSmartDNSUpstreamRouteNotReady, err)
	}

	proxyNames := make(map[string]bool, len(config.Proxies))
	for _, proxy := range config.Proxies {
		if name := strings.TrimSpace(proxy.Name); name != "" {
			proxyNames[name] = true
		}
	}

	target := ""
	for _, rule := range config.Rules {
		parts := strings.Split(rule, ",")
		if len(parts) >= 3 &&
			strings.EqualFold(strings.TrimSpace(parts[0]), "PROCESS-NAME") &&
			strings.EqualFold(strings.TrimSpace(parts[1]), "smartdns") {
			target = strings.TrimSpace(parts[2])
			break
		}
	}
	if target == "" {
		for i := len(config.Rules) - 1; i >= 0; i-- {
			parts := strings.Split(config.Rules[i], ",")
			if len(parts) >= 2 && strings.EqualFold(strings.TrimSpace(parts[0]), "MATCH") {
				target = strings.TrimSpace(parts[1])
				break
			}
		}
	}
	if target == "" || strings.EqualFold(target, "DIRECT") || strings.EqualFold(target, "REJECT") {
		return fmt.Errorf("%w: 没有可探测的 SmartDNS 代理出口目标", errSmartDNSUpstreamRouteNotReady)
	}

	controller := strings.TrimSpace(config.ExternalController)
	if controller == "" {
		return fmt.Errorf("%w: Mihomo external-controller 未配置", errSmartDNSUpstreamRouteNotReady)
	}
	if !strings.Contains(controller, "://") {
		controller = "http://" + controller
	}
	controllerURL, err := url.Parse(controller)
	if err != nil || controllerURL.Scheme != "http" || controllerURL.Host == "" {
		return fmt.Errorf("%w: Mihomo external-controller 地址无效", errSmartDNSUpstreamRouteNotReady)
	}
	host, _, err := net.SplitHostPort(controllerURL.Host)
	if err != nil {
		return fmt.Errorf("%w: Mihomo external-controller 必须指定 loopback 端口: %v", errSmartDNSUpstreamRouteNotReady, err)
	}
	host = strings.Trim(host, "[]")
	if host != "localhost" {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("%w: Mihomo external-controller 必须只绑定 loopback", errSmartDNSUpstreamRouteNotReady)
		}
	}

	probeURL := smartDNSUpstreamProbeURL
	probeTimeout := smartDNSUpstreamProbeTimeout
	// Use a literal-IP HTTP endpoint so the startup gate never depends on
	// Mihomo DNS -> SmartDNS, which is intentionally still stopped here.
	expectedStatus := "301"
	selectedProxy := target
	isGroup := false
	for _, group := range config.ProxyGroups {
		if group.Name != target {
			continue
		}
		isGroup = true
		if strings.TrimSpace(group.URL) != "" {
			probeURL = strings.TrimSpace(group.URL)
		}
		if group.Timeout > 0 && group.Timeout <= 10000 {
			probeTimeout = time.Duration(group.Timeout) * time.Millisecond
		}
		if group.ExpectedStatus != nil {
			if value := strings.TrimSpace(fmt.Sprint(group.ExpectedStatus)); value != "" {
				expectedStatus = value
			}
		}
		break
	}
	if !isGroup && !proxyNames[target] {
		return fmt.Errorf("%w: SmartDNS 代理目标 %q 不是有效节点或代理组", errSmartDNSUpstreamRouteNotReady, target)
	}

	if client == nil {
		client = &http.Client{
			Timeout: probeTimeout + 2*time.Second,
			Transport: &http.Transport{
				Proxy: nil,
			},
		}
	}

	if isGroup {
		groupStateURL := strings.TrimRight(controllerURL.String(), "/") + "/proxies/" + url.PathEscape(target)
		request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, groupStateURL, nil)
		if err != nil {
			return fmt.Errorf("%w: 创建 Mihomo 代理组状态请求失败: %v", errSmartDNSUpstreamRouteNotReady, err)
		}
		if config.Secret != "" {
			request.Header.Set("Authorization", "Bearer "+config.Secret)
		}
		response, err := client.Do(request)
		if err != nil {
			return fmt.Errorf("%w: 读取 Mihomo 代理组状态失败: %v", errSmartDNSUpstreamRouteNotReady, err)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 16<<10))
		_ = response.Body.Close()
		if readErr != nil {
			return fmt.Errorf("%w: 读取 Mihomo 代理组响应失败: %v", errSmartDNSUpstreamRouteNotReady, readErr)
		}
		if response.StatusCode != http.StatusOK {
			return fmt.Errorf("%w: Mihomo 代理组状态返回 HTTP %d", errSmartDNSUpstreamRouteNotReady, response.StatusCode)
		}
		var state struct {
			Now string   `json:"now"`
			All []string `json:"all"`
		}
		if err := json.Unmarshal(body, &state); err != nil {
			return fmt.Errorf("%w: 解析 Mihomo 代理组状态失败: %v", errSmartDNSUpstreamRouteNotReady, err)
		}
		selectedProxy = strings.TrimSpace(state.Now)
		selectedFound := false
		for _, name := range state.All {
			if strings.TrimSpace(name) == selectedProxy {
				selectedFound = true
				break
			}
		}
		if selectedProxy == "" || !selectedFound {
			return fmt.Errorf("%w: 代理组 %q 当前没有可用的组内节点", errSmartDNSUpstreamRouteNotReady, target)
		}
	}

	delayQuery := url.Values{}
	delayQuery.Set("url", probeURL)
	delayQuery.Set("timeout", strconv.Itoa(int(probeTimeout/time.Millisecond)))
	if expectedStatus != "" {
		delayQuery.Set("expected", expectedStatus)
	}
	delayURL := strings.TrimRight(controllerURL.String(), "/") +
		"/proxies/" + url.PathEscape(selectedProxy) + "/delay?" + delayQuery.Encode()
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, delayURL, nil)
	if err != nil {
		return fmt.Errorf("%w: 创建代理出口探测请求失败: %v", errSmartDNSUpstreamRouteNotReady, err)
	}
	if config.Secret != "" {
		request.Header.Set("Authorization", "Bearer "+config.Secret)
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("%w: 代理节点 %q 出口探测失败: %v", errSmartDNSUpstreamRouteNotReady, selectedProxy, err)
	}
	body, readErr := io.ReadAll(io.LimitReader(response.Body, 16<<10))
	_ = response.Body.Close()
	if readErr != nil {
		return fmt.Errorf("%w: 读取代理出口探测结果失败: %v", errSmartDNSUpstreamRouteNotReady, readErr)
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: 代理节点 %q 健康探测返回 HTTP %d", errSmartDNSUpstreamRouteNotReady, selectedProxy, response.StatusCode)
	}
	var result struct {
		Delay int `json:"delay"`
	}
	if err := json.Unmarshal(body, &result); err != nil || result.Delay <= 0 {
		return fmt.Errorf("%w: 代理节点 %q 没有可用的 HTTPS 出口响应", errSmartDNSUpstreamRouteNotReady, selectedProxy)
	}
	return nil
}
