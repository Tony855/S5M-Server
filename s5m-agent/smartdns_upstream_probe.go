package main

import (
	"bytes"
	"errors"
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
	smartDNSUpstreamProbeURL       = "https://www.gstatic.com/generate_204"
	smartDNSIPv6UpstreamProbeURL   = "https://ipv6.google.com/generate_204"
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
	return probeSmartDNSUpstreamRouteWithStableConfig(
		func() ([]byte, error) { return os.ReadFile(mihomoConfigPath()) },
		func(data []byte) error {
			if err := validateSmartDNSUpstreamRouteForServiceStart(data); err != nil {
				return err
			}
			return probeSmartDNSUpstreamRoute(data, nil)
		},
	)
}

// probeSmartDNSUpstreamRouteWithStableConfig prevents a route result obtained
// against one config generation from authorizing startup after a concurrent
// Mihomo config transaction has replaced that generation. If the file changes
// while the controller probe is in flight, discard that result and probe the
// newly committed snapshot. Repeated changes remain fail-closed and are
// retried by the supervised service loop.
func probeSmartDNSUpstreamRouteWithStableConfig(
	readConfig func() ([]byte, error),
	probe func([]byte) error,
) error {
	if readConfig == nil || probe == nil {
		return fmt.Errorf("%w: SmartDNS 出口探测缺少配置读取或探测操作", errSmartDNSUpstreamRouteNotReady)
	}
	const maxSnapshotAttempts = 3
	for attempt := 0; attempt < maxSnapshotAttempts; attempt++ {
		before, err := readConfig()
		if err != nil {
			return fmt.Errorf("读取 Mihomo 配置失败: %w", err)
		}
		probeErr := probe(before)
		after, err := readConfig()
		if err != nil {
			return fmt.Errorf("探测后重新读取 Mihomo 配置失败: %w", err)
		}
		if !bytes.Equal(before, after) {
			continue
		}
		return probeErr
	}
	return fmt.Errorf("%w: Mihomo 配置在出口探测期间持续变化，等待配置提交后重试", errSmartDNSUpstreamRouteNotReady)
}

// probeSmartDNSUpstreamRoute verifies the currently selected SmartDNS proxy
// through Mihomo's loopback controller API. A syntactically valid proxy group
// is not enough: the selected node must pass an egress probe before SmartDNS
// starts. The default probe uses a minimal HTTP 204 endpoint; Mihomo's bootstrap
// resolvers remain independent of SmartDNS so this check cannot create a DNS loop.
func probeSmartDNSUpstreamRoute(data []byte, client *http.Client) error {
	var config smartDNSMihomoProxyConfig
	if err := yaml.Unmarshal(data, &config); err != nil {
		return fmt.Errorf("%w: check=smartdns-proxy-egress target=Mihomo config protocol=YAML parse: %w", errSmartDNSUpstreamRouteNotReady, err)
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
		return fmt.Errorf("%w: target=%s protocol=HTTP controller address must include a loopback port: %w", errSmartDNSUpstreamRouteNotReady, controllerURL.Host, err)
	}
	host = strings.Trim(host, "[]")
	if host != "localhost" {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("%w: Mihomo external-controller 必须只绑定 loopback", errSmartDNSUpstreamRouteNotReady)
		}
	}

	// Explicit family-specific TCP/443 routes take precedence over the shared
	// SmartDNS fallback for DoH. Probe each selected node independently and
	// allow startup when either family has a working egress; a single-family
	// outage must not make the healthy family's resolver unavailable.
	familyRoutes := []struct{ family, target, probeURL string }{}
	seenFamilies := make(map[string]bool, 2)
	familyRoutesConfigured := false
	for _, rule := range config.Rules {
		family, target, ok := parseSmartDNSFamilyDoHRoute(rule)
		if !ok {
			if isSmartDNSFamilyDoHRouteCandidate(rule) {
				return fmt.Errorf("%w: SmartDNS DoH 地址族路由规则格式无效", errSmartDNSUpstreamRouteNotReady)
			}
			continue
		}
		familyRoutesConfigured = true
		if seenFamilies[family] {
			return fmt.Errorf("%w: SmartDNS %s DoH 地址族存在重复出口规则", errSmartDNSUpstreamRouteNotReady, family)
		}
		seenFamilies[family] = true
		// REJECT is the intentional fail-closed route for an unconfigured
		// or unavailable family. It must not be probed as a proxy and must
		// never fall through to the shared SmartDNS process group.
		if strings.EqualFold(target, "REJECT") {
			continue
		}
		if !proxyNames[target] {
			return fmt.Errorf("%w: SmartDNS %s DoH 出口节点 %q 不存在", errSmartDNSUpstreamRouteNotReady, family, target)
		}
		probeURL := smartDNSUpstreamProbeURL
		if family == "ipv6" {
			probeURL = smartDNSIPv6UpstreamProbeURL
		}
		familyRoutes = append(familyRoutes, struct{ family, target, probeURL string }{family, target, probeURL})
	}
	if familyRoutesConfigured {
		if !seenFamilies["ipv4"] || !seenFamilies["ipv6"] {
			return fmt.Errorf("%w: SmartDNS 必须同时具有 IPv4 与 IPv6 DoH 地址族规则", errSmartDNSUpstreamRouteNotReady)
		}
		if len(familyRoutes) == 0 {
			return fmt.Errorf("%w: IPv4 与 IPv6 DoH 均未配置可用代理出口", errSmartDNSUpstreamRouteNotReady)
		}
		healthy := 0
		var probeErrors []error
		for _, route := range familyRoutes {
			query := url.Values{}
			query.Set("url", route.probeURL)
			query.Set("timeout", strconv.Itoa(int(smartDNSUpstreamProbeTimeout/time.Millisecond)))
			query.Set("expected", "204")
			delayURL := strings.TrimRight(controllerURL.String(), "/") +
				"/proxies/" + url.PathEscape(route.target) + "/delay?" + query.Encode()
			targetLabel := fmt.Sprintf("target=%s proxy=%q family=%s probe_url=%s", controllerURL.Host, route.target, route.family, route.probeURL)
			request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, delayURL, nil)
			if err != nil {
				probeErrors = append(probeErrors, fmt.Errorf("%s protocol=HTTP create request: %w", targetLabel, err))
				continue
			}
			if config.Secret != "" {
				request.Header.Set("Authorization", "Bearer "+config.Secret)
			}
			response, err := clientOrDefault(client, smartDNSUpstreamProbeTimeout+2*time.Second).Do(request)
			if err != nil {
				probeErrors = append(probeErrors, fmt.Errorf("%s protocol=HTTP request: %w", targetLabel, err))
				continue
			}
			body, readErr := io.ReadAll(io.LimitReader(response.Body, 16<<10))
			_ = response.Body.Close()
			if readErr != nil {
				probeErrors = append(probeErrors, fmt.Errorf("%s protocol=HTTP read response: %w", targetLabel, readErr))
				continue
			}
			if response.StatusCode != http.StatusOK {
				probeErrors = append(probeErrors, fmt.Errorf("%s protocol=HTTP status=%d", targetLabel, response.StatusCode))
				continue
			}
			var result struct { Delay int `json:"delay"` }
			if err := json.Unmarshal(body, &result); err != nil {
				probeErrors = append(probeErrors, fmt.Errorf("%s protocol=HTTP decode delay response: %w", targetLabel, err))
				continue
			}
			if result.Delay <= 0 {
				probeErrors = append(probeErrors, fmt.Errorf("%s protocol=HTTPS probe returned non-positive delay=%d", targetLabel, result.Delay))
				continue
			}
			healthy++
		}
		if healthy > 0 {
			return nil
		}
		return fmt.Errorf("%w: IPv4/IPv6 SmartDNS DoH 专用出口均不可用: %w", errSmartDNSUpstreamRouteNotReady, errors.Join(probeErrors...))
	}

	probeURL := smartDNSUpstreamProbeURL
	probeTimeout := smartDNSUpstreamProbeTimeout
	// Use the standard connectivity-check endpoint and the Mihomo resolver chain;
	// keep bootstrap resolvers independent from the SmartDNS listener.
	expectedStatus := "204"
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
			return fmt.Errorf("%w: target=%s protocol=HTTP method=GET path=/proxies/%s create request: %w", errSmartDNSUpstreamRouteNotReady, controllerURL.Host, target, err)
		}
		if config.Secret != "" {
			request.Header.Set("Authorization", "Bearer "+config.Secret)
		}
		response, err := client.Do(request)
		if err != nil {
			return fmt.Errorf("%w: target=%s protocol=HTTP method=GET path=/proxies/%s: %w", errSmartDNSUpstreamRouteNotReady, controllerURL.Host, target, err)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 16<<10))
		_ = response.Body.Close()
		if readErr != nil {
			return fmt.Errorf("%w: target=%s protocol=HTTP method=GET path=/proxies/%s read response: %w", errSmartDNSUpstreamRouteNotReady, controllerURL.Host, target, readErr)
		}
		if response.StatusCode != http.StatusOK {
			return fmt.Errorf("%w: target=%s protocol=HTTP method=GET path=/proxies/%s returned HTTP %d", errSmartDNSUpstreamRouteNotReady, controllerURL.Host, target, response.StatusCode)
		}
		var state struct {
			Now string   `json:"now"`
			All []string `json:"all"`
		}
		if err := json.Unmarshal(body, &state); err != nil {
			return fmt.Errorf("%w: target=%s protocol=HTTP method=GET path=/proxies/%s decode response: %w", errSmartDNSUpstreamRouteNotReady, controllerURL.Host, target, err)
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
		return fmt.Errorf("%w: target=%s proxy=%q protocol=HTTP create delay request for %s: %w", errSmartDNSUpstreamRouteNotReady, controllerURL.Host, selectedProxy, probeURL, err)
	}
	if config.Secret != "" {
		request.Header.Set("Authorization", "Bearer "+config.Secret)
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("%w: target=%s proxy=%q protocol=HTTP probe_url=%s: %w", errSmartDNSUpstreamRouteNotReady, controllerURL.Host, selectedProxy, probeURL, err)
	}
	body, readErr := io.ReadAll(io.LimitReader(response.Body, 16<<10))
	_ = response.Body.Close()
	if readErr != nil {
		return fmt.Errorf("%w: target=%s proxy=%q protocol=HTTP probe_url=%s read response: %w", errSmartDNSUpstreamRouteNotReady, controllerURL.Host, selectedProxy, probeURL, readErr)
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: target=%s proxy=%q protocol=HTTP probe_url=%s returned HTTP %d", errSmartDNSUpstreamRouteNotReady, controllerURL.Host, selectedProxy, probeURL, response.StatusCode)
	}
	var result struct {
		Delay int `json:"delay"`
	}
	if err := json.Unmarshal(body, &result); err != nil || result.Delay <= 0 {
		return fmt.Errorf("%w: 代理节点 %q 没有可用的 HTTPS 出口响应", errSmartDNSUpstreamRouteNotReady, selectedProxy)
	}
	return nil
}


// isSmartDNSFamilyDoHRouteCandidate identifies rules that attempt to override
// the SmartDNS TCP/443 family routes. A malformed override must fail closed;
// silently skipping it would make startup probe the shared fallback instead
// of the route Mihomo will actually evaluate.
func isSmartDNSFamilyDoHRouteCandidate(rule string) bool {
	upper := strings.ToUpper(strings.TrimSpace(rule))
	return strings.HasPrefix(upper, "AND,") &&
		strings.Contains(upper, "PROCESS-NAME,SMARTDNS") &&
		strings.Contains(upper, "NETWORK,TCP") &&
		strings.Contains(upper, "DST-PORT,443")
}

// parseSmartDNSFamilyDoHRoute recognizes only the exact, narrowly scoped rules
// generated by the validated SmartDNS routing plan.
func parseSmartDNSFamilyDoHRoute(rule string) (family, target string, ok bool) {
	for _, item := range []struct{ family, prefix string }{
		{"ipv4", "AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/0)),"},
		{"ipv6", "AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0)),"},
	} {
		if strings.HasPrefix(strings.TrimSpace(rule), item.prefix) {
			target = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(rule), item.prefix))
			return item.family, target, target != "" && !strings.Contains(target, ",")
		}
	}
	return "", "", false
}

func clientOrDefault(client *http.Client, timeout time.Duration) *http.Client {
	if client != nil { return client }
	return &http.Client{Timeout: timeout, Transport: &http.Transport{Proxy: nil}}
}
