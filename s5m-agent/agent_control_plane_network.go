package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

const routerOSControlPlaneDNSDefault = "127.0.0.1:5353"

func routerOSControlPlaneDNSAddress() string {
	if address := strings.TrimSpace(os.Getenv("S5M_ROUTEROS_CONTROL_DNS")); address != "" {
		return address
	}
	return routerOSControlPlaneDNSDefault
}

// newRouterOSControlPlaneResolver sends Go DNS queries to Mihomo's local
// bootstrap listener. The listener uses the v2net.cc DoT policy configured
// before s6 starts the Agent, so controller resolution does not depend on the
// RouterOS container's inherited /etc/resolv.conf.
func newRouterOSControlPlaneResolver(dnsAddress string) *net.Resolver {
	if strings.TrimSpace(dnsAddress) == "" {
		dnsAddress = routerOSControlPlaneDNSDefault
	}
	return &net.Resolver{
		PreferGo:     true,
		StrictErrors: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			dialer := net.Dialer{Timeout: 3 * time.Second}
			return dialer.DialContext(ctx, network, dnsAddress)
		},
	}
}

func agentControlPlaneResolver() *net.Resolver {
	if isRouterOSRuntime() {
		return newRouterOSControlPlaneResolver(routerOSControlPlaneDNSAddress())
	}
	return net.DefaultResolver
}

func newAgentControlPlaneDialer() *net.Dialer {
	return &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Resolver:  agentControlPlaneResolver(),
	}
}

// newAgentHTTPClient applies the same RouterOS DNS path to HTTPS control-plane
// and release downloads while preserving normal system DNS on other platforms.
func newAgentHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:             http.ProxyFromEnvironment,
			DialContext:       newAgentControlPlaneDialer().DialContext,
			ForceAttemptHTTP2: true,
		},
	}
}

func newAgentWebSocketDialer() *websocket.Dialer {
	dialer := newAgentControlPlaneDialer()
	return &websocket.Dialer{
		HandshakeTimeout: 8 * time.Second,
		NetDialContext:   dialer.DialContext,
	}
}

func lookupAgentControlPlaneHostIPs(ctx context.Context, host string) ([]net.IP, error) {
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" {
		return nil, fmt.Errorf("主控域名无效")
	}
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return agentControlPlaneResolver().LookupIP(ctx, "ip", host)
}

func checkAgentControlPlaneDNS(host string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	ips, err := lookupAgentControlPlaneHostIPs(ctx, host)
	if err != nil {
		return fmt.Errorf("Agent 控制面 DNS 解析失败（%s）: %w", host, err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("Agent 控制面 DNS 未返回 A/AAAA 地址（%s）", host)
	}
	for _, ip := range ips {
		fmt.Println(ip.String())
	}
	return nil
}

func newAgentRegistrationHTTPClient() *http.Client {
	client := newAgentHTTPClient(10 * time.Second)
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return client
}

func normalizeCentralURLInput(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsAny(raw, "\r\n") {
		return "", fmt.Errorf("主控地址格式无效")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	return validateCentralURL(raw)
}

// validateCentralURL rejects malformed URLs and requires TLS by default.
// Plain HTTP is permitted only when an operator explicitly opts in for a trusted
// private network using S5M_ALLOW_INSECURE_HTTP=1. Registration sends the
// dedicated Agent credential in the request body, so transport encryption matters.
func validateCentralURL(raw string) (string, error) {
	centralURL := strings.TrimRight(strings.TrimSpace(raw), "/")
	parsedURL, err := url.Parse(centralURL)
	if err != nil || parsedURL.Host == "" || parsedURL.User != nil || parsedURL.RawQuery != "" || parsedURL.Fragment != "" ||
		strings.ContainsAny(centralURL, "\r\n") {
		return "", fmt.Errorf("主控地址格式无效")
	}
	switch strings.ToLower(parsedURL.Scheme) {
	case "https":
	case "http":
		if strings.TrimSpace(os.Getenv("S5M_ALLOW_INSECURE_HTTP")) != "1" {
			return "", fmt.Errorf("为保护 Agent 专属 Token，默认必须使用 HTTPS；仅可信内网可显式设置 S5M_ALLOW_INSECURE_HTTP=1")
		}
	default:
		return "", fmt.Errorf("主控地址必须使用 HTTPS")
	}
	return centralURL, nil
}
