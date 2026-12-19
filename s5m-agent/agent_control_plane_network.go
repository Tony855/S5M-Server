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

func agentControlPlaneDNSAddress() string {
	// The control plane must resolve independently of Mihomo and SmartDNS.
	// Prefer the platform/container resolver by default; an operator may set
	// S5M_CONTROL_DNS to a dedicated resolver when the platform requires it.
	if address := strings.TrimSpace(os.Getenv("S5M_CONTROL_DNS")); address != "" {
		return address
	}
	// Backward compatibility for existing RouterOS deployments.
	return strings.TrimSpace(os.Getenv("S5M_ROUTEROS_CONTROL_DNS"))
}

func newConfiguredControlPlaneResolver(dnsAddress string) *net.Resolver {
	dnsAddress = strings.TrimSpace(dnsAddress)
	if dnsAddress == "" {
		return net.DefaultResolver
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
	return newConfiguredControlPlaneResolver(agentControlPlaneDNSAddress())
}

func newAgentControlPlaneDialer() *net.Dialer {
	return &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Resolver:  agentControlPlaneResolver(),
	}
}

// newAgentHTTPClient uses the independent platform/bootstrap resolver for
// HTTPS control-plane and release downloads. It never depends on Mihomo DNS.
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
