package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"gopkg.in/yaml.v3"
)

func TestAgentControlPlaneResolverUsesConfiguredIndependentDNS(t *testing.T) {
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	t.Setenv("S5M_ROUTEROS", "0")
	t.Setenv("S5M_CONTROL_DNS", "")
	t.Setenv("S5M_ROUTEROS_CONTROL_DNS", listener.LocalAddr().String())
	resolver := agentControlPlaneResolver()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := resolver.Dial(ctx, "udp", "192.0.2.53:53")
	if err != nil {
		t.Fatalf("Agent resolver did not dial the configured independent DNS server: %v", err)
	}
	defer conn.Close()
	if got, want := conn.RemoteAddr().String(), listener.LocalAddr().String(); got != want {
		t.Fatalf("DNS destination = %q, want configured independent DNS server %q", got, want)
	}
}

func TestAgentControlPlaneDNSAddressPreservesExistingOverride(t *testing.T) {
	t.Setenv("S5M_CONTROL_DNS", "")
	t.Setenv("S5M_ROUTEROS_CONTROL_DNS", "127.0.0.1:15353")
	if got, want := agentControlPlaneDNSAddress(), "127.0.0.1:15353"; got != want {
		t.Fatalf("control-plane DNS address = %q, want legacy override %q", got, want)
	}
}

func TestAgentBindRequestsAreSerialized(t *testing.T) {
	var active atomic.Int32
	var maximum atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			unlock := lockAgentBind()
			defer unlock()
			current := active.Add(1)
			for {
				previous := maximum.Load()
				if current <= previous || maximum.CompareAndSwap(previous, current) {
					break
				}
			}
			time.Sleep(5 * time.Millisecond)
			active.Add(-1)
		}()
	}
	wg.Wait()
	if got := maximum.Load(); got != 1 {
		t.Fatalf("maximum concurrent bind operations = %d, want 1", got)
	}
}

func TestAgentWebSocketRejectsStaleBindingGeneration(t *testing.T) {
	previous := agentBindingGeneration.Load()
	agentBindingGeneration.Store(previous + 1)
	t.Cleanup(func() { agentBindingGeneration.Store(previous) })

	if setAgentActiveWebSocket(nil, previous) {
		t.Fatal("websocket with stale binding generation must not become active")
	}
}

func TestStaleAgentSessionCleanupDoesNotClearNewSession(t *testing.T) {
	previousGeneration := agentBindingGeneration.Load()
	previousConnected := agentConnected.Load()
	oldConn := &websocket.Conn{}
	newConn := &websocket.Conn{}
	agentBindingGeneration.Store(previousGeneration + 1)
	agentConnected.Store(false)
	agentActiveWSMu.Lock()
	agentActiveWSConn = oldConn
	agentActiveWSMu.Unlock()
	t.Cleanup(func() {
		agentActiveWSMu.Lock()
		agentActiveWSConn = nil
		agentActiveWSMu.Unlock()
		agentBindingGeneration.Store(previousGeneration)
		agentConnected.Store(previousConnected)
	})

	generation := agentBindingGeneration.Load()
	if !setAgentActiveWebSocket(newConn, generation) {
		t.Fatal("new session should become active")
	}
	if !markAgentWebSocketConnected(newConn, generation) {
		t.Fatal("new session should become connected")
	}
	clearAgentActiveWebSocket(oldConn)
	if !agentConnected.Load() {
		t.Fatal("stale session cleanup must not clear the new session connected state")
	}
	agentActiveWSMu.Lock()
	active := agentActiveWSConn
	agentActiveWSMu.Unlock()
	if active != newConn {
		t.Fatal("stale session cleanup must not replace the active websocket")
	}
	clearAgentActiveWebSocket(newConn)
	if agentConnected.Load() {
		t.Fatal("cleanup of the current session must clear connected state")
	}
}

func TestAgentConnectedRequiresCurrentActiveWebSocket(t *testing.T) {
	previousGeneration := agentBindingGeneration.Load()
	previousConnected := agentConnected.Load()
	agentBindingGeneration.Store(previousGeneration + 1)
	agentConnected.Store(false)
	t.Cleanup(func() {
		agentActiveWSMu.Lock()
		agentActiveWSConn = nil
		agentActiveWSMu.Unlock()
		agentBindingGeneration.Store(previousGeneration)
		agentConnected.Store(previousConnected)
	})

	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err == nil {
			defer conn.Close()
			_, _, _ = conn.ReadMessage()
		}
	}))
	defer server.Close()
	wsURL := "ws" + strings.TrimPrefix(server.URL, "http")
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial test websocket: %v", err)
	}
	defer conn.Close()

	generation := agentBindingGeneration.Load()
	if !setAgentActiveWebSocket(conn, generation) {
		t.Fatal("expected current websocket to become active")
	}
	if !markAgentWebSocketConnected(conn, generation) {
		t.Fatal("expected active websocket to mark agent connected")
	}
	if !agentConnected.Load() {
		t.Fatal("agentConnected must be true for the active session")
	}
	if markAgentWebSocketConnected(conn, generation-1) {
		t.Fatal("stale binding generation must not mark agent connected")
	}
	if !agentConnected.Load() {
		t.Fatal("rejected stale activation must not clear the current session state")
	}
	agentBindingGeneration.Add(1)
	closeAgentActiveWebSocketForRebind()
	if markAgentWebSocketConnected(conn, generation) {
		t.Fatal("rebound credentials must reject activation of the old socket")
	}
	if agentConnected.Load() {
		t.Fatal("rebind must immediately clear the old session connected state")
	}
}

func TestCloseAgentWebSocketForRebind(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	serverRead := make(chan error, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			serverRead <- err
			return
		}
		defer conn.Close()
		_, _, err = conn.ReadMessage()
		serverRead <- err
	}))
	defer server.Close()

	wsURL := "ws" + strings.TrimPrefix(server.URL, "http")
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial test websocket: %v", err)
	}
	generation := agentBindingGeneration.Load()
	if !setAgentActiveWebSocket(conn, generation) {
		t.Fatal("expected current binding generation to register websocket")
	}
	closeAgentActiveWebSocketForRebind()
	clearAgentActiveWebSocket(conn)

	select {
	case readErr := <-serverRead:
		closeErr, ok := readErr.(*websocket.CloseError)
		if !ok || closeErr.Code != websocket.CloseNormalClosure {
			t.Fatalf("server read error = %v, want normal websocket close", readErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("active websocket was not closed after rebind")
	}
}

func TestAgentRegistrationClientDoesNotFollowRedirectWithSecretBody(t *testing.T) {
	var redirectTargetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		redirectTargetHits.Add(1)
	}))
	defer target.Close()

	const secret = "one-time-registration-secret"
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read registration body: %v", err)
			return
		}
		if !strings.Contains(string(body), secret) {
			t.Errorf("origin did not receive expected registration secret")
		}
		w.Header().Set("Location", target.URL+"/capture")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer origin.Close()

	resp, err := newAgentRegistrationHTTPClient().Post(origin.URL, "application/json", strings.NewReader(`{"secret":"`+secret+`"}`))
	if err != nil {
		t.Fatalf("registration POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("registration status = %d, want %d", resp.StatusCode, http.StatusTemporaryRedirect)
	}
	if got := redirectTargetHits.Load(); got != 0 {
		t.Fatalf("registration secret was forwarded to redirect target %d times", got)
	}
}

func TestControllerWebSocketResponseErrorPreservesDetails(t *testing.T) {
	tests := []struct {
		name      string
		operation string
		message   string
		want      string
	}{
		{name: "config error", operation: "配置请求", message: "读取节点配置失败", want: "主控端配置请求失败: 读取节点配置失败"},
		{name: "command error", operation: "命令请求", message: "读取待执行命令失败", want: "主控端命令请求失败: 读取待执行命令失败"},
		{name: "empty message", operation: "配置请求", message: "  ", want: "主控端配置请求失败: 主控端未提供错误详情"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := controllerWebSocketResponseError(tt.operation, tt.message)
			if err == nil || err.Error() != tt.want {
				t.Fatalf("controllerWebSocketResponseError() = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestControllerConfigHashUsesExactPayloadBytes(t *testing.T) {
	payload := []byte("mixed-port: 7890\nsecret: test-secret\n\n")
	want := fmt.Sprintf("%x", sha256.Sum256(payload))
	if got := controllerConfigHash(payload); got != want {
		t.Fatalf("controllerConfigHash() = %q, want exact-byte hash %q", got, want)
	}
	trimmedHash := fmt.Sprintf("%x", sha256.Sum256([]byte(strings.TrimSpace(string(payload)))))
	if controllerConfigHash(payload) == trimmedHash {
		t.Fatal("trailing whitespace must remain part of the exact payload hash")
	}
}

func TestAtomicWriteFileReplacesFileWithSyncedPrivateFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "controller-config.yaml")
	if err := os.WriteFile(path, []byte("secret: old\n"), 0644); err != nil {
		t.Fatal(err)
	}
	want := []byte("secret: new\ntun:\n  enable: true\n")
	if err := atomicWriteFile(path, want, 0600); err != nil {
		t.Fatalf("atomicWriteFile() error = %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("file = %q, want %q", got, want)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("file mode = %o, want 600", info.Mode().Perm())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "controller-config.yaml" {
		t.Fatalf("unexpected temporary files after atomic write: %#v", entries)
	}
}

func TestControllerConfigNeedsApplyAfterInterruptedCommit(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MIHOMO_HOME", home)
	payload := []byte("mixed-port: 7890\nsecret: local-secret\n")
	if err := os.WriteFile(mihomoConfigPath(), payload, 0600); err != nil {
		t.Fatal(err)
	}
	if !controllerConfigNeedsApply(payload) {
		t.Fatal("missing controller hash must require reload even when runtime YAML matches")
	}
	if err := writeControllerConfig(payload); err != nil {
		t.Fatal(err)
	}
	if controllerConfigNeedsApply(payload) {
		t.Fatal("matching committed controller payload must not require reload")
	}
	changed := []byte("mixed-port: 7891\nsecret: local-secret\n")
	if !controllerConfigNeedsApply(changed) {
		t.Fatal("different controller payload must require reload")
	}
}

func TestPersistControllerConfigAfterReloadOnlyCommitsAfterSuccess(t *testing.T) {
	payload := []byte("mixed-port: 7890\nsecret: test-secret\n")
	persisted := false
	reloadErr := errors.New("simulated Mihomo reload failure")
	err := persistControllerConfigAfterReload(payload, func() error {
		return reloadErr
	}, func([]byte) error {
		persisted = true
		return nil
	})
	if !errors.Is(err, reloadErr) {
		t.Fatalf("error = %v, want reload error", err)
	}
	if persisted {
		t.Fatal("controller config hash must not be committed when reload fails")
	}

	err = persistControllerConfigAfterReload(payload, func() error {
		return nil
	}, func(got []byte) error {
		persisted = true
		if string(got) != string(payload) {
			t.Fatalf("persisted payload = %q, want exact bytes %q", got, payload)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("persistControllerConfigAfterReload() error = %v", err)
	}
	if !persisted {
		t.Fatal("controller config hash was not committed after successful reload")
	}
}

func TestCentralHostname(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"https://foodflow.v2net.cc", "foodflow.v2net.cc"},
		{"https://foodflow.v2net.cc:8443/path", "foodflow.v2net.cc"},
		{"https://[2001:db8::1]:8443", "2001:db8::1"},
		{"not a url", ""},
		{"", ""},
	}
	for _, tt := range tests {
		if got := centralHostname(tt.input); got != tt.want {
			t.Errorf("centralHostname(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestAddCentralRouteExclusionsWithIPLiteral(t *testing.T) {
	t.Setenv("MIHOMO_HOME", t.TempDir())
	cfg := map[string]interface{}{
		"tun": map[string]interface{}{
			"enable":                true,
			"route-exclude-address": []interface{}{"192.0.2.7/32"},
		},
	}
	changed, err := addCentralRouteExclusions(cfg, "https://198.51.100.10")
	if err != nil {
		t.Fatalf("addCentralRouteExclusions() error = %v", err)
	}
	if !changed {
		t.Fatal("expected a new controller IP exclusion")
	}
	tun := cfg["tun"].(map[string]interface{})
	got := tun["route-exclude-address"].([]interface{})
	want := []string{"192.0.2.7/32", "198.51.100.10/32"}
	if len(got) != len(want) {
		t.Fatalf("route exclusions = %#v, want %#v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("route exclusions = %#v, want %#v", got, want)
		}
	}
	changed, err = addCentralRouteExclusions(cfg, "https://198.51.100.10")
	if err != nil {
		t.Fatalf("idempotent addCentralRouteExclusions() error = %v", err)
	}
	if changed {
		t.Fatal("repeated controller IP should not create duplicate exclusion")
	}
}

func TestSetCentralRouteExclusionsRemovesStaleManagedCIDRs(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MIHOMO_HOME", dir)
	if err := writeManagedRouteCIDRs([]string{"198.51.100.10/32"}); err != nil {
		t.Fatalf("write managed route CIDRs: %v", err)
	}
	cfg := map[string]interface{}{
		"tun": map[string]interface{}{
			"enable": true,
			"route-exclude-address": []interface{}{
				"198.51.100.10/32",
				"192.0.2.7/32",
			},
		},
	}
	cidrs, changed, err := setCentralRouteExclusions(cfg, "https://203.0.113.20")
	if err != nil {
		t.Fatalf("setCentralRouteExclusions() error = %v", err)
	}
	if !changed {
		t.Fatal("expected stale managed CIDR to be replaced")
	}
	if len(cidrs) != 1 || cidrs[0] != "203.0.113.20/32" {
		t.Fatalf("managed CIDRs = %#v, want current controller IP", cidrs)
	}
	got := cfg["tun"].(map[string]interface{})["route-exclude-address"].([]interface{})
	want := []interface{}{"192.0.2.7/32", "203.0.113.20/32"}
	if len(got) != len(want) {
		t.Fatalf("route exclusions = %#v, want %#v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("route exclusions = %#v, want %#v", got, want)
		}
	}
}

func TestResolvedCentralRouteCIDRsRejectsInvalidURL(t *testing.T) {
	if _, err := resolvedCentralRouteCIDRs("not a url"); err == nil {
		t.Fatal("expected invalid controller URL to be rejected")
	}
}

func TestExpectedMihomoRules(t *testing.T) {
	config := []byte("rules:\n  - GEOIP,CN,DIRECT\n  - DOMAIN-SUFFIX,example.com,Proxy\n  - IP-CIDR,192.0.2.0/24,DIRECT,no-resolve\n  - MATCH,Proxy\n")
	got, err := expectedMihomoRules(config)
	if err != nil {
		t.Fatalf("expectedMihomoRules() error = %v", err)
	}
	want := []mihomoRuntimeRule{
		{Type: "GEOIP", Payload: "CN", Proxy: "DIRECT"},
		{Type: "DOMAIN-SUFFIX", Payload: "example.com", Proxy: "Proxy"},
		{Type: "IP-CIDR", Payload: "192.0.2.0/24", Proxy: "DIRECT"},
		{Type: "MATCH", Payload: "", Proxy: "Proxy"},
	}
	if len(got) != len(want) {
		t.Fatalf("rules = %#v, want %#v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("rule[%d] = %#v, want %#v", i, got[i], want[i])
		}
	}
	if _, err := expectedMihomoRules([]byte("rules: []\n")); err == nil {
		t.Fatal("expected empty rules to be rejected")
	}
	if _, err := expectedMihomoRules([]byte("rules:\n  - invalid\n")); err == nil {
		t.Fatal("expected malformed rule to be rejected")
	}
}

func TestNormalizeMihomoRuleType(t *testing.T) {
	cases := map[string]string{
		"DOMAIN-SUFFIX":  "domainsuffix",
		"DomainSuffix":   "domainsuffix",
		"IP-CIDR":        "ipcidr",
		"IpCidr":         "ipcidr",
		"DOMAIN_KEYWORD": "domainkeyword",
		"DomainKeyword":  "domainkeyword",
		" MATCH ":        "match",
	}
	for input, want := range cases {
		if got := normalizeMihomoRuleType(input); got != want {
			t.Errorf("normalizeMihomoRuleType(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestCompareMihomoRuntimeRulesAcceptsMihomoAPITypeNames(t *testing.T) {
	expected := []mihomoRuntimeRule{
		{Type: "DOMAIN-SUFFIX", Payload: "v2net.cc", Proxy: "DIRECT"},
		{Type: "IP-CIDR", Payload: "192.0.2.1/32", Proxy: "DIRECT"},
		{Type: "MATCH", Proxy: "Proxy"},
	}
	actual := []mihomoRuntimeRule{
		{Type: "DomainSuffix", Payload: "v2net.cc", Proxy: "DIRECT"},
		{Type: "IpCidr", Payload: "192.0.2.1/32", Proxy: "DIRECT"},
		{Type: "Match", Proxy: "Proxy"},
	}
	if err := compareMihomoRuntimeRules(expected, actual); err != nil {
		t.Fatalf("equivalent API rule names rejected: %v", err)
	}
}

func TestCompareMihomoRuntimeRules(t *testing.T) {
	baseRules := []mihomoRuntimeRule{
		{Type: "GEOIP", Payload: "CN", Proxy: "DIRECT"},
		{Type: "GEOIP", Payload: "US", Proxy: "Proxy"},
	}

	tests := []struct {
		name            string
		expected        []mihomoRuntimeRule
		actual          []mihomoRuntimeRule
		wantErrContains string
	}{
		{
			name:     "accepts case-insensitive GEOIP country codes and API rule types",
			expected: baseRules,
			actual: []mihomoRuntimeRule{
				{Type: "GeoIP", Payload: "cn", Proxy: "DIRECT"},
				{Type: "geoip", Payload: "us", Proxy: "Proxy"},
			},
		},
		{
			name: "rejects a different GEOIP country code",
			expected: []mihomoRuntimeRule{
				{Type: "GEOIP", Payload: "CN", Proxy: "DIRECT"},
			},
			actual: []mihomoRuntimeRule{
				{Type: "GeoIP", Payload: "US", Proxy: "DIRECT"},
			},
			wantErrContains: "不匹配",
		},
		{
			name: "keeps non-GEOIP payloads case-sensitive",
			expected: []mihomoRuntimeRule{
				{Type: "DOMAIN", Payload: "Example.COM", Proxy: "DIRECT"},
			},
			actual: []mihomoRuntimeRule{
				{Type: "Domain", Payload: "example.com", Proxy: "DIRECT"},
			},
			wantErrContains: "不匹配",
		},
		{
			name: "keeps proxy policy names case-sensitive",
			expected: []mihomoRuntimeRule{
				{Type: "GEOIP", Payload: "CN", Proxy: "Proxy"},
			},
			actual: []mihomoRuntimeRule{
				{Type: "GeoIP", Payload: "cn", Proxy: "proxy"},
			},
			wantErrContains: "不匹配",
		},
		{
			name:            "rejects rules in a different order",
			expected:        baseRules,
			actual:          []mihomoRuntimeRule{baseRules[1], baseRules[0]},
			wantErrContains: "不匹配",
		},
		{
			name:            "rejects a different rule count",
			expected:        baseRules,
			actual:          baseRules[:1],
			wantErrContains: "数量不匹配",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := compareMihomoRuntimeRules(tt.expected, tt.actual)
			if tt.wantErrContains == "" {
				if err != nil {
					t.Fatalf("compareMihomoRuntimeRules() error = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("compareMihomoRuntimeRules() error = nil, want error containing %q", tt.wantErrContains)
			}
			if !strings.Contains(err.Error(), tt.wantErrContains) {
				t.Fatalf("compareMihomoRuntimeRules() error = %q, want it to contain %q", err, tt.wantErrContains)
			}
		})
	}
}

func TestCompareMihomoRuntimeRulesAcceptsMihomoIPv6RuleTypeAlias(t *testing.T) {
	tests := []struct {
		name string
		want string
		got  string
		ok   bool
	}{
		{name: "loopback", want: "::1/128", got: "::1/128", ok: true},
		{name: "global IPv6", want: "2001:db8::/32", got: "2001:db8::/32", ok: true},
		{name: "different IPv6 address", want: "::1/128", got: "::2/128", ok: false},
		{name: "different prefix", want: "2001:db8::/32", got: "2001:db8::/48", ok: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := compareMihomoRuntimeRules(
				[]mihomoRuntimeRule{{Type: "IP-CIDR6", Payload: tt.want, Proxy: "DIRECT"}},
				[]mihomoRuntimeRule{{Type: "IPCIDR", Payload: tt.got, Proxy: "DIRECT"}},
			)
			if (err == nil) != tt.ok {
				t.Fatalf("IPv6 API alias comparison error = %v, want success=%v", err, tt.ok)
			}
		})
	}
}

func TestCompareMihomoRuntimeRulesIPv6AliasStillChecksPolicyAndOrder(t *testing.T) {
	want := []mihomoRuntimeRule{
		{Type: "IP-CIDR6", Payload: "::1/128", Proxy: "DIRECT"},
		{Type: "MATCH", Payload: "", Proxy: "Proxy"},
	}
	wrongPolicy := []mihomoRuntimeRule{
		{Type: "IPCIDR", Payload: "::1/128", Proxy: "REJECT"},
		want[1],
	}
	wrongOrder := []mihomoRuntimeRule{want[1], {Type: "IPCIDR", Payload: "::1/128", Proxy: "DIRECT"}}
	if err := compareMihomoRuntimeRules(want, wrongPolicy); err == nil {
		t.Fatal("IPv6 alias must not weaken target-policy comparison")
	}
	if err := compareMihomoRuntimeRules(want, wrongOrder); err == nil {
		t.Fatal("IPv6 alias must not weaken rule-order comparison")
	}
}

func TestCompareMihomoRuntimeRulesKeepsOtherPayloadsCaseSensitive(t *testing.T) {
	expected := []mihomoRuntimeRule{
		{Type: "DOMAIN", Payload: "Example.COM", Proxy: "DIRECT"},
	}
	actual := []mihomoRuntimeRule{
		{Type: "Domain", Payload: "example.com", Proxy: "DIRECT"},
	}
	if err := compareMihomoRuntimeRules(expected, actual); err == nil {
		t.Fatal("non-GEOIP payload case differences must remain detectable")
	}
}

func TestCompareMihomoRuntimeRulesRejectsDifferentGeoIPCountryCodes(t *testing.T) {
	expected := []mihomoRuntimeRule{{Type: "GEOIP", Payload: "CN", Proxy: "DIRECT"}}
	actual := []mihomoRuntimeRule{{Type: "GeoIP", Payload: "US", Proxy: "DIRECT"}}
	if err := compareMihomoRuntimeRules(expected, actual); err == nil {
		t.Fatal("different GEOIP country codes must not be treated as equivalent")
	}
}

func TestCompareMihomoRuntimeRulesKeepsProxyNamesCaseSensitive(t *testing.T) {
	expected := []mihomoRuntimeRule{{Type: "GEOIP", Payload: "CN", Proxy: "Proxy"}}
	actual := []mihomoRuntimeRule{{Type: "GeoIP", Payload: "cn", Proxy: "proxy"}}
	if err := compareMihomoRuntimeRules(expected, actual); err == nil {
		t.Fatal("proxy policy names must remain case-sensitive")
	}
}

func TestCompareMihomoRuntimeRulesStillRequiresSameOrderAndCount(t *testing.T) {
	expected := []mihomoRuntimeRule{
		{Type: "GEOIP", Payload: "CN", Proxy: "DIRECT"},
		{Type: "GEOIP", Payload: "US", Proxy: "DIRECT"},
	}
	reversed := []mihomoRuntimeRule{expected[1], expected[0]}
	if err := compareMihomoRuntimeRules(expected, reversed); err == nil {
		t.Fatal("rule order differences must remain detectable")
	}
	if err := compareMihomoRuntimeRules(expected, expected[:1]); err == nil {
		t.Fatal("rule count differences must remain detectable")
	}
}

func TestRollbackAndVerifyConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("secret: new\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".previous", []byte("secret: old\n"), 0600); err != nil {
		t.Fatal(err)
	}
	reloaded, verified := false, false
	err := rollbackAndVerifyConfig(path, func() error {
		reloaded = true
		return nil
	}, func(data []byte) error {
		verified = true
		if !strings.Contains(string(data), "secret: old") {
			t.Fatal("restored config not passed to verifier")
		}
		return nil
	})
	if err != nil || !reloaded || !verified {
		t.Fatalf("err=%v reloaded=%v verified=%v", err, reloaded, verified)
	}
}

func TestRollbackAndVerifyConfigRejectsRuntimeRuleMismatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	candidate := []byte("secret: new\nrules:\n  - MATCH,NewProxy\n")
	previous := []byte("secret: old\nrules:\n  - MATCH,OldProxy\n")
	if err := os.WriteFile(path, candidate, 0600); err != nil { t.Fatal(err) }
	if err := os.WriteFile(path+".previous", previous, 0600); err != nil { t.Fatal(err) }

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/rules" {
			t.Errorf("runtime verification request = %s %s, want GET /rules", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer old-secret" {
			t.Errorf("runtime verification authorization = %q, want previous config secret", r.Header.Get("Authorization"))
		}
		_, _ = io.WriteString(w, `{"rules":[{"type":"MATCH","payload":"","proxy":"WrongProxy"}]}`)
	}))
	defer server.Close()

	reloadCalls, verifyCalls := 0, 0
	err := rollbackAndVerifyConfig(path, func() error {
		reloadCalls++
		return nil
	}, func(restored []byte) error {
			verifyCalls++
			return verifyMihomoRuntimeRules(server.Client(), server.URL, "old-secret", restored)
		})
	if err == nil || !strings.Contains(err.Error(), "运行规则验证失败") {
		t.Fatalf("runtime mismatch must fail rollback verification, got %v", err)
	}
	if reloadCalls != 1 || verifyCalls != 1 {
		t.Fatalf("rollback must reload and then verify exactly once: reload=%d verify=%d", reloadCalls, verifyCalls)
	}
	got, readErr := os.ReadFile(path)
	if readErr != nil { t.Fatal(readErr) }
	if !bytes.Equal(got, previous) {
		t.Fatalf("old config file must remain restored even when runtime verification fails: got %q want %q", got, previous)
	}
}

func TestRollbackConfigFromPaths(t *testing.T) {
	t.Run("restores previous config", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "config.yaml")
		current := []byte("rules:\\n  - MATCH,NewProxy\\n")
		previous := []byte("rules:\\n  - MATCH,OldProxy\\n")
		if err := os.WriteFile(path, current, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path+".previous", previous, 0600); err != nil {
			t.Fatal(err)
		}
		if err := rollbackConfigFromPaths(path); err != nil {
			t.Fatalf("rollback: %v", err)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(previous) {
			t.Fatalf("restored config = %q, want %q", got, previous)
		}
	})
	t.Run("missing backup preserves current config", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "config.yaml")
		current := []byte("rules:\\n  - MATCH,Current\\n")
		if err := os.WriteFile(path, current, 0600); err != nil {
			t.Fatal(err)
		}
		if err := rollbackConfigFromPaths(path); err == nil {
			t.Fatal("expected missing backup error")
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(current) {
			t.Fatalf("current config changed: %q", got)
		}
	})
	t.Run("empty backup preserves current config", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "config.yaml")
		current := []byte("rules:\\n  - MATCH,Current\\n")
		if err := os.WriteFile(path, current, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path+".previous", nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := rollbackConfigFromPaths(path); err == nil {
			t.Fatal("expected empty backup error")
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(current) {
			t.Fatalf("current config changed: %q", got)
		}
	})
}

func TestPersistControllerConfigAfterReload(t *testing.T) {
	config := []byte("candidate-config")
	t.Run("reload failure does not persist hash", func(t *testing.T) {
		persistCalled := false
		wantErr := errors.New("runtime rules mismatch")
		err := persistControllerConfigAfterReload(config, func() error { return wantErr }, func([]byte) error {
			persistCalled = true
			return nil
		})
		if !errors.Is(err, wantErr) {
			t.Fatalf("error = %v, want %v", err, wantErr)
		}
		if persistCalled {
			t.Fatal("controller config hash persisted after failed runtime verification")
		}
	})
	t.Run("successful reload persists exact config", func(t *testing.T) {
		var persisted []byte
		err := persistControllerConfigAfterReload(config, func() error { return nil }, func(got []byte) error {
			persisted = append([]byte(nil), got...)
			return nil
		})
		if err != nil {
			t.Fatalf("persist: %v", err)
		}
		if string(persisted) != string(config) {
			t.Fatalf("persisted = %q, want %q", persisted, config)
		}
	})
}

func TestVerifyMihomoRuntimeRules(t *testing.T) {
	config := []byte("rules:\n  - GEOIP,CN,DIRECT\n  - MATCH,Proxy\n")
	tests := []struct {
		name     string
		status   int
		body     string
		wantErr  bool
		wantAuth bool
	}{
		{name: "exact active rules", status: http.StatusOK, body: `{"rules":[{"type":"GEOIP","payload":"CN","proxy":"DIRECT"},{"type":"MATCH","payload":"","proxy":"Proxy"}]}`},
		{name: "wrong order", status: http.StatusOK, body: `{"rules":[{"type":"MATCH","payload":"","proxy":"Proxy"},{"type":"GEOIP","payload":"CN","proxy":"DIRECT"}]}`, wantErr: true},
		{name: "wrong target", status: http.StatusOK, body: `{"rules":[{"type":"GEOIP","payload":"CN","proxy":"DIRECT"},{"type":"MATCH","payload":"","proxy":"DIRECT"}]}`, wantErr: true},
		{name: "unauthorized", status: http.StatusUnauthorized, body: `{"message":"Unauthorized"}`, wantErr: true, wantAuth: true},
		{name: "malformed response", status: http.StatusOK, body: `not-json`, wantErr: true},
		{name: "missing rules", status: http.StatusOK, body: `{}`, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/rules" || r.Method != http.MethodGet {
					t.Errorf("request = %s %s, want GET /rules", r.Method, r.URL.Path)
				}
				if r.Header.Get("Authorization") != "Bearer test-secret" {
					t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
				}
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			}))
			defer server.Close()
			err := verifyMihomoRuntimeRules(server.Client(), server.URL, "test-secret", config)
			if (err != nil) != tt.wantErr {
				t.Fatalf("verifyMihomoRuntimeRules() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestMihomoSecretCandidates(t *testing.T) {
	dir := t.TempDir()
	configPath := dir + "/config.yaml"
	previousPath := configPath + ".previous"

	if err := os.WriteFile(previousPath, []byte("secret: old-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("secret: \"new-secret\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := mihomoSecretCandidates(configPath)
	if err != nil {
		t.Fatalf("mihomoSecretCandidates() error = %v", err)
	}
	if len(got) != 2 || got[0] != "old-secret" || got[1] != "new-secret" {
		t.Fatalf("secret candidates = %#v, want previous then current", got)
	}

	if err := os.WriteFile(previousPath, []byte("secret: same-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("secret: same-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err = mihomoSecretCandidates(configPath)
	if err != nil {
		t.Fatalf("deduplicated candidates returned error: %v", err)
	}
	if len(got) != 1 || got[0] != "same-secret" {
		t.Fatalf("duplicate secret candidates = %#v, want one unique secret", got)
	}

	if err := os.WriteFile(configPath, []byte("secret: \"\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(previousPath); err != nil {
		t.Fatal(err)
	}
	if _, err := mihomoSecretCandidates(configPath); err == nil {
		t.Fatal("expected error when no valid secret exists")
	}
}

func TestHostnameHandler(t *testing.T) {
	t.Setenv("S5M_HOSTNAME", "edge-node-01")
	req := httptest.NewRequest(http.MethodGet, "/api/hostname", nil)
	rec := httptest.NewRecorder()
	hostnameHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/hostname status = %d, body=%s", rec.Code, rec.Body.String())
	}
	var payload map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode hostname response: %v", err)
	}
	if payload["hostname"] != "edge-node-01" {
		t.Fatalf("hostname = %q, want configured host hostname", payload["hostname"])
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}

	post := httptest.NewRequest(http.MethodPost, "/api/hostname", nil)
	postRec := httptest.NewRecorder()
	hostnameHandler(postRec, post)
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/hostname status = %d, want %d", postRec.Code, http.StatusMethodNotAllowed)
	}
	if got := postRec.Header().Get("Allow"); got != http.MethodGet {
		t.Fatalf("Allow = %q, want GET", got)
	}
}

func TestValidateCentralURL(t *testing.T) {
	tests := []struct {
		name      string
		in        string
		want      string
		ok        bool
		allowHTTP bool
	}{
		{name: "https", in: " https://controller.example.com/ ", want: "https://controller.example.com", ok: true},
		{name: "http rejected by default", in: "http://192.0.2.10:8080", ok: false},
		{name: "http explicit trusted-network opt-in", in: "http://192.0.2.10:8080", want: "http://192.0.2.10:8080", ok: true, allowHTTP: true},
		{name: "missing scheme", in: "controller.example.com", ok: false},
		{name: "unsupported scheme", in: "ftp://controller.example.com", ok: false},
		{name: "missing host", in: "https://", ok: false},
		{name: "userinfo", in: "https://user:pass@controller.example.com", ok: false},
		{name: "query", in: "https://controller.example.com?token=x", ok: false},
		{name: "fragment", in: "https://controller.example.com#fragment", ok: false},
		{name: "newline", in: "https://controller.example.com\r\nX-Injected: yes", ok: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("S5M_ALLOW_INSECURE_HTTP", "")
			if tt.allowHTTP {
				t.Setenv("S5M_ALLOW_INSECURE_HTTP", "1")
			}
			got, err := validateCentralURL(tt.in)
			if tt.ok {
				if err != nil {
					t.Fatalf("expected valid URL, got error: %v", err)
				}
				if got != tt.want {
					t.Fatalf("URL = %q, want %q", got, tt.want)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected invalid URL %q to be rejected; got %q", tt.in, got)
			}
		})
	}
}

func TestNormalizeCentralURLInputDefaultsBareHostToHTTPS(t *testing.T) {
	t.Setenv("S5M_ALLOW_INSECURE_HTTP", "")
	tests := []struct {
		name string
		in   string
		want string
		ok   bool
	}{
		{name: "bare domain", in: "controller.example.com", want: "https://controller.example.com", ok: true},
		{name: "bare IPv4 with port", in: "192.0.2.10:8443", want: "https://192.0.2.10:8443", ok: true},
		{name: "explicit HTTPS", in: "https://controller.example.com/", want: "https://controller.example.com", ok: true},
		{name: "HTTP rejected without opt-in", in: "http://controller.example.com", ok: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := normalizeCentralURLInput(tc.in)
			if tc.ok {
				if err != nil || got != tc.want {
					t.Fatalf("normalizeCentralURLInput(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
				}
				return
			}
			if err == nil {
				t.Fatalf("normalizeCentralURLInput(%q) should reject HTTP without opt-in", tc.in)
			}
		})
	}
}

func TestValidateKernelUpdateCommand(t *testing.T) {
	tests := []struct {
		name    string
		version string
		sha256  string
		wantErr bool
	}{
		{name: "valid", version: "v1.19.31", sha256: strings.Repeat("a", 64)},
		{name: "missing v prefix", version: "1.19.31", sha256: strings.Repeat("a", 64), wantErr: true},
		{name: "version injection", version: "v1.19.31/../../latest", sha256: strings.Repeat("a", 64), wantErr: true},
		{name: "prerelease unsupported", version: "v1.19.31-rc.1", sha256: strings.Repeat("a", 64), wantErr: true},
		{name: "short checksum", version: "v1.19.31", sha256: "abcd", wantErr: true},
		{name: "non hex checksum", version: "v1.19.31", sha256: strings.Repeat("z", 64), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateKernelUpdateCommand(agentCommand{Version: tt.version, SHA256: tt.sha256})
			if (err != nil) != tt.wantErr {
				t.Fatalf("validateKernelUpdateCommand() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestValidateMihomoConfigYAML(t *testing.T) {
	valid := []byte("mixed-port: 7890\nsecret: test-secret\ntun:\n  enable: false\ndns:\n  enable: true\n  nameserver:\n    - 1.1.1.1\n")
	tests := []struct {
		name    string
		data    []byte
		wantErr bool
	}{
		{name: "valid full config", data: valid},
		{name: "empty", data: []byte(""), wantErr: true},
		{name: "malformed yaml", data: []byte("tun: ["), wantErr: true},
		{name: "empty document", data: []byte("---\n"), wantErr: true},
		{name: "missing secret", data: []byte("tun: {}\ndns: {}\n"), wantErr: true},
		{name: "blank secret", data: []byte("secret: '  '\ntun: {}\ndns: {}\n"), wantErr: true},
		{name: "missing tun", data: []byte("secret: test\ndns: {}\n"), wantErr: true},
		{name: "tun wrong type", data: []byte("secret: test\ntun: false\ndns: {}\n"), wantErr: true},
		{name: "missing dns", data: []byte("secret: test\ntun: {}\n"), wantErr: true},
		{name: "dns wrong type", data: []byte("secret: test\ntun: {}\ndns: true\n"), wantErr: true},
		{name: "over size limit", data: append(valid, []byte(strings.Repeat(" ", 2*1024*1024))...), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := validateMihomoConfigYAML(tt.data)
			if (err != nil) != tt.wantErr {
				t.Fatalf("validateMihomoConfigYAML() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestNewMihomoRestartRequest(t *testing.T) {
	req, err := newMihomoRestartRequest("test-secret")
	if err != nil {
		t.Fatalf("newMihomoRestartRequest() error = %v", err)
	}
	if req.Method != http.MethodPost {
		t.Fatalf("restart method = %q, want %q", req.Method, http.MethodPost)
	}
	if req.URL.String() != "http://127.0.0.1:8088/restart" {
		t.Fatalf("restart URL = %q", req.URL.String())
	}
	if got := req.Header.Get("Authorization"); got != "Bearer test-secret" {
		t.Fatalf("Authorization = %q, want bearer secret", got)
	}
}

func TestMihomoVersionMatches(t *testing.T) {
	tests := []struct {
		name, actual, expected string
		want                   bool
	}{
		{name: "exact", actual: "1.19.31", expected: "1.19.31", want: true},
		{name: "prefix v", actual: "v1.19.31", expected: "1.19.31", want: true},
		{name: "both prefix v", actual: "v1.19.31", expected: "v1.19.31", want: true},
		{name: "different version", actual: "1.19.30", expected: "1.19.31"},
		{name: "empty actual", actual: "", expected: "1.19.31"},
		{name: "empty expected", actual: "1.19.31", expected: ""},
		{name: "suffix mismatch", actual: "1.19.31-dev", expected: "1.19.31"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := mihomoVersionMatches(tt.actual, tt.expected); got != tt.want {
				t.Fatalf("mihomoVersionMatches(%q, %q) = %v, want %v", tt.actual, tt.expected, got, tt.want)
			}
		})
	}
}

func TestReplaceFileAtomically(t *testing.T) {
	t.Run("replaces destination with backup", func(t *testing.T) {
		dir := t.TempDir()
		destination := filepath.Join(dir, "mihomo")
		source := filepath.Join(dir, "mihomo.previous")
		if err := os.WriteFile(destination, []byte("broken-new-binary"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(source, []byte("known-good-old-binary"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := replaceFileAtomically(source, destination); err != nil {
			t.Fatalf("replaceFileAtomically() error = %v", err)
		}
		got, err := os.ReadFile(destination)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "known-good-old-binary" {
			t.Fatalf("destination = %q, want old backup content", got)
		}
		if _, err := os.Stat(source); !os.IsNotExist(err) {
			t.Fatalf("backup source should be moved, stat error = %v", err)
		}
	})
	t.Run("keeps destination when backup is missing", func(t *testing.T) {
		dir := t.TempDir()
		destination := filepath.Join(dir, "mihomo")
		if err := os.WriteFile(destination, []byte("current-binary"), 0755); err != nil {
			t.Fatal(err)
		}
		err := replaceFileAtomically(filepath.Join(dir, "missing.previous"), destination)
		if err == nil {
			t.Fatal("expected error for missing backup")
		}
		got, readErr := os.ReadFile(destination)
		if readErr != nil {
			t.Fatalf("destination was lost after failed replacement: %v", readErr)
		}
		if string(got) != "current-binary" {
			t.Fatalf("destination = %q, want current binary unchanged", got)
		}
	})
}

func TestInstallMihomoKernelFiles(t *testing.T) {
	t.Run("keeps durable backup while atomically installing new binary", func(t *testing.T) {
		dir := t.TempDir()
		binaryPath := filepath.Join(dir, "mihomo")
		newPath := filepath.Join(dir, "mihomo.new")
		backupPath := binaryPath + ".previous"
		if err := os.WriteFile(binaryPath, []byte("old-good-binary"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(newPath, []byte("new-binary"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := installMihomoKernelFiles(newPath, binaryPath, backupPath); err != nil {
			t.Fatalf("installMihomoKernelFiles() error = %v", err)
		}
		got, err := os.ReadFile(binaryPath)
		if err != nil || string(got) != "new-binary" {
			t.Fatalf("installed binary = %q, error = %v", got, err)
		}
		got, err = os.ReadFile(backupPath)
		if err != nil || string(got) != "old-good-binary" {
			t.Fatalf("backup = %q, error = %v", got, err)
		}
		if _, err := os.Stat(newPath); !os.IsNotExist(err) {
			t.Fatalf("new source should be renamed into place, stat error = %v", err)
		}
	})

	t.Run("does not remove current binary when new file is missing", func(t *testing.T) {
		dir := t.TempDir()
		binaryPath := filepath.Join(dir, "mihomo")
		backupPath := binaryPath + ".previous"
		if err := os.WriteFile(binaryPath, []byte("current-good-binary"), 0755); err != nil {
			t.Fatal(err)
		}
		err := installMihomoKernelFiles(filepath.Join(dir, "missing.new"), binaryPath, backupPath)
		if err == nil {
			t.Fatal("expected missing new binary error")
		}
		got, readErr := os.ReadFile(binaryPath)
		if readErr != nil || string(got) != "current-good-binary" {
			t.Fatalf("current binary was not preserved: content=%q error=%v", got, readErr)
		}
		got, readErr = os.ReadFile(backupPath)
		if readErr != nil || string(got) != "current-good-binary" {
			t.Fatalf("rollback backup was not preserved: content=%q error=%v", got, readErr)
		}
	})
}

func TestRestoreMihomoKernelWithRestart(t *testing.T) {
	restartFailure := errors.New("controller connection refused")

	t.Run("restores old binary before restart", func(t *testing.T) {
		dir := t.TempDir()
		binaryPath := filepath.Join(dir, "mihomo")
		backupPath := binaryPath + ".previous"
		if err := os.WriteFile(binaryPath, []byte("bad-new-binary"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(backupPath, []byte("good-old-binary"), 0755); err != nil {
			t.Fatal(err)
		}
		restartCalled := false
		err := restoreMihomoKernelWithRestart(binaryPath, backupPath, func() error {
			restartCalled = true
			got, readErr := os.ReadFile(binaryPath)
			if readErr != nil {
				return readErr
			}
			if string(got) != "good-old-binary" {
				return errors.New("old binary was not restored before restart")
			}
			return nil
		})
		if err != nil {
			t.Fatalf("restoreMihomoKernelWithRestart() error = %v", err)
		}
		if !restartCalled {
			t.Fatal("restart callback was not called")
		}
	})
	t.Run("reports restart failure after restoring old binary", func(t *testing.T) {
		dir := t.TempDir()
		binaryPath := filepath.Join(dir, "mihomo")
		backupPath := binaryPath + ".previous"
		if err := os.WriteFile(binaryPath, []byte("bad-new-binary"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(backupPath, []byte("good-old-binary"), 0755); err != nil {
			t.Fatal(err)
		}
		err := restoreMihomoKernelWithRestart(binaryPath, backupPath, func() error {
			return restartFailure
		})
		if !errors.Is(err, restartFailure) {
			t.Fatalf("error = %v, want wrapped restart failure", err)
		}
		got, readErr := os.ReadFile(binaryPath)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if string(got) != "good-old-binary" {
			t.Fatalf("binary = %q, want restored old binary", got)
		}
	})
	t.Run("preserves current binary if backup is missing", func(t *testing.T) {
		dir := t.TempDir()
		binaryPath := filepath.Join(dir, "mihomo")
		if err := os.WriteFile(binaryPath, []byte("current-binary"), 0755); err != nil {
			t.Fatal(err)
		}
		restartCalled := false
		err := restoreMihomoKernelWithRestart(binaryPath, binaryPath+".previous", func() error {
			restartCalled = true
			return nil
		})
		if err == nil {
			t.Fatal("expected error for missing backup")
		}
		if restartCalled {
			t.Fatal("restart must not be requested if file restoration fails")
		}
		got, readErr := os.ReadFile(binaryPath)
		if readErr != nil || string(got) != "current-binary" {
			t.Fatalf("current binary not preserved: content=%q error=%v", got, readErr)
		}
	})
}

func TestVerifyKernelUpgrade(t *testing.T) {
	restartFailure := errors.New("restart connection closed")
	healthFailure := errors.New("version health check timed out")
	rollbackFailure := errors.New("restore failed")

	tests := []struct {
		name         string
		restartErr   error
		healthErr    error
		rollbackErr  error
		wantErr      bool
		wantRollback bool
		wantErrParts []string
	}{
		{
			name:       "restart transport error but new version healthy",
			restartErr: restartFailure,
		},
		{
			name:         "health check fails and rollback succeeds",
			healthErr:    healthFailure,
			wantErr:      true,
			wantRollback: true,
			wantErrParts: []string{"健康检查失败", "已恢复旧内核"},
		},
		{
			name:         "health and rollback both fail",
			healthErr:    healthFailure,
			rollbackErr:  rollbackFailure,
			wantErr:      true,
			wantRollback: true,
			wantErrParts: []string{"健康检查失败", "恢复旧内核失败", "restore failed"},
		},
		{
			name:         "restart and health fail but rollback succeeds",
			restartErr:   restartFailure,
			healthErr:    healthFailure,
			wantErr:      true,
			wantRollback: true,
			wantErrParts: []string{"重启请求返回错误", "健康检查", "已恢复旧内核"},
		},
		{
			name:         "restart fails and rollback fails",
			restartErr:   restartFailure,
			healthErr:    healthFailure,
			rollbackErr:  rollbackFailure,
			wantErr:      true,
			wantRollback: true,
			wantErrParts: []string{"重启请求返回错误", "健康检查失败", "恢复旧内核失败"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rollbackCalled := false
			err := verifyKernelUpgrade(
				func() error { return tt.restartErr },
				func() error { return tt.healthErr },
				func() error {
					rollbackCalled = true
					return tt.rollbackErr
				},
			)
			if (err != nil) != tt.wantErr {
				t.Fatalf("verifyKernelUpgrade() error = %v, wantErr %v", err, tt.wantErr)
			}
			if rollbackCalled != tt.wantRollback {
				t.Fatalf("rollback called = %v, want %v", rollbackCalled, tt.wantRollback)
			}
			if !tt.wantErr && rollbackCalled {
				t.Fatal("successful health check must not trigger rollback")
			}
			if err != nil {
				for _, part := range tt.wantErrParts {
					if !strings.Contains(err.Error(), part) {
						t.Errorf("error %q does not contain %q", err, part)
					}
				}
			}
		})
	}
}

func TestCalculateMihomoSpeeds(t *testing.T) {
	mihomoSpeedMu.Lock()
	mihomoSpeedLastTime = time.Time{}
	mihomoSpeedLastUpload = 0
	mihomoSpeedLastDownload = 0
	mihomoSpeedMu.Unlock()

	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	up, down := calculateMihomoSpeeds(100, 200, start)
	if up != 0 || down != 0 {
		t.Fatalf("first sample should have zero speed, got up=%d down=%d", up, down)
	}
	up, down = calculateMihomoSpeeds(500, 800, start.Add(2*time.Second))
	if up != 200 || down != 300 {
		t.Fatalf("speed = up:%d down:%d, want up:200 down:300", up, down)
	}
	up, down = calculateMihomoSpeeds(10, 20, start.Add(4*time.Second))
	if up != 0 || down != 0 {
		t.Fatalf("counter reset should not report negative speed, got up=%d down=%d", up, down)
	}
}

func TestTrafficCounter(t *testing.T) {
	if got, ok := trafficCounter(float64(123)); !ok || got != 123 {
		t.Fatalf("trafficCounter(float64(123)) = %d, %v", got, ok)
	}
	if _, ok := trafficCounter("123"); ok {
		t.Fatal("trafficCounter should reject string counters")
	}
}
func TestRollbackConfigAfterReloadFailure(t *testing.T) {
	t.Run("restores previous config atomically", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("MIHOMO_HOME", home)
		mainPath := filepath.Join(home, "config.yaml")
		previousPath := mainPath + ".previous"
		current := []byte("secret: new-secret\ntun: {}\ndns: {}\n")
		previous := []byte("secret: old-secret\ntun: {}\ndns: {}\n")
		if err := os.WriteFile(mainPath, current, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(previousPath, previous, 0600); err != nil {
			t.Fatal(err)
		}
		if err := rollbackConfigAtPath(mainPath, func() error { return nil }); err != nil {
			t.Fatalf("rollbackConfigAfterReloadFailure() error = %v", err)
		}
		got, err := os.ReadFile(mainPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(previous) {
			t.Fatalf("restored config = %q, want %q", got, previous)
		}
		if _, err := os.Stat(mainPath + ".restore"); !os.IsNotExist(err) {
			t.Fatalf("restore temporary file should be removed, stat error = %v", err)
		}
	})

	t.Run("reports missing backup and preserves current config", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("MIHOMO_HOME", home)
		mainPath := filepath.Join(home, "config.yaml")
		current := []byte("secret: new-secret\ntun: {}\ndns: {}\n")
		if err := os.WriteFile(mainPath, current, 0600); err != nil {
			t.Fatal(err)
		}
		if err := rollbackConfigAtPath(mainPath, func() error { t.Fatal("reload must not run without backup"); return nil }); err == nil {
			t.Fatal("expected error when previous config backup is missing")
		}
		got, err := os.ReadFile(mainPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(current) {
			t.Fatalf("current config changed after failed rollback: %q", got)
		}
	})
}

func TestPreserveMihomoSecret(t *testing.T) {
	incoming := map[string]interface{}{"secret": "controller-supplied", "mode": "rule"}
	current := map[string]interface{}{"secret": "local-secret"}
	if err := preserveMihomoSecret(current, incoming); err != nil {
		t.Fatalf("preserveMihomoSecret() error = %v", err)
	}
	if incoming["secret"] != "local-secret" {
		t.Fatalf("incoming secret = %#v, want local secret", incoming["secret"])
	}

	for name, config := range map[string]map[string]interface{}{
		"missing":    {},
		"blank":      {"secret": "  "},
		"wrong type": {"secret": true},
	} {
		t.Run(name, func(t *testing.T) {
			if err := preserveMihomoSecret(config, map[string]interface{}{}); err == nil {
				t.Fatal("missing or invalid local secret should be rejected")
			}
		})
	}
}

func TestNormalizeMachineID(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want string
	}{
		{name: "valid id", data: []byte("0123456789abcdef0123456789abcdef\n"), want: "0123456789a"},
		{name: "valid legacy id", data: []byte("abc123def456"), want: "abc123def45"},
		{name: "empty", data: []byte(""), want: ""},
		{name: "too short", data: []byte("abc123"), want: ""},
		{name: "invalid characters", data: []byte("0123456789gabcdef0123456789abcde"), want: ""},
		{name: "all zero", data: []byte("00000000000000000000000000000000"), want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := normalizeMachineID(tt.data)
			if len(got) > 11 {
				got = got[:11]
			}
			if got != tt.want {
				t.Fatalf("normalizeMachineID() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestReadSystemMachineID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "machine-id")
	if _, err := readSystemMachineID(path); err == nil {
		t.Fatal("missing file should fail")
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSystemMachineID(path); err == nil {
		t.Fatal("empty file should fail")
	}
	if err := os.WriteFile(path, []byte("fedcba9876543210fedcba9876543210\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := readSystemMachineID(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != "fedcba9876543210" {
		t.Fatalf("readSystemMachineID() = %q", got)
	}
}

func TestLoadOrCreateMachineIDFallbackIsStableAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	systemPath := filepath.Join(dir, "missing-machine-id")
	storagePath := filepath.Join(dir, "persistent-data", "machine-id")
	first, err := loadOrCreateMachineID(systemPath, storagePath)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 16 {
		t.Fatalf("machine ID length = %d, want 16", len(first))
	}
	info, err := os.Stat(storagePath)
	if err != nil {
		t.Fatalf("fallback was not persisted: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("fallback permissions = %o, want 600", info.Mode().Perm())
	}
	// A second invocation simulates restart while /data stays mounted.
	second, err := loadOrCreateMachineID(systemPath, storagePath)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatalf("machine ID changed after restart: %q != %q", first, second)
	}
}

func TestLoadOrCreateMachineIDReplacesEmptyPersistedFallback(t *testing.T) {
	dir := t.TempDir()
	systemPath := filepath.Join(dir, "missing-machine-id")
	storagePath := filepath.Join(dir, "data", "machine-id")
	if err := os.MkdirAll(filepath.Dir(storagePath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(storagePath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	id, err := loadOrCreateMachineID(systemPath, storagePath)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(storagePath)
	if err != nil {
		t.Fatal(err)
	}
	if validStoredFallbackMachineID(data) == "" {
		t.Fatal("empty persisted fallback was not replaced by a valid ID")
	}
	if id != string(data[:16]) {
		t.Fatalf("returned machine ID %q does not match persisted ID", id)
	}
}

func TestLoadOrCreateMachineIDRejectsUnwritableStorage(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "not-a-directory")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := loadOrCreateMachineID(filepath.Join(dir, "missing"), filepath.Join(blocker, "machine-id"))
	if err == nil {
		t.Fatal("expected a clear storage error")
	}
}


func TestMachineIDDoesNotReuseClonedSystemMachineID(t *testing.T) {
	dir := t.TempDir()
	systemPath := filepath.Join(dir, "same-cloned-system-id")
	if err := os.WriteFile(systemPath, []byte("fedcba9876543210fedcba9876543210"), 0600); err != nil {
		t.Fatal(err)
	}
	first, err := loadOrCreateMachineID(systemPath, filepath.Join(dir, "node-a", "machine-id"))
	if err != nil { t.Fatal(err) }
	second, err := loadOrCreateMachineID(systemPath, filepath.Join(dir, "node-b", "machine-id"))
	if err != nil { t.Fatal(err) }
	if len(first) != 16 || len(second) != 16 { t.Fatalf("machine IDs must be 16 chars: %q %q", first, second) }
	if first == second { t.Fatalf("independent nodes reused cloned system machine ID %q", first) }
}

func TestGetMachineIDPreservesExistingBoundMachineCode(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MIHOMO_HOME", home)
	payload, err := json.Marshal(map[string]string{"sub":"legacy_node_01", "role":"agent"})
	if err != nil { t.Fatal(err) }
	token := "e30." + base64.RawURLEncoding.EncodeToString(payload) + ".signature"
	config, err := json.Marshal(map[string]string{"token":token})
	if err != nil { t.Fatal(err) }
	if err := os.WriteFile(filepath.Join(home, "agent.json"), config, 0600); err != nil { t.Fatal(err) }
	got, err := getMachineID()
	if err != nil { t.Fatal(err) }
	if got != "legacy_node_01" { t.Fatalf("machine ID = %q, want existing bound code", got) }
}

func TestMachineIDHandler(t *testing.T) {
	t.Setenv("MIHOMO_HOME", t.TempDir())
	req := httptest.NewRequest(http.MethodGet, "/api/machine-id", nil)
	rec := httptest.NewRecorder()
	machineIDHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status = %d, body=%s", rec.Code, rec.Body.String())
	}
	var result map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result["machine_id"]) != 16 {
		t.Fatalf("unexpected response: %#v", result)
	}
	req = httptest.NewRequest(http.MethodPost, "/api/machine-id", nil)
	rec = httptest.NewRecorder()
	machineIDHandler(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d, want 405", rec.Code)
	}
}

func TestMihomoBinaryPathForRouterOS(t *testing.T) {
	t.Setenv("S5M_ROUTEROS", "1")
	t.Setenv("MIHOMO_HOME", "/routeros-persist")
	if got, want := mihomoBinaryPath(), "/routeros-persist/bin/mihomo"; got != want {
		t.Fatalf("RouterOS mihomoBinaryPath() = %q, want %q", got, want)
	}
	t.Setenv("S5M_ROUTEROS", "0")
	if got, want := mihomoBinaryPath(), "/usr/local/bin/mihomo"; got != want {
		t.Fatalf("default mihomoBinaryPath() = %q, want %q", got, want)
	}
}

func TestReportHeartbeatWebSocketSuccess(t *testing.T) {
	// WebSocket must be selected by default, without an opt-in environment variable.
	var httpFallbackCalled bool
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/agent/ws":
			if r.Header.Get("Authorization") != "Bearer test-token" {
				t.Errorf("WebSocket Authorization header = %q", r.Header.Get("Authorization"))
			}
			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				t.Errorf("upgrade websocket: %v", err)
				return
			}
			defer conn.Close()
			if err := conn.WriteJSON(map[string]any{"type": "welcome"}); err != nil {
				t.Errorf("write welcome: %v", err)
				return
			}
			var msg struct {
				Type   string         `json:"type"`
				ID     string         `json:"id"`
				Status map[string]any `json:"status"`
			}
			if err := conn.ReadJSON(&msg); err != nil {
				t.Errorf("read heartbeat: %v", err)
				return
			}
			if msg.Type != "heartbeat" || msg.ID == "" || msg.Status["mihomo_version"] != "test-version" {
				t.Errorf("unexpected heartbeat payload: %#v", msg)
				return
			}
			wantSmartDNS := map[string]any{
				"smartdns_image_included": true,
				"smartdns_available": true,
				"smartdns_running": true,
				"smartdns_dns_healthy": true,
				"smartdns_version": "SmartDNS 1.2026.01",
				"smartdns_config_sha256": "abc123",
				"smartdns_last_error": "",
			}
			for key, want := range wantSmartDNS {
				if got := msg.Status[key]; got != want {
					t.Errorf("heartbeat SmartDNS field %q = %#v, want %#v", key, got, want)
				}
			}
			if err := conn.WriteJSON(map[string]any{"type": "heartbeat.ack", "id": msg.ID, "ok": true}); err != nil {
				t.Errorf("write ack: %v", err)
			}
		case "/api/v1/agent/heartbeat":
			httpFallbackCalled = true
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	err := reportHeartbeat(Config{CentralURL: server.URL, Token: "test-token"}, map[string]any{
		"mihomo_version": "test-version",
		"smartdns_image_included": true,
		"smartdns_available": true,
		"smartdns_running": true,
		"smartdns_dns_healthy": true,
		"smartdns_version": "SmartDNS 1.2026.01",
		"smartdns_config_sha256": "abc123",
		"smartdns_last_error": "",
	})
	if err != nil {
		t.Fatalf("reportHeartbeat() error = %v", err)
	}
	if httpFallbackCalled {
		t.Fatal("HTTP fallback was called even though WebSocket heartbeat succeeded")
	}
}

func TestReportHeartbeatDoesNotFallBackToHTTPWhenWebSocketFails(t *testing.T) {
	t.Setenv("S5M_AGENT_WEBSOCKET", "1")
	var httpCalled bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agent/heartbeat" {
			http.NotFound(w, r)
			return
		}
		httpCalled = true
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("HTTP Authorization header = %q", r.Header.Get("Authorization"))
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	err := reportHeartbeat(Config{CentralURL: server.URL, Token: "test-token"}, map[string]any{"mihomo_version": "test-version"})
	if err == nil {
		t.Fatal("reportHeartbeat() should return the WebSocket failure")
	}
	if httpCalled {
		t.Fatal("runtime heartbeat must not fall back to HTTP")
	}
}

func TestReportHeartbeatDoesNotFallBackWhenWebSocketIsUnauthorized(t *testing.T) {
	t.Setenv("S5M_AGENT_WEBSOCKET", "1")
	var httpCalled bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/agent/ws":
			if r.Header.Get("Authorization") != "Bearer test-token" {
				t.Errorf("WebSocket Authorization header = %q", r.Header.Get("Authorization"))
			}
			http.Error(w, "websocket endpoint not enabled", http.StatusUnauthorized)
		case "/api/v1/agent/heartbeat":
			httpCalled = true
			if r.Header.Get("Authorization") != "Bearer test-token" {
				t.Errorf("HTTP Authorization header = %q", r.Header.Get("Authorization"))
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	err := reportHeartbeat(Config{CentralURL: server.URL, Token: "test-token"}, map[string]any{"mihomo_version": "test-version"})
	if err == nil {
		t.Fatal("reportHeartbeat() should return the WebSocket authorization failure")
	}
	if httpCalled {
		t.Fatal("runtime heartbeat must not fall back to HTTP")
	}
}

func TestReportHeartbeatDoesNotFallBackWhenWebSocketAckIDDoesNotMatch(t *testing.T) {
	t.Setenv("S5M_AGENT_WEBSOCKET", "1")
	var httpCalled bool
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/agent/ws":
			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				t.Errorf("upgrade websocket: %v", err)
				return
			}
			defer conn.Close()
			if err := conn.WriteJSON(map[string]any{"type": "welcome"}); err != nil {
				t.Errorf("write welcome: %v", err)
				return
			}
			var msg map[string]any
			if err := conn.ReadJSON(&msg); err != nil {
				t.Errorf("read heartbeat: %v", err)
				return
			}
			if err := conn.WriteJSON(map[string]any{"type": "heartbeat.ack", "id": "wrong-id", "ok": true}); err != nil {
				t.Errorf("write ack: %v", err)
			}
		case "/api/v1/agent/heartbeat":
			httpCalled = true
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	err := reportHeartbeat(Config{CentralURL: server.URL, Token: "test-token"}, map[string]any{"mihomo_version": "test-version"})
	if err == nil {
		t.Fatal("reportHeartbeat() should reject mismatched WebSocket ACK ID")
	}
	if httpCalled {
		t.Fatal("runtime heartbeat must not fall back to HTTP")
	}
}

func TestReportHeartbeatDoesNotFallBackWhenWebSocketAckIsInvalid(t *testing.T) {
	for _, ack := range []struct {
		name string
		msg  map[string]any
	}{
		{name: "wrong message type", msg: map[string]any{"type": "welcome", "id": "ignored", "ok": true}},
		{name: "negative acknowledgement", msg: map[string]any{"type": "heartbeat.ack", "id": "matching-id", "ok": false}},
	} {
		t.Run(ack.name, func(t *testing.T) {
			t.Setenv("S5M_AGENT_WEBSOCKET", "1")
			httpCalled := false
			upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v1/agent/ws":
					conn, err := upgrader.Upgrade(w, r, nil)
					if err != nil {
						t.Errorf("upgrade websocket: %v", err)
						return
					}
					defer conn.Close()
					if err := conn.WriteJSON(map[string]any{"type": "welcome"}); err != nil {
						t.Errorf("write welcome: %v", err)
						return
					}
					var heartbeat map[string]any
					if err := conn.ReadJSON(&heartbeat); err != nil {
						t.Errorf("read heartbeat: %v", err)
						return
					}
					response := map[string]any{}
					for k, v := range ack.msg {
						response[k] = v
					}
					if ack.name == "negative acknowledgement" {
						response["id"] = heartbeat["id"]
					}
					if err := conn.WriteJSON(response); err != nil {
						t.Errorf("write ack: %v", err)
					}
				case "/api/v1/agent/heartbeat":
					httpCalled = true
					w.WriteHeader(http.StatusNoContent)
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			err := reportHeartbeat(Config{CentralURL: server.URL, Token: "test-token"}, map[string]any{"mihomo_version": "test-version"})
			if err == nil {
				t.Fatal("reportHeartbeat() should reject invalid WebSocket ACK")
			}
			if httpCalled {
				t.Fatal("runtime heartbeat must not fall back to HTTP")
			}
		})
	}
}

func TestReportHeartbeatWebSocketPreservesCentralBasePath(t *testing.T) {
	t.Setenv("S5M_AGENT_WEBSOCKET", "1")
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/gateway/api/v1/agent/ws" {
			http.NotFound(w, r)
			return
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("upgrade websocket: %v", err)
			return
		}
		defer conn.Close()
		if err := conn.WriteJSON(map[string]any{"type": "welcome"}); err != nil {
			t.Errorf("write welcome: %v", err)
			return
		}
		var msg struct {
			Type string `json:"type"`
			ID   string `json:"id"`
		}
		if err := conn.ReadJSON(&msg); err != nil {
			t.Errorf("read heartbeat: %v", err)
			return
		}
		if err := conn.WriteJSON(map[string]any{"type": "heartbeat.ack", "id": msg.ID, "ok": true}); err != nil {
			t.Errorf("write ack: %v", err)
		}
	}))
	defer server.Close()

	cfg := Config{CentralURL: server.URL + "/gateway", Token: "test-token"}
	if err := reportHeartbeatWebSocket(cfg, map[string]any{"mihomo_version": "test-version"}); err != nil {
		t.Fatalf("reportHeartbeatWebSocket() error = %v", err)
	}
}

func TestProbeControllerHTTPOnlyChecksReachability(t *testing.T) {
	called := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called <- struct{}{}
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/health" {
			t.Errorf("unexpected probe request: %s %s", r.Method, r.URL.Path)
		}
		// A 503 still proves the controller is reachable; this probe must not
		// become an application-data or HTTP fallback channel.
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()

	if err := probeControllerHTTP(Config{CentralURL: server.URL}); err != nil {
		t.Fatalf("probeControllerHTTP() error = %v", err)
	}
	select {
	case <-called:
	default:
		t.Fatal("controller reachability endpoint was not called")
	}
}

func TestProbeControllerHTTPFailsWhenNetworkUnavailable(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := server.URL
	server.Close()

	if err := probeControllerHTTP(Config{CentralURL: url}); err == nil {
		t.Fatal("expected network error after controller listener closed")
	}
}

func TestNextReconnectDelayCapsAtSixtySeconds(t *testing.T) {
	cases := []struct {
		current time.Duration
		want    time.Duration
	}{
		{0, 2 * time.Second},
		{2 * time.Second, 4 * time.Second},
		{30 * time.Second, 60 * time.Second},
		{60 * time.Second, 60 * time.Second},
	}
	for _, tc := range cases {
		if got := nextReconnectDelay(tc.current); got != tc.want {
			t.Errorf("nextReconnectDelay(%s) = %s, want %s", tc.current, got, tc.want)
		}
	}
}

func TestAgentConfigHandlerDistinguishesBindingFromConnection(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MIHOMO_HOME", dir)
	if err := os.WriteFile(filepath.Join(dir, "agent.json"), []byte(`{"central_url":"https://controller.example","token":"saved-token"}`), 0600); err != nil {
		t.Fatal(err)
	}
	previous := agentConnected.Load()
	defer agentConnected.Store(previous)

	cases := []struct {
		name      string
		connected bool
	}{
		{name: "bound but disconnected", connected: false},
		{name: "active websocket", connected: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			agentConnected.Store(tc.connected)
			req := httptest.NewRequest(http.MethodGet, "/api/config", nil)
			rec := httptest.NewRecorder()
			agentConfigHandler(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
			}
			var got map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if got["has_token"] != true {
				t.Fatalf("has_token = %#v, want true", got["has_token"])
			}
			if got["connected"] != tc.connected {
				t.Fatalf("connected = %#v, want %v", got["connected"], tc.connected)
			}
			if got["central_url"] != "https://controller.example" {
				t.Fatalf("central_url = %#v", got["central_url"])
			}
		})
	}
}

func TestAgentConfigHandlerReportsMissingAndInvalidConfig(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MIHOMO_HOME", dir)
	previous := agentConnected.Load()
	defer agentConnected.Store(previous)
	agentConnected.Store(false)

	readConfig := func() map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		agentConfigHandler(rec, httptest.NewRequest(http.MethodGet, "/api/config", nil))
		var got map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		return got
	}

	got := readConfig()
	if got["config_exists"] != false || got["config_readable"] != true || got["config_valid"] != true || got["has_token"] != false {
		t.Fatalf("unexpected missing-config status: %#v", got)
	}

	if err := os.WriteFile(filepath.Join(dir, "agent.json"), []byte("{invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	got = readConfig()
	if got["config_exists"] != true || got["config_valid"] != false || got["has_token"] != false {
		t.Fatalf("unexpected invalid-config status: %#v", got)
	}
}

func TestReconnectDelayWithJitterStaysWithinExpectedBounds(t *testing.T) {
	cases := []struct {
		name    string
		current time.Duration
		min     time.Duration
		max     time.Duration
	}{
		{"initial", 0, 2 * time.Second, 3 * time.Second},
		{"normal", 8 * time.Second, 8 * time.Second, 12 * time.Second},
		{"capped", 90 * time.Second, 60 * time.Second, 90 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for i := 0; i < 100; i++ {
				got := reconnectDelayWithJitter(tc.current)
				if got < tc.min || got >= tc.max {
					t.Fatalf("reconnectDelayWithJitter(%s) = %s, want >= %s and < %s",
						tc.current, got, tc.min, tc.max)
				}
			}
		})
	}
}

func TestAgentWebSocketHelpersRefreshExpiredDeadlines(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("upgrade websocket: %v", err)
			return
		}
		defer conn.Close()

		var request map[string]string
		if err := conn.ReadJSON(&request); err != nil {
			t.Errorf("read websocket request: %v", err)
			return
		}
		if request["type"] != "command.ack" {
			t.Errorf("request type = %q, want command.ack", request["type"])
			return
		}
		if err := conn.WriteJSON(map[string]any{
			"type": "command.acknowledged",
			"id":   request["id"],
			"ok":   true,
		}); err != nil {
			t.Errorf("write websocket acknowledgement: %v", err)
		}
	}))
	defer server.Close()

	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http"), nil)
	if err != nil {
		t.Fatalf("dial websocket: %v", err)
	}
	defer conn.Close()

	// Simulate a command that outlived the deadlines configured at connection
	// startup. The helpers must set fresh deadlines for the ACK exchange.
	if err := conn.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := writeAgentWSJSON(conn, map[string]string{
		"type": "command.ack",
		"id":   "command-123",
	}); err != nil {
		t.Fatalf("writeAgentWSJSON should refresh an expired deadline: %v", err)
	}

	if err := conn.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	var ack struct {
		Type string `json:"type"`
		ID   string `json:"id"`
		OK   bool   `json:"ok"`
	}
	if err := readAgentWSJSON(conn, &ack, 2*time.Second); err != nil {
		t.Fatalf("readAgentWSJSON should refresh an expired deadline: %v", err)
	}
	if ack.Type != "command.acknowledged" || ack.ID != "command-123" || !ack.OK {
		t.Fatalf("unexpected acknowledgement: %+v", ack)
	}
}

func TestSafeMihomoValidationDiagnosticRedactsSecretsAndPaths(t *testing.T) {
	got := safeMihomoValidationDiagnostic([]byte("error loading /opt/s5m-agent/data/config.yaml secret: abc123\ncan't download MMDB: EOF"))
	if strings.Contains(got, "/opt/s5m-agent") || strings.Contains(got, "abc123") {
		t.Fatalf("diagnostic leaked a path or secret: %q", got)
	}
	if !strings.Contains(got, "can't download MMDB: EOF") {
		t.Fatalf("diagnostic lost useful validation detail: %q", got)
	}
}

func TestSetCentralRouteExclusionsKeepsCurrentManagedCIDRWithoutChange(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MIHOMO_HOME", dir)
	if err := writeManagedRouteCIDRs([]string{"198.51.100.10/32"}); err != nil {
		t.Fatalf("write managed route CIDRs: %v", err)
	}
	cfg := map[string]interface{}{
		"dns": map[string]interface{}{
			"respect-rules": true,
			"proxy-server-nameserver": []interface{}{"tls://223.5.5.5", "tls://223.6.6.6"},
			"fake-ip-filter-mode": "blacklist",
			"fake-ip-filter": []interface{}{"v2net.cc", "*.v2net.cc", "+.v2net.cc", "bind.v2net.cc"},
			"nameserver-policy": map[string]interface{}{
				"bind.v2net.cc": []interface{}{"tls://223.5.5.5", "tls://223.6.6.6"},
			},
		},
		"rules": []interface{}{
			"DOMAIN,bind.v2net.cc,DIRECT",
			"IP-CIDR,223.5.5.5/32,DIRECT,no-resolve",
			"IP-CIDR,223.6.6.6/32,DIRECT,no-resolve",
			"MATCH,Proxy",
		},
		"tun": map[string]interface{}{
			"enable": true,
			"route-exclude-address": []interface{}{
				"192.0.2.7/32",
				"198.51.100.10/32",
			},
		},
	}
	cidrs, changed, err := setCentralRouteExclusions(cfg, "https://198.51.100.10")
	if err != nil {
		t.Fatalf("setCentralRouteExclusions() error = %v", err)
	}
	if changed {
		t.Fatal("unchanged managed controller CIDR must not trigger a config reload")
	}
	if len(cidrs) != 1 || cidrs[0] != "198.51.100.10/32" {
		t.Fatalf("managed CIDRs = %#v, want current controller IP", cidrs)
	}
	got := cfg["tun"].(map[string]interface{})["route-exclude-address"].([]interface{})
	want := []interface{}{"192.0.2.7/32", "198.51.100.10/32"}
	if len(got) != len(want) {
		t.Fatalf("route exclusions = %#v, want %#v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("route exclusions = %#v, want %#v", got, want)
		}
	}
}

func TestApplyAgentControlErrorReportsConfigFailureWithoutLosingMihomoError(t *testing.T) {
	status := map[string]any{"last_error": "读取 Mihomo 版本失败: HTTP 503"}
	applyAgentControlError(status, "主控配置应用失败: YAML 无效")
	got, ok := status["last_error"].(string)
	if !ok || !strings.Contains(got, "主控配置应用失败") || !strings.Contains(got, "读取 Mihomo 版本失败") {
		t.Fatalf("last_error = %#v; want both config and Mihomo errors", status["last_error"])
	}
	if strings.Contains(got, "/opt/s5m-agent") {
		t.Fatalf("last_error must not expose local filesystem paths: %q", got)
	}
}

func TestApplyAgentControlErrorNoopWhenEmpty(t *testing.T) {
	status := map[string]any{"last_error": "existing diagnostic"}
	applyAgentControlError(status, "  ")
	if status["last_error"] != "existing diagnostic" {
		t.Fatalf("empty control error changed existing diagnostic: %#v", status["last_error"])
	}
}

func TestEnsureV2NetDirectRulePrecedesMatchAndIsIdempotent(t *testing.T) {
	cfg := map[string]interface{}{
		"rules": []interface{}{
			"DOMAIN,example.com,Proxy",
			"MATCH,Proxy",
		},
	}
	if !ensureV2NetDirectRule(cfg) {
		t.Fatal("expected v2net.cc direct rule to be inserted")
	}
	rules := cfg["rules"].([]interface{})
	if len(rules) != 3 || rules[0] != "DOMAIN,bind.v2net.cc,DIRECT" || rules[2] != "MATCH,Proxy" {
		t.Fatalf("unexpected rule order: %#v", rules)
	}
	if ensureV2NetDirectRule(cfg) {
		t.Fatal("existing v2net.cc direct rule should not be inserted twice")
	}
}

func TestEnsureV2NetDirectRuleAddsRulesWhenMissing(t *testing.T) {
	cfg := map[string]interface{}{}
	if !ensureV2NetDirectRule(cfg) {
		t.Fatal("expected direct rule to be added when rules block is missing")
	}
	rules, ok := cfg["rules"].([]interface{})
	if !ok || len(rules) != 1 || rules[0] != "DOMAIN,bind.v2net.cc,DIRECT" {
		t.Fatalf("unexpected rules: %#v", cfg["rules"])
	}
}

func TestEnsureV2NetDirectRuleMovesRuleBeforeMatch(t *testing.T) {
	cfg := map[string]interface{}{
		"rules": []interface{}{
			"MATCH,Proxy",
			"DOMAIN,bind.v2net.cc,DIRECT",
			"DOMAIN,example.com,DIRECT",
		},
	}
	if !ensureV2NetDirectRule(cfg) {
		t.Fatal("expected misplaced direct rule to be moved before MATCH")
	}
	rules := cfg["rules"].([]interface{})
	if len(rules) != 3 || rules[0] != "DOMAIN,bind.v2net.cc,DIRECT" || rules[1] != "MATCH,Proxy" || rules[2] != "DOMAIN,example.com,DIRECT" {
		t.Fatalf("unexpected rule order after repair: %#v", rules)
	}
	if ensureV2NetDirectRule(cfg) {
		t.Fatal("correctly placed direct rule should remain unchanged")
	}
}

func TestEnsureV2NetDirectRuleDeduplicatesExistingRules(t *testing.T) {
	cfg := map[string]interface{}{
		"rules": []interface{}{
			"DOMAIN,bind.v2net.cc,DIRECT",
			"DOMAIN,example.com,DIRECT",
			"DOMAIN,bind.v2net.cc,DIRECT",
			"MATCH,Proxy",
		},
	}
	if !ensureV2NetDirectRule(cfg) {
		t.Fatal("expected duplicate direct rules to be normalized")
	}
	rules := cfg["rules"].([]interface{})
	if len(rules) != 3 || rules[0] != "DOMAIN,bind.v2net.cc,DIRECT" || rules[1] != "DOMAIN,example.com,DIRECT" || rules[2] != "MATCH,Proxy" {
		t.Fatalf("unexpected deduplicated rule order: %#v", rules)
	}
}

func TestSmartDNSDefaultConfigHijacksSystemDNSForControllerBootstrap(t *testing.T) {
	data, err := os.ReadFile("smartdns/default-config-smartdns.yaml")
	if err != nil {
		t.Fatalf("read SmartDNS default config: %v", err)
	}
	var config map[string]interface{}
	if err := yaml.Unmarshal(data, &config); err != nil {
		t.Fatalf("parse SmartDNS default config: %v", err)
	}
	dns, ok := config["dns"].(map[string]interface{})
	if !ok {
		t.Fatalf("SmartDNS default DNS section missing: %#v", config["dns"])
	}
	policy, ok := dns["nameserver-policy"].(map[string]interface{})
	if !ok {
		t.Fatalf("SmartDNS default nameserver-policy missing: %#v", dns["nameserver-policy"])
	}
	resolvers, ok := policy["bind.v2net.cc"].([]interface{})
	if !ok || len(resolvers) != 2 || resolvers[0] != "tls://223.5.5.5" || resolvers[1] != "tls://223.6.6.6" {
		t.Fatalf("controller domain must use independent DoT resolvers: %#v", policy["bind.v2net.cc"])
	}
	mode, ok := dns["fake-ip-filter-mode"].(string)
	if !ok || mode != "blacklist" {
		t.Fatalf("SmartDNS default must explicitly use Fake-IP blacklist mode: %#v", dns["fake-ip-filter-mode"])
	}
	filters, ok := dns["fake-ip-filter"].([]interface{})
	if !ok {
		t.Fatalf("SmartDNS default fake-ip-filter missing: %#v", dns["fake-ip-filter"])
	}
	for _, required := range []string{"v2net.cc", "*.v2net.cc", "+.v2net.cc", "bind.v2net.cc"} {
		found := false
		for _, raw := range filters {
			if raw == required {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("SmartDNS default must exclude controller domain from Fake-IP: %q missing in %#v", required, filters)
		}
	}
	tun, ok := config["tun"].(map[string]interface{})
	if !ok {
		t.Fatalf("SmartDNS default TUN section missing: %#v", config["tun"])
	}
	hijack, ok := tun["dns-hijack"].([]interface{})
	if !ok {
		t.Fatalf("SmartDNS default must hijack system DNS: %#v", tun["dns-hijack"])
	}
	for _, required := range []string{"any:53", "tcp://any:53"} {
		found := false
		for _, raw := range hijack {
			if raw == required {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("SmartDNS default DNS hijack missing %q: %#v", required, hijack)
		}
	}
}

func TestEnsureV2NetDNSBootstrapMigratesLegacyBroadPolicyToExactController(t *testing.T) {
	cfg := map[string]interface{}{
		"dns": map[string]interface{}{
			"nameserver-policy": map[string]interface{}{
				"+.v2net.cc": []interface{}{"tls://223.5.5.5", "tls://223.6.6.6"},
				"geosite:cn": "127.0.0.1:6054",
			},
		},
		"rules": []interface{}{
			"DOMAIN-SUFFIX,v2net.cc,DIRECT",
			"MATCH,PROXY",
		},
	}
	if !ensureV2NetDirectRule(cfg, "control.example.net") {
		t.Fatal("expected legacy broad direct rule to be replaced")
	}
	changed, err := ensureV2NetDNSBootstrap(cfg, "control.example.net")
	if err != nil || !changed {
		t.Fatalf("expected legacy DNS policy migration: changed=%v err=%v", changed, err)
	}
	dns := cfg["dns"].(map[string]interface{})
	policy := dns["nameserver-policy"].(map[string]interface{})
	if _, exists := policy["+.v2net.cc"]; exists {
		t.Fatalf("broad v2net.cc bootstrap policy survived migration: %#v", policy)
	}
	if got := fmt.Sprint(policy["control.example.net"]); got != fmt.Sprint([]interface{}{"tls://223.5.5.5", "tls://223.6.6.6"}) {
		t.Fatalf("exact controller bootstrap policy = %s", got)
	}
	if policy["geosite:cn"] != "127.0.0.1:6054" {
		t.Fatalf("existing domestic DNS policy was not preserved: %#v", policy)
	}
	rules := cfg["rules"].([]interface{})
	for _, raw := range rules {
		if raw == "DOMAIN-SUFFIX,v2net.cc,DIRECT" {
			t.Fatalf("broad controller direct bypass survived migration: %#v", rules)
		}
	}
	if rules[0] != "DOMAIN,control.example.net,DIRECT" {
		t.Fatalf("exact controller direct rule must precede all fallback rules: %#v", rules)
	}
}

func TestEnsureV2NetDNSBootstrapUsesDedicatedDoTAndIsIdempotent(t *testing.T) {
	cfg := map[string]interface{}{
		"dns": map[string]interface{}{
			"respect-rules": false,
			"fake-ip-filter-mode": "whitelist",
			"fake-ip-filter": []interface{}{"*.lan"},
			"nameserver": []interface{}{"127.0.0.1:6053"},
			"nameserver-policy": map[string]interface{}{
				"geosite:cn": "127.0.0.1:6054",
			},
		},
		"rules": []interface{}{
			"DOMAIN,bind.v2net.cc,DIRECT",
			"AND,((PROCESS-NAME,smartdns),(NETWORK,udp),(DST-PORT,53)),SMARTDNS-PROXY",
			"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,53)),SMARTDNS-PROXY",
			"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,853),(IP-CIDR,0.0.0.0/0)),node-a",
			"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,853),(IP-CIDR6,::/0)),node-a",
			"PROCESS-NAME,smartdns,PROXY",
			"IP-CIDR,223.5.5.5/32,DIRECT,no-resolve",
			"IP-CIDR,223.6.6.6/32,DIRECT,no-resolve",
			"IP-CIDR,1.12.12.12/32,DIRECT,no-resolve",
			"IP-CIDR,120.53.53.53/32,DIRECT,no-resolve",
			"IP-CIDR6,2400:3200::1/128,DIRECT,no-resolve",
			"IP-CIDR6,2400:3200:baba::1/128,DIRECT,no-resolve",
			"IP-CIDR,223.5.5.5/32,DIRECT,no-resolve",
			"MATCH,REJECT",
		},
	}
	changed, err := ensureV2NetDNSBootstrap(cfg)
	if err != nil {
		t.Fatalf("ensureV2NetDNSBootstrap: %v", err)
	}
	if !changed {
		t.Fatal("expected DNS bootstrap policy and direct routes to be installed")
	}
	dns := cfg["dns"].(map[string]interface{})
	policy := dns["nameserver-policy"].(map[string]interface{})
	resolvers, ok := policy["bind.v2net.cc"].([]interface{})
	if !ok || len(resolvers) != 2 || resolvers[0] != "tls://223.5.5.5" || resolvers[1] != "tls://223.6.6.6" {
		t.Fatalf("v2net.cc must use independent DoT resolvers: %#v", policy["bind.v2net.cc"])
	}
	if policy["geosite:cn"] != "127.0.0.1:6054" {
		t.Fatalf("existing DNS policy was not preserved: %#v", policy)
	}
	if dns["respect-rules"] != true {
		t.Fatalf("Mihomo DNS must respect proxy routing rules: respect-rules=%#v", dns["respect-rules"])
	}
	proxyBootstrap, ok := dns["proxy-server-nameserver"].([]interface{})
	if !ok || fmt.Sprint(proxyBootstrap) != fmt.Sprint([]interface{}{"tls://223.5.5.5", "tls://223.6.6.6"}) {
		t.Fatalf("respect-rules requires independent proxy hostname bootstrap resolvers: %#v", dns["proxy-server-nameserver"])
	}
	if dns["fake-ip-filter-mode"] != "blacklist" {
		t.Fatalf("controller hostname must not use Fake-IP: mode=%#v", dns["fake-ip-filter-mode"])
	}
	fakeIPFilter, ok := dns["fake-ip-filter"].([]interface{})
	if !ok {
		t.Fatalf("controller Fake-IP exclusions missing: %#v", dns["fake-ip-filter"])
	}
	for _, required := range []string{"v2net.cc", "*.v2net.cc", "+.v2net.cc", "bind.v2net.cc"} {
		found := false
		for _, raw := range fakeIPFilter {
			if raw == required { found = true; break }
		}
		if !found { t.Errorf("Fake-IP exclusion %q missing: %#v", required, fakeIPFilter) }
	}
	rules := cfg["rules"].([]interface{})
	want := []interface{}{
		"DOMAIN,bind.v2net.cc,DIRECT",
		"AND,((PROCESS-NAME,smartdns),(NETWORK,udp),(DST-PORT,53)),SMARTDNS-PROXY",
		"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,53)),SMARTDNS-PROXY",
		"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,853),(IP-CIDR,0.0.0.0/0)),node-a",
		"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,853),(IP-CIDR6,::/0)),node-a",
		"IP-CIDR,223.5.5.5/32,DIRECT,no-resolve",
		"IP-CIDR,223.6.6.6/32,DIRECT,no-resolve",
		"IP-CIDR,1.12.12.12/32,DIRECT,no-resolve",
		"IP-CIDR,120.53.53.53/32,DIRECT,no-resolve",
		"IP-CIDR6,2400:3200::1/128,DIRECT,no-resolve",
		"IP-CIDR6,2400:3200:baba::1/128,DIRECT,no-resolve",
		"PROCESS-NAME,smartdns,PROXY",
		"MATCH,REJECT",
	}
	if fmt.Sprint(rules) != fmt.Sprint(want) {
		t.Fatalf("bootstrap rules must preserve SmartDNS routing priority: got %#v want %#v", rules, want)
	}
	if changed, err := ensureV2NetDNSBootstrap(cfg); err != nil || changed {
		t.Fatalf("bootstrap normalization must be idempotent: changed=%v err=%v", changed, err)
	}
}

func TestSetCentralRouteExclusionsInstallsDNSBootstrapBeforeLookup(t *testing.T) {
	cfg := map[string]interface{}{
		"rules": []interface{}{"MATCH,REJECT"},
		"tun": map[string]interface{}{
			"enable": true,
			"route-exclude-address": []interface{}{},
		},
	}
	_, _, err := setCentralRouteExclusions(cfg, "not a valid controller URL")
	if err == nil {
		t.Fatal("expected invalid controller URL to fail resolution")
	}
	dns, ok := cfg["dns"].(map[string]interface{})
	if !ok {
		t.Fatalf("DNS bootstrap must be installed before controller DNS lookup: %#v", cfg["dns"])
	}
	policy, ok := dns["nameserver-policy"].(map[string]interface{})
	if !ok || fmt.Sprint(policy["bind.v2net.cc"]) != fmt.Sprint([]interface{}{"tls://223.5.5.5", "tls://223.6.6.6"}) {
		t.Fatalf("v2net.cc bootstrap policy missing after lookup failure: %#v", dns["nameserver-policy"])
	}
	rules := cfg["rules"].([]interface{})
	for _, required := range []string{
		"DOMAIN,bind.v2net.cc,DIRECT",
		"IP-CIDR,223.5.5.5/32,DIRECT,no-resolve",
		"IP-CIDR,223.6.6.6/32,DIRECT,no-resolve",
	} {
		found := false
		for _, raw := range rules {
			if raw == required {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("required controller bootstrap rule missing after DNS lookup failure: %s; rules=%#v", required, rules)
		}
	}
}

func TestAgentSyncErrorsPersistAcrossWebSocketSessions(t *testing.T) {
	clearAgentConfigSyncError()
	setAgentRouteSyncError("")
	t.Cleanup(func() {
		clearAgentConfigSyncError()
		setAgentRouteSyncError("")
	})

	configErr := errors.New("配置 SHA-256 不匹配")
	if got := recordAgentConfigSyncFailure(configErr); !errors.Is(got, configErr) {
		t.Fatalf("recordAgentConfigSyncFailure() = %v, want original error", got)
	}
	setAgentRouteSyncError("主控直连路由更新失败: DNS timeout")

	// A new WebSocket session reads the same process-level error state.
	configState, routeState := agentControlSyncErrors()
	if !strings.Contains(configState, "配置 SHA-256 不匹配") {
		t.Fatalf("config error was lost across reconnect: %q", configState)
	}
	if !strings.Contains(routeState, "DNS timeout") {
		t.Fatalf("route error was lost across reconnect: %q", routeState)
	}

	clearAgentConfigSyncError()
	configState, routeState = agentControlSyncErrors()
	if configState != "" {
		t.Fatalf("config error was not cleared after successful sync: %q", configState)
	}
	if routeState == "" {
		t.Fatal("clearing config error must not clear independent route error")
	}
	setAgentRouteSyncError("")
	configState, routeState = agentControlSyncErrors()
	if configState != "" || routeState != "" {
		t.Fatalf("sync errors remain after independent recovery: config=%q route=%q", configState, routeState)
	}
}

func TestApplyAgentControlErrorPreservesMihomoDiagnosticAndBoundsOutput(t *testing.T) {
	status := map[string]any{"last_error": "Mihomo API unavailable at /opt/s5m/data/config.yaml"}
	applyAgentControlError(status, "主控配置同步失败: token=private-token rejected by controller")
	got, ok := status["last_error"].(string)
	if !ok {
		t.Fatalf("last_error has unexpected type: %#v", status["last_error"])
	}
	if !strings.Contains(got, "主控配置同步失败") || !strings.Contains(got, "Mihomo:") {
		t.Fatalf("combined diagnostic lost one error source: %q", got)
	}
	for _, secret := range []string{"private-token", "/opt/s5m"} {
		if strings.Contains(got, secret) {
			t.Fatalf("combined diagnostic leaked %q: %q", secret, got)
		}
	}

	largeStatus := map[string]any{"last_error": strings.Repeat("M", 700)}
	applyAgentControlError(largeStatus, strings.Repeat("C", 700))
	bounded, _ := largeStatus["last_error"].(string)
	if len(bounded) > 704 {
		t.Fatalf("combined diagnostic exceeds safe 700-byte bound: %d", len(bounded))
	}
}

func TestSafeMihomoValidationDiagnosticRedactsQuotedCredentialsAndBearerTokens(t *testing.T) {
	input := `{"token":"secret with spaces","password":"value with \"quote\"","api_key":"key with spaces"} Authorization: Bearer bearer-secret`
	got := safeMihomoValidationDiagnostic([]byte(input))
	for _, secret := range []string{"secret with spaces", "value with", "quote", "key with spaces", "bearer-secret"} {
		if strings.Contains(got, secret) {
			t.Fatalf("diagnostic leaked sensitive value %q: %q", secret, got)
		}
	}
	if strings.Count(got, "[已隐藏]") < 4 {
		t.Fatalf("expected credential values and bearer token to be redacted: %q", got)
	}
}


func TestIsAgentAuthorizationRevoked(t *testing.T) {
	if !isAgentAuthorizationRevoked(fmt.Errorf("Agent authorization revoked: HTTP 401")) {
		t.Fatal("401 authorization failure must be recognized")
	}
	if !isAgentAuthorizationRevoked(fmt.Errorf("websocket: close 1000 (normal): Agent authorization revoked")) {
		t.Fatal("controller revocation close reason must be recognized")
	}
	if isAgentAuthorizationRevoked(fmt.Errorf("dial tcp: i/o timeout")) {
		t.Fatal("transient network errors must not be treated as revoked credentials")
	}
}

func TestClearRevokedAgentBindingRemovesOnlyLocalCredential(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MIHOMO_HOME", home)
	configPath := filepath.Join(home, "agent.json")
	if err := os.WriteFile(configPath, []byte(`{"central_url":"https://controller.example","token":"revoked-token"}`), 0600); err != nil {
		t.Fatal(err)
	}
	previousGeneration := agentBindingGeneration.Load()
	previousFailed := agentConnectionFailed.Load()
	agentConnectionFailed.Store(true)
	t.Cleanup(func() {
		agentBindingGeneration.Store(previousGeneration)
		agentConnectionFailed.Store(previousFailed)
	})
	cleared, err := clearRevokedAgentBinding(previousGeneration)
	if err != nil {
		t.Fatalf("clear revoked binding: %v", err)
	}
	if !cleared {
		t.Fatal("current revoked binding was unexpectedly treated as stale")
	}
	if _, err := os.Stat(configPath); !os.IsNotExist(err) {
		t.Fatalf("revoked credential file still exists, stat error = %v", err)
	}
	if agentBindingGeneration.Load() != previousGeneration+1 {
		t.Fatal("clearing revoked credentials must invalidate in-flight sessions")
	}
	if agentConnectionFailed.Load() {
		t.Fatal("connection error state must reset after revocation")
	}
}

func TestSafeAgentRegistrationFailureDiagnostics(t *testing.T) {
	tests := []struct { name string; status int; body string; want string }{
		{name:"dedicated token mismatch", status:http.StatusForbidden, body:"机器码或专属 Token 不匹配", want:"没有匹配的专属注册密钥"},
		{name:"global token not initialized", status:http.StatusInternalServerError, body:"主控台未初始化全局 Token", want:"尚未初始化 Agent 全局授权配置"},
		{name:"invalid machine code", status:http.StatusBadRequest, body:"机器码格式错误", want:"机器码格式无效"},
		{name:"unknown upstream body is not leaked", status:http.StatusForbidden, body:"secret=do-not-leak", want:"HTTP 403"},
		{name:"not found", status:http.StatusNotFound, body:"", want:"HTTP 404"},
		{name:"rate limited", status:http.StatusTooManyRequests, body:"Agent 注册请求过于频繁", want:"Retry-After"},
	}
	for _, tt := range tests { t.Run(tt.name, func(t *testing.T) {
		got := safeAgentRegistrationFailure(tt.status, []byte(tt.body))
		if !strings.Contains(got, tt.want) { t.Fatalf("diagnostic %q does not contain %q", got, tt.want) }
		if strings.Contains(got, "do-not-leak") { t.Fatalf("upstream body leaked: %q", got) }
	}) }
}

func TestRegistrationPageAllowsAllSafeControllerDiagnostics(t *testing.T) {
	page, err := os.ReadFile("index.html")
	if err != nil {
		t.Fatalf("read registration page: %v", err)
	}
	// safeAgentRegistrationFailure returns controlled, non-secret messages.
	// Keep all controller-originated diagnostics visible instead of rewriting
	// machine-code, initialization, or missing-endpoint errors as network timeouts.
	for _, want := range []string{
		"专属注册密钥|机器码格式|主控端|HTTP [1-5][0-9]{2}|HTTPS|TLS|连接主控端",
	} {
		if !strings.Contains(string(page), want) {
			t.Fatalf("registration page diagnostic allowlist is missing %q", want)
		}
	}
}

func TestRegistrationPageIgnoresStaleBindingStatusResponses(t *testing.T) {
	page, err := os.ReadFile("index.html")
	if err != nil { t.Fatalf("read registration page: %v", err) }
	content := string(page)
	for _, required := range []string{"let bindingStatusRevision = 0;", "const requestRevision = bindingStatusRevision;", "if (requestRevision !== bindingStatusRevision) return;", "bindingStatusRefreshQueued = true;", "bindingStatusRevision++;"} {
		if !strings.Contains(content, required) { t.Fatalf("registration page missing stale-response guard %q", required) }
	}
}

func TestRegistrationPageShowsConnectingImmediatelyAfterBind(t *testing.T) {
	page, err := os.ReadFile("index.html")
	if err != nil {
		t.Fatalf("read registration page: %v", err)
	}
	if !strings.Contains(string(page), "setStatus('', '绑定成功，正在连接主控端…')") {
		t.Fatal("successful registration must immediately show connecting instead of retaining a stale offline state")
	}
}

func TestRegistrationPageDisablesCaching(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	serveAgentRegistrationPage(rec, req)
	if got := rec.Header().Get("Cache-Control"); got != "no-store, no-cache, must-revalidate, max-age=0" { t.Fatalf("Cache-Control = %q", got) }
	if got := rec.Header().Get("Pragma"); got != "no-cache" { t.Fatalf("Pragma = %q", got) }
	if got := rec.Header().Get("Expires"); got != "0" { t.Fatalf("Expires = %q", got) }
}


func TestReadManagedRouteCIDRsRejectsUntrustedJournalState(t *testing.T) {
	t.Run("accepts only canonical host routes", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("MIHOMO_HOME", dir)
		if err := writeManagedRouteCIDRs([]string{"198.51.100.10/32", "2001:db8::10/128"}); err != nil {
			t.Fatalf("writeManagedRouteCIDRs: %v", err)
		}
		got := readManagedRouteCIDRs()
		if len(got) != 2 || !got["198.51.100.10/32"] || !got["2001:db8::10/128"] {
			t.Fatalf("readManagedRouteCIDRs() = %#v, want canonical IPv4 and IPv6 host routes", got)
		}
	})

	t.Run("rejects broad route", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("MIHOMO_HOME", dir)
		path := managedRouteCIDRsPath()
		if err := os.WriteFile(path, []byte(`["0.0.0.0/0"]`), 0600); err != nil {
			t.Fatal(err)
		}
		if got := readManagedRouteCIDRs(); len(got) != 0 {
			t.Fatalf("broad route journal must be ignored, got %#v", got)
		}
	})

	t.Run("rejects symlink", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("MIHOMO_HOME", dir)
		target := filepath.Join(dir, "outside.json")
		if err := os.WriteFile(target, []byte(`["198.51.100.10/32"]`), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, managedRouteCIDRsPath()); err != nil {
			t.Fatal(err)
		}
		if got := readManagedRouteCIDRs(); len(got) != 0 {
			t.Fatalf("symlink journal must be ignored, got %#v", got)
		}
	})

	t.Run("rejects oversized journal", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("MIHOMO_HOME", dir)
		data := []byte("[" + strings.Repeat(" ", managedRouteCIDRsMaxBytes) + "]")
		if err := os.WriteFile(managedRouteCIDRsPath(), data, 0600); err != nil {
			t.Fatal(err)
		}
		if got := readManagedRouteCIDRs(); len(got) != 0 {
			t.Fatalf("oversized journal must be ignored, got %#v", got)
		}
	})

	t.Run("rejects overly permissive file mode", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("MIHOMO_HOME", dir)
		path := managedRouteCIDRsPath()
		if err := os.WriteFile(path, []byte(`["198.51.100.10/32"]`), 0644); err != nil {
			t.Fatal(err)
		}
		if got := readManagedRouteCIDRs(); len(got) != 0 {
			t.Fatalf("overly permissive journal must be ignored, got %#v", got)
		}
	})
}


func TestWriteManagedRouteCIDRsRejectsUnboundedOrBroadRoutes(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MIHOMO_HOME", dir)
	if err := writeManagedRouteCIDRs([]string{"0.0.0.0/0"}); err == nil {
		t.Fatal("writer must reject a broad route")
	}
	values := make([]string, managedRouteCIDRsMaxEntries+1)
	for i := range values {
		values[i] = fmt.Sprintf("198.51.100.%d/32", i+1)
	}
	if err := writeManagedRouteCIDRs(values); err == nil {
		t.Fatal("writer must reject more than the bounded number of host routes")
	}
}


func TestAgentHTTPServerHasBoundedTimeoutsAndHeaders(t *testing.T) {
	server := newAgentHTTPServer(http.NewServeMux())
	if server.ReadHeaderTimeout <= 0 || server.ReadTimeout <= 0 ||
		server.WriteTimeout <= 0 || server.IdleTimeout <= 0 || server.MaxHeaderBytes <= 0 {
		t.Fatalf("Agent HTTP server limits are not configured: %#v", server)
	}
	if server.ReadHeaderTimeout != 5*time.Second || server.ReadTimeout != 15*time.Second ||
		server.WriteTimeout != 20*time.Second || server.IdleTimeout != 60*time.Second ||
		server.MaxHeaderBytes != 16<<10 {
		t.Fatalf("Agent HTTP server limits changed unexpectedly: %#v", server)
	}
}

func TestRunAgentConnectionAttemptDoesNotGateWebSocketOnHTTPProbe(t *testing.T) {
	generation := agentBindingGeneration.Load()
	probeErr := fmt.Errorf("health endpoint temporarily unavailable")
	websocketErr := fmt.Errorf("websocket handshake failed")
	probeCalled := false
	sessionCalled := false
	attempted, err := runAgentConnectionAttempt(
		Config{CentralURL: "https://controller.example", Token: "test-token"},
		generation,
		func(Config) error {
			if !sessionCalled {
				t.Fatal("HTTP health probe must not run before the WebSocket attempt")
			}
			probeCalled = true
			return probeErr
		},
		func(cfg Config, gotGeneration uint64) error {
			sessionCalled = true
			if cfg.CentralURL != "https://controller.example" || cfg.Token != "test-token" {
				t.Fatalf("session received unexpected config: %#v", cfg)
			}
			if gotGeneration != generation {
				t.Fatalf("session generation = %d, want %d", gotGeneration, generation)
			}
			return websocketErr
		},
	)
	if !attempted {
		t.Fatal("current binding generation must attempt WebSocket")
	}
	if !errors.Is(err, websocketErr) {
		t.Fatalf("returned error = %v, want WebSocket error %v", err, websocketErr)
	}
	if !sessionCalled || !probeCalled {
		t.Fatalf("sessionCalled=%v probeCalled=%v, want both true", sessionCalled, probeCalled)
	}
}


func TestRunAgentConnectionAttemptIgnoresFailureFromSupersededBinding(t *testing.T) {
	previousGeneration := agentBindingGeneration.Load()
	agentBindingGeneration.Store(previousGeneration + 1)
	generation := agentBindingGeneration.Load()
	t.Cleanup(func() { agentBindingGeneration.Store(previousGeneration) })
	probeCalled := false
	attempted, err := runAgentConnectionAttempt(
		Config{CentralURL: "https://old-controller.example", Token: "old-token"},
		generation,
		func(Config) error {
			probeCalled = true
			return fmt.Errorf("old binding probe failure")
		},
		func(Config, uint64) error {
			// Simulate a rebind closing this in-flight session.
			agentBindingGeneration.Add(1)
			return fmt.Errorf("old WebSocket session closed during rebind")
		},
	)
	if attempted || err != nil {
		t.Fatalf("superseded session result = attempted:%v err:%v, want false,nil", attempted, err)
	}
	if probeCalled {
		t.Fatal("superseded session must not run diagnostics against old credentials")
	}
}

func TestMarkAgentBindingCommittedClearsStaleConnectionFailure(t *testing.T) {
	previousGeneration := agentBindingGeneration.Load()
	previousFailed := agentConnectionFailed.Load()
	previousConnected := agentConnected.Load()
	agentActiveWSMu.Lock()
	previousConn := agentActiveWSConn
	agentActiveWSConn = nil
	agentActiveWSMu.Unlock()
	agentConnectionFailed.Store(true)
	t.Cleanup(func() {
		agentBindingGeneration.Store(previousGeneration)
		agentConnectionFailed.Store(previousFailed)
		agentConnected.Store(previousConnected)
		agentActiveWSMu.Lock()
		agentActiveWSConn = previousConn
		agentActiveWSMu.Unlock()
	})
	markAgentBindingCommitted()
	if agentBindingGeneration.Load() != previousGeneration+1 {
		t.Fatal("committing a new binding must invalidate previous connection attempts")
	}
	if agentConnectionFailed.Load() {
		t.Fatal("committing a new binding must clear stale connection failure state")
	}
	if agentConnected.Load() {
		t.Fatal("new binding must not be reported connected before WebSocket welcome")
	}
	if markAgentConnectionFailed(previousGeneration) {
		t.Fatal("failure from the superseded binding must not overwrite the new binding state")
	}
	if agentConnectionFailed.Load() {
		t.Fatal("stale session failure unexpectedly marked the new binding offline")
	}
	currentGeneration := agentBindingGeneration.Load()
	if !markAgentConnectionFailed(currentGeneration) || !agentConnectionFailed.Load() {
		t.Fatal("failure from the current binding must remain visible")
	}
}

func TestTryLockAgentBindRejectsConcurrentRequests(t *testing.T) {
	unlock, ok := tryLockAgentBind()
	if !ok {
		t.Fatal("first bind lock acquisition failed")
	}
	defer unlock()
	if _, ok := tryLockAgentBind(); ok {
		t.Fatal("concurrent bind lock acquisition should be rejected")
	}
}

func TestLoadOrCreateMachineIDRejectsSymlinkedFallback(t *testing.T) {
	dir := t.TempDir()
	systemPath := filepath.Join(dir, "missing-machine-id")
	target := filepath.Join(dir, "outside-id")
	storagePath := filepath.Join(dir, "data", "machine-id")
	if err := os.MkdirAll(filepath.Dir(storagePath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("0123456789abcdef0123456789abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, storagePath); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateMachineID(systemPath, storagePath); err == nil {
		t.Fatal("expected symlinked fallback machine ID to be rejected")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "0123456789abcdef0123456789abcdef\n" {
		t.Fatalf("symlink target was unexpectedly changed: %q", got)
	}
}

func TestLoadOrCreateMachineIDFallbackConcurrentCallersShareIdentity(t *testing.T) {
	dir := t.TempDir()
	systemPath := filepath.Join(dir, "missing-machine-id")
	storagePath := filepath.Join(dir, "data", "machine-id")
	const callers = 24
	ids := make([]string, callers)
	errs := make([]error, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			ids[index], errs[index] = loadOrCreateMachineID(systemPath, storagePath)
		}(i)
	}
	wg.Wait()
	for i := range ids {
		if errs[i] != nil {
			t.Fatalf("caller %d failed: %v", i, errs[i])
		}
		if ids[i] != ids[0] {
			t.Fatalf("concurrent caller %d received machine ID %q, first caller received %q", i, ids[i], ids[0])
		}
	}
	data, err := os.ReadFile(storagePath)
	if err != nil {
		t.Fatal(err)
	}
	if ids[0] != string(data[:16]) {
		t.Fatalf("returned ID %q does not match persisted identity %q", ids[0], data)
	}
}


func TestCommitRouteConfigDetectsPostRenameDurabilityFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	candidate := []byte("tun:\\n  route-exclude-address: [198.51.100.20/32]\\n")
	injected := errors.New("injected directory fsync failure after rename")
	committed, err := commitRouteConfig(path, candidate, func(path string, data []byte, mode os.FileMode) error {
		if err := os.WriteFile(path, data, mode); err != nil {
			return err
		}
		return injected
	})
	if !errors.Is(err, injected) {
		t.Fatalf("expected injected durability error, got %v", err)
	}
	if !committed {
		t.Fatal("visible candidate after rename must be reported as committed so caller can roll back")
	}
	got, readErr := os.ReadFile(path)
	if readErr != nil || string(got) != string(candidate) {
		t.Fatalf("candidate file = %q, err=%v", got, readErr)
	}
}

func TestCommitRouteConfigReportsPreRenameFailureAsNotCommitted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	old := []byte("old-config")
	candidate := []byte("new-config")
	if err := os.WriteFile(path, old, 0600); err != nil { t.Fatal(err) }
	injected := errors.New("injected temporary-file write failure")
	committed, err := commitRouteConfig(path, candidate, func(string, []byte, os.FileMode) error {
		return injected
	})
	if !errors.Is(err, injected) { t.Fatalf("expected injected error, got %v", err) }
	if committed { t.Fatal("candidate must not be reported committed when old file remains visible") }
	got, readErr := os.ReadFile(path)
	if readErr != nil || string(got) != string(old) {
		t.Fatalf("original config changed after pre-rename failure: got=%q err=%v", got, readErr)
	}
}


func TestEnsureMihomoRuntimeVersionSkipsRestartWhenAlreadyHealthy(t *testing.T) {
	restarts, healthChecks, rollbacks := 0, 0, 0
	err := ensureMihomoRuntimeVersion(
		func() error { return nil },
		func() error { restarts++; return nil },
		func() error { healthChecks++; return nil },
		func() error { rollbacks++; return nil },
	)
	if err != nil || restarts != 0 || healthChecks != 0 || rollbacks != 0 {
		t.Fatalf("already healthy runtime: err=%v restarts=%d health=%d rollbacks=%d", err, restarts, healthChecks, rollbacks)
	}
}

func TestEnsureMihomoRuntimeVersionRestartsAfterInterruptedInstall(t *testing.T) {
	restarts, healthChecks, rollbacks := 0, 0, 0
	err := ensureMihomoRuntimeVersion(
		func() error { return fmt.Errorf("running API still reports old version") },
		func() error { restarts++; return nil },
		func() error { healthChecks++; return nil },
		func() error { rollbacks++; return nil },
	)
	if err != nil || restarts != 1 || healthChecks != 1 || rollbacks != 0 {
		t.Fatalf("interrupted install recovery: err=%v restarts=%d health=%d rollbacks=%d", err, restarts, healthChecks, rollbacks)
	}
}

func TestEnsureMihomoRuntimeVersionRollsBackWhenRecoveryHealthFails(t *testing.T) {
	restarts, healthChecks, rollbacks := 0, 0, 0
	err := ensureMihomoRuntimeVersion(
		func() error { return fmt.Errorf("running API unavailable") },
		func() error { restarts++; return nil },
		func() error { healthChecks++; return fmt.Errorf("target version never became healthy") },
		func() error { rollbacks++; return nil },
	)
	if err == nil || restarts != 1 || healthChecks != 1 || rollbacks != 1 {
		t.Fatalf("failed recovery: err=%v restarts=%d health=%d rollbacks=%d", err, restarts, healthChecks, rollbacks)
	}
}

func TestDecodeAgentWSJSONStrictRejectsAmbiguousAndUnknownContractFields(t *testing.T) {
	type configResponse struct {
		Type            string                              `json:"type"`
		ID              string                              `json:"id"`
		IngressContract *smartDNSPerClientIngressContract    `json:"ingress_contract,omitempty"`
	}
	tests := []struct {
		name string
		data string
	}{
		{
			name: "duplicate top-level type",
			data: `{"type":"config.sync","type":"config.unchanged","id":"cfg-1"}`,
		},
		{
			name: "duplicate nested readiness",
			data: `{"type":"config.sync","id":"cfg-1","ingress_contract":{"version":1,"ready":true,"ready":false,"ipv4_address":"172.31.10.2","ipv6_address":"","client_cidrs":["192.168.50.0/24"],"mappings":[]}}`,
		},
		{
			name: "case-insensitive alias for nested readiness",
			data: `{"type":"config.sync","id":"cfg-1","ingress_contract":{"version":1,"ready":true,"Ready":false,"ipv4_address":"172.31.10.2","ipv6_address":"","client_cidrs":["192.168.50.0/24"],"mappings":[]}}`,
		},
		{
			name: "Unicode case-fold alias for ingress contract",
			data: `{"type":"config.sync","id":"cfg-1","ingress_contract":{"version":1,"ready":true,"ipv4_address":"172.31.10.2","ipv6_address":"","client_cidrs":["192.168.50.0/24"],"mappings":[]},"ingre\u017Fs_contract":null}`,
		},
		{
			name: "noncanonical top-level field spelling",
			data: `{"Type":"config.sync","id":"cfg-1"}`,
		},
		{
			name: "unknown nested contract field",
			data: `{"type":"config.sync","id":"cfg-1","ingress_contract":{"version":1,"ready":true,"ipv4_address":"172.31.10.2","ipv6_address":"","client_cidrs":["192.168.50.0/24"],"mappings":[],"allow_public_dns":true}}`,
		},
		{
			name: "unknown nested mapping field",
			data: `{"type":"config.sync","id":"cfg-1","ingress_contract":{"version":1,"ready":true,"ipv4_address":"172.31.10.2","ipv6_address":"","client_cidrs":["192.168.50.0/24"],"mappings":[{"client_cidr":"192.168.50.0/24","proxy_name":"proxy-a","listener_name":"s5m-smartdns-16001","listener_address":"127.0.0.1","listener_port":16001,"public_bind":true}]}}`,
		},
		{
			name: "unknown top-level instruction field",
			data: `{"type":"config.sync","id":"cfg-1","skip_ingress_attestation":true}`,
		},
		{
			name: "trailing second JSON value",
			data: `{"type":"config.sync","id":"cfg-1"} {}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var response configResponse
			if err := decodeAgentWSJSONStrict([]byte(tt.data), &response); err == nil {
				t.Fatal("strict WebSocket decoder accepted ambiguous or unknown instruction data")
			}
		})
	}
}

func TestDecodeAgentWSJSONStrictAcceptsContractBoundConfigResponse(t *testing.T) {
	type configResponse struct {
		Type            string                           `json:"type"`
		ID              string                           `json:"id"`
		IngressContract *smartDNSPerClientIngressContract `json:"ingress_contract,omitempty"`
	}
	data := []byte(`{"type":"config.sync","id":"cfg-1","ingress_contract":{"version":1,"mapping_version":2,"ready":true,"ipv4_address":"172.31.10.2","ipv6_address":"","client_cidrs":["192.168.50.0/24"],"mappings":[{"client_cidr":"192.168.50.0/24","family":"ipv4","group_name":"s5m-smartdns-group-16001-26001","proxy_name":"proxy-v4","listener_name":"s5m-smartdns-ipv4-16001","listener_address":"127.0.0.1","listener_port":16001},{"client_cidr":"192.168.50.0/24","family":"ipv6","group_name":"s5m-smartdns-group-16001-26001","proxy_name":"proxy-v6","listener_name":"s5m-smartdns-ipv6-26001","listener_address":"127.0.0.1","listener_port":26001}]}}`)
	var response configResponse
	if err := decodeAgentWSJSONStrict(data, &response); err != nil {
		t.Fatalf("valid contract-bound config response rejected: %v", err)
	}
	if response.Type != "config.sync" || response.ID != "cfg-1" || response.IngressContract == nil ||
		response.IngressContract.Version != smartDNSPerClientIngressContractVersion ||
		response.IngressContract.MappingVersion != smartDNSPerClientMappingContractVersion ||
		len(response.IngressContract.Mappings) != 2 ||
		response.IngressContract.Mappings[0].ListenerPort != 16001 ||
		response.IngressContract.Mappings[1].ListenerPort != 26001 {
		t.Fatalf("strict decoder did not preserve the contract: %+v", response)
	}
}

func TestDecodeAgentWSJSONStrictRejectsUnknownCommandInstructionFields(t *testing.T) {
	var envelope struct {
		Type    string        `json:"type"`
		ID      string        `json:"id"`
		Command *agentCommand `json:"command"`
	}
	data := []byte(`{"type":"command.deliver","id":"poll-1","command":{"id":"cmd-1","type":"configure_smartdns","config":"bind 127.0.0.1:6053","unexpected_runtime_override":true}}`)
	if err := decodeAgentWSJSONStrict(data, &envelope); err == nil {
		t.Fatal("strict WebSocket decoder accepted an unknown command instruction field")
	}
}



func TestMihomoReleaseRedirectPolicy(t *testing.T) {
	allowed := []string{
		"https://github.com/MetaCubeX/mihomo/releases/download/v1.19.20/asset.gz",
		"https://release-assets.githubusercontent.com/asset",
		"https://objects.githubusercontent.com/asset",
		"https://release-assets.githubusercontent.com:443/asset",
	}
	for _, target := range allowed {
		req, err := http.NewRequest(http.MethodGet, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := mihomoReleaseRedirectPolicy(req, []*http.Request{{}}); err != nil {
			t.Errorf("allowed redirect %q rejected: %v", target, err)
		}
	}
	rejected := []string{
		"http://release-assets.githubusercontent.com/asset",
		"https://evil.example/asset",
		"https://user@release-assets.githubusercontent.com/asset",
		"https://release-assets.githubusercontent.com:444/asset",
		"https://release-assets.githubusercontent.com/asset#fragment",
	}
	for _, target := range rejected {
		req, err := http.NewRequest(http.MethodGet, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := mihomoReleaseRedirectPolicy(req, []*http.Request{{}}); err == nil {
			t.Errorf("unsafe redirect %q accepted", target)
		}
	}
	req, err := http.NewRequest(http.MethodGet, allowed[1], nil)
	if err != nil {
		t.Fatal(err)
	}
	via := make([]*http.Request, 5)
	if err := mihomoReleaseRedirectPolicy(req, via); err == nil {
		t.Fatal("redirect chain beyond five requests must be rejected")
	}
}

func TestDownloadMihomoAssetRetriesEOF(t *testing.T) {
	var calls atomic.Int32
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			return nil, io.EOF
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("complete-asset")), Request: req}, nil
	})}
	var delays []time.Duration
	data, err := downloadMihomoAsset(client, newMihomoDownloadTestRequest(t), 3, func(d time.Duration) { delays = append(delays, d) })
	if err != nil {
		t.Fatalf("downloadMihomoAsset() error = %v", err)
	}
	if string(data) != "complete-asset" {
		t.Fatalf("downloaded bytes = %q", data)
	}
	if calls.Load() != 2 || len(delays) != 1 || delays[0] != time.Second {
		t.Fatalf("calls=%d delays=%v, want 2 calls and 1s backoff", calls.Load(), delays)
	}
}

func TestDownloadMihomoAssetRetriesPartialBodyEOF(t *testing.T) {
	var calls atomic.Int32
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: &errorAfterReader{reader: strings.NewReader("partial"), err: io.ErrUnexpectedEOF}, Request: req}, nil
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("complete")), Request: req}, nil
	})}
	data, err := downloadMihomoAsset(client, newMihomoDownloadTestRequest(t), 2, func(time.Duration) {})
	if err != nil {
		t.Fatalf("downloadMihomoAsset() error = %v", err)
	}
	if string(data) != "complete" || calls.Load() != 2 {
		t.Fatalf("data=%q calls=%d, want complete body after retry", data, calls.Load())
	}
}

func TestDownloadMihomoAssetRetries429AndHonorsRetryAfter(t *testing.T) {
	var calls atomic.Int32
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			header := make(http.Header)
			header.Set("Retry-After", "3")
			return &http.Response{StatusCode: http.StatusTooManyRequests, Header: header, Body: io.NopCloser(strings.NewReader("rate limited")), Request: req}, nil
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("asset")), Request: req}, nil
	})}
	var delay time.Duration
	data, err := downloadMihomoAsset(client, newMihomoDownloadTestRequest(t), 2, func(d time.Duration) { delay = d })
	if err != nil {
		t.Fatalf("downloadMihomoAsset() error = %v", err)
	}
	if string(data) != "asset" || calls.Load() != 2 || delay != 3*time.Second {
		t.Fatalf("data=%q calls=%d delay=%s", data, calls.Load(), delay)
	}
}

func TestDownloadMihomoAssetDoesNotRetryPermanentHTTPError(t *testing.T) {
	var calls atomic.Int32
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		return &http.Response{StatusCode: http.StatusNotFound, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("not found")), Request: req}, nil
	})}
	_, err := downloadMihomoAsset(client, newMihomoDownloadTestRequest(t), 4, func(time.Duration) {})
	if err == nil || calls.Load() != 1 {
		t.Fatalf("error=%v calls=%d, want permanent HTTP error without retry", err, calls.Load())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type errorAfterReader struct {
	reader io.Reader
	err error
}

func (r *errorAfterReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	if err == io.EOF {
		return 0, r.err
	}
	return n, err
}

func (r *errorAfterReader) Close() error { return nil }

func newMihomoDownloadTestRequest(t *testing.T) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "https://example.invalid/asset", nil)
	if err != nil {
		t.Fatalf("create Mihomo download test request: %v", err)
	}
	return req
}

func TestMergeConfigWithCentralURLFailsClosedWhenRouteExclusionCannotBeResolved(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MIHOMO_HOME", home)
	t.Setenv("S5M_ROUTEROS", "1")

	oldConfig := []byte(`secret: old-secret
tun:
  enable: true
dns:
  enable: true
rules:
  - MATCH,REJECT
`)
	newConfig := []byte(`secret: incoming-secret
tun:
  enable: true
dns:
  enable: true
rules:
  - MATCH,REJECT
`)
	mainPath := mihomoConfigPath()
	if err := os.WriteFile(mainPath, oldConfig, 0600); err != nil {
		t.Fatal(err)
	}

	changed, err := mergeConfigWithCentralURL(newConfig, "not a valid controller URL")
	if err == nil || changed {
		t.Fatalf("unresolvable controller route exclusion must fail closed: changed=%v err=%v", changed, err)
	}
	got, readErr := os.ReadFile(mainPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(got) != string(oldConfig) {
		t.Fatalf("route exclusion failure replaced the active config:\\n%s", got)
	}
	if _, statErr := os.Stat(mainPath + ".tmp"); !os.IsNotExist(statErr) {
		t.Fatalf("route exclusion failure left a candidate file: stat err=%v", statErr)
	}
}

func TestMergeConfigFailsClosedWhenGeoIPBootstrapValidationFails(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MIHOMO_HOME", home)
	t.Setenv("S5M_ROUTEROS", "1")
	binDir := filepath.Join(home, "bin")
	if err := os.MkdirAll(binDir, 0700); err != nil { t.Fatal(err) }
	fakeMihomo := filepath.Join(binDir, "mihomo")
	script := "#!/bin/sh\necho \"can't initial GeoIP: can't download MMDB: EOF\" >&2\nexit 1\n"
	if err := os.WriteFile(fakeMihomo, []byte(script), 0700); err != nil { t.Fatal(err) }

	oldConfig := []byte(`secret: old-secret
tun:
  enable: true
dns:
  enable: true
rules:
  - MATCH,REJECT
`)
	newConfig := []byte(`secret: incoming-secret
tun:
  enable: true
dns:
  enable: true
fallback-filter:
  geoip: true
  geoip-code: CN
rules:
  - DOMAIN,example.test,REJECT
  - MATCH,REJECT
`)
	mainPath := mihomoConfigPath()
	if err := os.WriteFile(mainPath, oldConfig, 0600); err != nil { t.Fatal(err) }

	changed, err := mergeConfig(newConfig)
	if err == nil || changed {
		t.Fatalf("MMDB validation failure must fail closed: changed=%v err=%v", changed, err)
	}
	got, readErr := os.ReadFile(mainPath)
	if readErr != nil { t.Fatal(readErr) }
	if string(got) != string(oldConfig) {
		t.Fatalf("failed validation replaced the active config:\n%s", got)
	}
	if _, statErr := os.Stat(mainPath + ".tmp"); !os.IsNotExist(statErr) {
		t.Fatalf("failed validation left a candidate file: stat err=%v", statErr)
	}
}


func TestValidateMihomoRouteConfigStopsHungValidator(t *testing.T) {
	home := t.TempDir()
	binary := filepath.Join(home, "mihomo")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nexec sleep 5\n"), 0700); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	_, err := validateMihomoRouteConfig(binary, home, filepath.Join(home, "config.yaml"), 50*time.Millisecond)
	if err == nil {
		t.Fatal("hung Mihomo validator unexpectedly succeeded")
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("hung validator was not stopped promptly: %s", elapsed)
	}
}


func TestClassifyAgentConnectionFailureSeparatesHTTPAndWebSocket(t *testing.T) {
	cases := []struct {
		name string
		sessionErr error
		probeErr error
		wantStage string
		wantChecked bool
		wantReachable bool
	}{
		{name: "DNS failure", sessionErr: errors.New("WebSocket 连接失败: lookup central.example: no such host"), probeErr: errors.New("lookup central.example: no such host"), wantStage: "dns", wantChecked: true},
		{name: "TLS failure", sessionErr: errors.New("TLS handshake: x509: certificate signed by unknown authority"), probeErr: errors.New("TLS handshake failed"), wantStage: "tls", wantChecked: true},
		{name: "network failure", sessionErr: errors.New("dial tcp: i/o timeout"), probeErr: errors.New("dial tcp: i/o timeout"), wantStage: "network", wantChecked: true},
		{name: "HTTP reachable but websocket route missing", sessionErr: errors.New("WebSocket 握手失败：HTTP 404"), wantStage: "websocket_endpoint", wantChecked: true, wantReachable: true},
		{name: "authorization rejected", sessionErr: errors.New("WebSocket 握手失败：HTTP 403"), wantStage: "authorization", wantChecked: true, wantReachable: true},
		{name: "authorization status outranks health probe failure", sessionErr: errors.New("WebSocket 握手失败：HTTP 403"), probeErr: errors.New("health probe timeout"), wantStage: "authorization", wantChecked: true},
		{name: "controller upstream error", sessionErr: errors.New("WebSocket 握手失败：HTTP 502"), wantStage: "controller_upstream", wantChecked: true, wantReachable: true},
		{name: "protocol failure", sessionErr: errors.New("WebSocket 协议版本或欢迎消息无效"), wantStage: "websocket_protocol", wantChecked: true, wantReachable: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stage, _, checked, reachable := classifyAgentConnectionFailure(tc.sessionErr, tc.probeErr)
			if stage != tc.wantStage || checked != tc.wantChecked || reachable != tc.wantReachable {
				t.Fatalf("classification=(%q,%v,%v), want (%q,%v,%v)", stage, checked, reachable, tc.wantStage, tc.wantChecked, tc.wantReachable)
			}
		})
	}
}


func TestAgentManagedRollbackDigestsMatchSkipsUnmanagedSmartDNS(t *testing.T) {
	mihomoHash := strings.Repeat("a", 64)
	localSmartDNSHash := strings.Repeat("b", 64)
	managedSmartDNSHash := strings.Repeat("c", 64)
	cases := []struct {
		name string
		observedSmartDNS string
		lastKnownGoodSmartDNS string
		want bool
	}{
		{name: "Agent-local SmartDNS is not part of LKG", observedSmartDNS: localSmartDNSHash, lastKnownGoodSmartDNS: "", want: true},
		{name: "managed SmartDNS LKG must match", observedSmartDNS: managedSmartDNSHash, lastKnownGoodSmartDNS: managedSmartDNSHash, want: true},
		{name: "managed SmartDNS mismatch fails verification", observedSmartDNS: localSmartDNSHash, lastKnownGoodSmartDNS: managedSmartDNSHash, want: false},
		{name: "missing managed SmartDNS bytes fail verification", observedSmartDNS: "", lastKnownGoodSmartDNS: managedSmartDNSHash, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := agentManagedRollbackDigestsMatch(mihomoHash, tc.observedSmartDNS, mihomoHash, tc.lastKnownGoodSmartDNS)
			if got != tc.want { t.Fatalf("rollback digest match=%v, want %v", got, tc.want) }
		})
	}
}

func TestRunAgentConnectionAttemptDropsFailureWhenBindingChangesDuringProbe(t *testing.T) {
	previousGeneration := agentBindingGeneration.Load()
	defer agentBindingGeneration.Store(previousGeneration)
	const generation = uint64(9001)
	agentBindingGeneration.Store(generation)
	setAgentConnectionDiagnostic("", "", false, false)
	keep, err := runAgentConnectionAttempt(
		Config{}, generation,
		func(Config) error {
			agentBindingGeneration.Store(generation + 1)
			return nil
		},
		func(Config, uint64) error { return errors.New("agent authorization revoked") },
	)
	if keep || err != nil {
		t.Fatalf("stale connection attempt result=(%v,%v), want (false,nil)", keep, err)
	}
	stage, _, checked, _ := readAgentConnectionDiagnostic()
	if stage != "" || checked {
		t.Fatalf("stale diagnostic was published: stage=%q checked=%v", stage, checked)
	}
}


func TestClearRevokedAgentBindingPreservesNewerBinding(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MIHOMO_HOME", home)
	configPath := filepath.Join(home, "agent.json")
	config := []byte(`{"central_url":"https://new-controller.example","token":"new-binding-token"}`)
	if err := os.WriteFile(configPath, config, 0600); err != nil {
		t.Fatal(err)
	}

	previousGeneration := agentBindingGeneration.Load()
	defer agentBindingGeneration.Store(previousGeneration)
	const staleGeneration = uint64(9100)
	agentBindingGeneration.Store(staleGeneration + 1)

	cleared, err := clearRevokedAgentBinding(staleGeneration)
	if err != nil {
		t.Fatalf("stale cleanup returned error: %v", err)
	}
	if cleared {
		t.Fatal("stale cleanup unexpectedly reported credentials cleared")
	}
	got, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("new binding credentials were removed: %v", err)
	}
	if string(got) != string(config) {
		t.Fatalf("new binding credentials changed: got %q, want %q", got, config)
	}
	if gotGeneration := agentBindingGeneration.Load(); gotGeneration != staleGeneration+1 {
		t.Fatalf("binding generation changed during stale cleanup: got %d", gotGeneration)
	}
}


func TestAgentControlPlaneResolverLookupUsesConfiguredIndependentDNS(t *testing.T) {
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	queries := make(chan struct{}, 2)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buffer := make([]byte, 1500)
		for {
			n, address, readErr := listener.ReadFrom(buffer)
			if readErr != nil {
				return
			}
			query := append([]byte(nil), buffer[:n]...)
			select {
			case queries <- struct{}{}:
			default:
			}
			if len(query) < 12 {
				continue
			}
			// Return a valid NXDOMAIN response. The test only needs to prove
			// that Go's resolver sent its query to the Mihomo listener.
			query[2] = 0x81
			query[3] = 0x83
			for i := 6; i < 12; i++ {
				query[i] = 0
			}
			_, _ = listener.WriteTo(query, address)
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-done
	})

	t.Setenv("S5M_ROUTEROS", "0")
	t.Setenv("S5M_CONTROL_DNS", "")
	t.Setenv("S5M_ROUTEROS_CONTROL_DNS", listener.LocalAddr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, lookupErr := agentControlPlaneResolver().LookupIP(ctx, "ip", "bind.v2net.cc")
	if lookupErr == nil {
		t.Fatal("expected independent test DNS listener to return NXDOMAIN")
	}
	select {
	case <-queries:
	case <-ctx.Done():
		t.Fatal("Agent resolver did not send a DNS query to the configured independent resolver")
	}
}


func TestAgentControlPlaneDNSAddressDefaultsToPlatformResolver(t *testing.T) {
	t.Setenv("S5M_CONTROL_DNS", "")
	t.Setenv("S5M_ROUTEROS_CONTROL_DNS", "")
	if got := agentControlPlaneDNSAddress(); got != "" {
		t.Fatalf("control-plane DNS address = %q, want empty platform-resolver default", got)
	}
	if got := agentControlPlaneResolver(); got != net.DefaultResolver {
		t.Fatal("Agent control-plane resolver must use Go's platform resolver by default")
	}
}

func TestAgentControlPlaneDNSAddressPrefersGenericOverride(t *testing.T) {
	t.Setenv("S5M_CONTROL_DNS", "192.0.2.53:53")
	t.Setenv("S5M_ROUTEROS_CONTROL_DNS", "192.0.2.54:53")
	if got, want := agentControlPlaneDNSAddress(), "192.0.2.53:53"; got != want {
		t.Fatalf("control-plane DNS address = %q, want generic override %q", got, want)
	}
}
