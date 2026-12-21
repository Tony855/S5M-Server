package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestVerifyMihomoRuntimeConfigReadsBackTUN(t *testing.T) {
	config := []byte(`dns:
  enable: true
  listen: 0.0.0.0:1053
  ipv6: true
  nameserver:
    - 127.0.0.1:6053
  respect-rules: true
  nameserver-policy:
    geosite:cn:
      - 127.0.0.1:6054
tun:
  enable: true
  stack: system
  dns-hijack:
    - any:53
  auto-route: true
  auto-detect-interface: true
  inet6-address:
    - "fd42:6b7c:8d9e:1::1/126"
  strict-route: true
  mtu: 9000
`)
	response := `{
		"tun": {
			"enable": true,
			"stack": "system",
			"dns-hijack": ["any:53"],
			"inet6-address": ["fd42:6b7c:8d9e:1::1/126"],
			"auto-route": true,
			"auto-detect-interface": true,
			"strict-route": true,
			"mtu": 9000
		}
	}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/configs" || r.Method != http.MethodGet {
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer test-secret" {
			t.Fatal("runtime config readback omitted Mihomo API authorization")
		}
		_, _ = w.Write([]byte(response))
	}))
	defer server.Close()

	if err := verifyMihomoRuntimeConfig(server.Client(), server.URL, "test-secret", config); err != nil {
		t.Fatalf("matching TUN runtime config rejected: %v", err)
	}
}

func TestVerifyMihomoRuntimeConfigAcceptsCanonicalTUNStackCasing(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"tun":{"enable":true,"stack":"System"}}`))
	}))
	defer server.Close()

	config := []byte("tun:\n  enable: true\n  stack: system\n")
	if err := verifyMihomoRuntimeConfig(server.Client(), server.URL, "test-secret", config); err != nil {
		t.Fatalf("Mihomo canonical TUN stack casing should match YAML: %v", err)
	}
}

func TestVerifyMihomoRuntimeConfigAcceptsRouteExcludeAddressOrderDifference(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"tun":{"route-exclude-address":["192.0.2.10/32","192.0.2.20/32"]}}`))
	}))
	defer server.Close()

	config := []byte("tun:\\n  route-exclude-address:\\n    - 192.0.2.20/32\\n    - 192.0.2.10/32\\n")
	if err := verifyMihomoRuntimeConfig(server.Client(), server.URL, "test-secret", config); err != nil {
		t.Fatalf("same route exclusion set in a different order should match: %v", err)
	}
}

func TestVerifyMihomoRuntimeConfigRejectsRouteExcludeAddressSetMismatch(t *testing.T) {
	tests := []struct {
		name string
		expected string
		actual string
	}{
		{
			name: "missing runtime CIDR",
			expected: `["192.0.2.10/32","192.0.2.20/32"]`,
			actual: `["192.0.2.10/32"]`,
		},
		{
			name: "unexpected runtime CIDR",
			expected: `["192.0.2.10/32"]`,
			actual: `["192.0.2.10/32","192.0.2.30/32"]`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(`{"tun":{"route-exclude-address":`+tt.actual+`}}`))
			}))
			defer server.Close()
			config := []byte("tun:\\n  route-exclude-address: " + tt.expected + "\\n")
			err := verifyMihomoRuntimeConfig(server.Client(), server.URL, "test-secret", config)
			if err == nil || !strings.Contains(err.Error(), "tun.route-exclude-address") {
				t.Fatalf("route exclusion set mismatch should be rejected, got %v", err)
			}
		})
	}
}

func TestVerifyMihomoRuntimeConfigRejectsTUNMismatch(t *testing.T) {
	tests := []struct {
		name string
		config string
		response string
		wantError string
	}{
		{
			name: "TUN strict-route mismatch",
			config: "tun:\n  strict-route: true\n",
			response: `{"tun":{"strict-route":false}}`,
			wantError: "tun.strict-route",
		},
		{
			name: "TUN DNS hijack missing from runtime",
			config: "tun:\n  dns-hijack: [any:53]\n",
			response: `{"tun":{"enable":true}}`,
			wantError: "tun.dns-hijack",
		},
		{
			name: "TUN disabled at runtime",
			config: "tun:\n  enable: true\n  strict-route: true\n",
			response: `{"tun":{"enable":false,"strict-route":true}}`,
			wantError: "tun.enable",
		},
		{
			name: "TUN section missing at runtime",
			config: "tun:\n  enable: true\n",
			response: `{"dns":{"enable":true}}`,
			wantError: "tun",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(tt.response))
			}))
			defer server.Close()
			err := verifyMihomoRuntimeConfig(server.Client(), server.URL, "test-secret", []byte(strings.ReplaceAll(tt.config, "\\n", "\n")))
			if err == nil || !strings.Contains(err.Error(), tt.wantError) {
				t.Fatalf("verifyMihomoRuntimeConfig() error = %v, want substring %q", err, tt.wantError)
			}
		})
	}
}

func TestVerifyMihomoRuntimeConfigRejectsUnavailableReadback(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer server.Close()
	err := verifyMihomoRuntimeConfig(server.Client(), server.URL, "test-secret", []byte("dns:\n  enable: true\n"))
	if err == nil || !strings.Contains(err.Error(), "HTTP 503") {
		t.Fatalf("unavailable config readback error = %v", err)
	}
}

func TestVerifyMihomoRuntimeConfigRejectsMissingTUNFields(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"mode":"rule"}`))
	}))
	defer server.Close()
	if err := verifyMihomoRuntimeConfig(server.Client(), server.URL, "test-secret", []byte("dns:\n  enable: true\n")); err == nil || !strings.Contains(err.Error(), "关键字段") {
		t.Fatalf("configuration without TUN keys should be rejected as unverifiable, got %v", err)
	}
}

func TestVerifyMihomoRuntimeConfigAcceptsOmittedZeroValueTUNFields(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"tun":{"enable":true}}`))
	}))
	defer server.Close()
	config := []byte("tun:\n  enable: true\n  strict-route: false\n  mtu: 0\n  inet6-address: []\n")
	if err := verifyMihomoRuntimeConfig(server.Client(), server.URL, "test-secret", config); err != nil {
		t.Fatalf("Mihomo omitempty zero values should match the effective defaults: %v", err)
	}
}
