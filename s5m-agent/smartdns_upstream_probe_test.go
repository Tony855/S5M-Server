package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestProbeSmartDNSUpstreamRouteVerifiesSelectedProxyEgress(t *testing.T) {
	groupRequests := 0
	delayRequests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got, want := r.Header.Get("Authorization"), "Bearer test-secret"; got != want {
			t.Errorf("Authorization = %q, want %q", got, want)
		}
		switch r.URL.Path {
		case "/proxies/SMARTDNS-PROXY":
			groupRequests++
			fmt.Fprint(w, `{"name":"SMARTDNS-PROXY","type":"Fallback","now":"node-a","all":["node-a"]}`)
		case "/proxies/node-a/delay":
			delayRequests++
			if got, want := r.URL.Query().Get("url"), smartDNSUpstreamProbeURL; got != want {
				t.Errorf("probe URL = %q, want %q", got, want)
			}
			if got, want := r.URL.Query().Get("timeout"), "5000"; got != want {
				t.Errorf("probe timeout = %q, want %q", got, want)
			}
			if got, want := r.URL.Query().Get("expected"), "204"; got != want {
				t.Errorf("expected status = %q, want %q", got, want)
			}
			fmt.Fprint(w, `{"delay":42}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	config := fmt.Sprintf(`external-controller: %s
secret: test-secret
proxies:
  - name: node-a
proxy-groups:
  - name: SMARTDNS-PROXY
    type: fallback
    proxies: [node-a]
    url: %s
    timeout: 5000
    expected-status: 204
rules:
  - PROCESS-NAME,smartdns,SMARTDNS-PROXY
  - MATCH,REJECT
`, server.URL, smartDNSUpstreamProbeURL)

	if err := probeSmartDNSUpstreamRoute([]byte(config), server.Client()); err != nil {
		t.Fatalf("probeSmartDNSUpstreamRoute() error = %v", err)
	}
	if groupRequests != 1 || delayRequests != 1 {
		t.Fatalf("API requests: group=%d delay=%d, want one each", groupRequests, delayRequests)
	}
}

func TestProbeSmartDNSUpstreamRouteRejectsGroupWithoutSelectedNode(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"name":"SMARTDNS-PROXY","type":"Fallback","now":"","all":["node-a"]}`)
	}))
	defer server.Close()

	config := fmt.Sprintf(`external-controller: %s
proxies:
  - name: node-a
proxy-groups:
  - name: SMARTDNS-PROXY
    type: fallback
    proxies: [node-a]
rules:
  - PROCESS-NAME,smartdns,SMARTDNS-PROXY
  - MATCH,REJECT
`, server.URL)

	err := probeSmartDNSUpstreamRoute([]byte(config), server.Client())
	if !errors.Is(err, errSmartDNSUpstreamRouteNotReady) {
		t.Fatalf("error = %v, want route-not-ready sentinel", err)
	}
}

func TestProbeSmartDNSUpstreamRouteRejectsFailedNodeDelay(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/delay") {
			http.Error(w, "node unreachable", http.StatusBadGateway)
			return
		}
		fmt.Fprint(w, `{"name":"SMARTDNS-PROXY","type":"Fallback","now":"node-a","all":["node-a"]}`)
	}))
	defer server.Close()

	config := fmt.Sprintf(`external-controller: %s
proxies:
  - name: node-a
proxy-groups:
  - name: SMARTDNS-PROXY
    type: fallback
    proxies: [node-a]
rules:
  - PROCESS-NAME,smartdns,SMARTDNS-PROXY
  - MATCH,REJECT
`, server.URL)

	err := probeSmartDNSUpstreamRoute([]byte(config), server.Client())
	if !errors.Is(err, errSmartDNSUpstreamRouteNotReady) {
		t.Fatalf("error = %v, want route-not-ready sentinel", err)
	}
}


func TestProbeSmartDNSUpstreamRouteDefaultProbeUsesConnectivity204Endpoint(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/proxies/dns-egress":
			fmt.Fprint(w, `{"name":"dns-egress","type":"Selector","now":"node-a","all":["node-a"]}`)
		case "/proxies/node-a/delay":
			requests++
			if got, want := r.URL.Query().Get("url"), smartDNSUpstreamProbeURL; got != want {
				t.Errorf("DNS-independent probe URL = %q, want %q", got, want)
			}
			if got, want := r.URL.Query().Get("expected"), "204"; got != want {
				t.Errorf("default expected status = %q, want %q", got, want)
			}
			fmt.Fprint(w, `{"delay":25}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	config := fmt.Sprintf(`external-controller: %s
proxies:
  - name: node-a
proxy-groups:
  - name: dns-egress
    type: select
    proxies: [node-a]
rules:
  - PROCESS-NAME,smartdns,dns-egress
  - MATCH,REJECT
`, server.URL)

	if err := probeSmartDNSUpstreamRoute([]byte(config), server.Client()); err != nil {
		t.Fatalf("probeSmartDNSUpstreamRoute() error = %v", err)
	}
	if requests != 1 {
		t.Fatalf("proxy delay requests = %d, want 1", requests)
	}
}


func TestProbeSmartDNSUpstreamRouteUsesConfiguredSmartDNSProcessNode(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/proxies/node-1/delay" {
			t.Errorf("unexpected API path %q; SmartDNS must use its configured node directly", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		requests++
		if got, want := r.URL.Query().Get("url"), smartDNSUpstreamProbeURL; got != want {
			t.Errorf("probe URL = %q, want %q", got, want)
		}
		if got, want := r.URL.Query().Get("expected"), "204"; got != want {
			t.Errorf("expected status = %q, want %q", got, want)
		}
		fmt.Fprint(w, `{"delay":245}`)
	}))
	defer server.Close()

	config := fmt.Sprintf(`external-controller: %s
proxies:
  - {name: node-1, type: socks5, server: 192.0.2.10, port: 1080}
  - {name: node-2, type: socks5, server: 192.0.2.11, port: 1080}
proxy-groups:
  - name: PROXY
    type: select
    proxies: [node-1, node-2]
rules:
  - PROCESS-NAME,smartdns,node-1
  - MATCH,PROXY
`, server.URL)

	if err := probeSmartDNSUpstreamRoute([]byte(config), server.Client()); err != nil {
		t.Fatalf("probeSmartDNSUpstreamRoute() error = %v", err)
	}
	if requests != 1 {
		t.Fatalf("node-1 probe requests = %d, want exactly one", requests)
	}
}

func TestProbeSmartDNSUpstreamRouteAllowsEitherHealthyAddressFamily(t *testing.T) {
	for _, tc := range []struct {
		name string
		v4OK bool
		v6OK bool
		wantErr bool
	}{
		{name: "IPv4 only", v4OK: true},
		{name: "IPv6 only", v6OK: true},
		{name: "both unavailable", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests := map[string]int{}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if got := r.Header.Get("Authorization"); got != "Bearer test-secret" {
					t.Errorf("Authorization = %q, want bearer token", got)
				}
				target := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/proxies/"), "/delay")
				requests[target]++
				probeURL := r.URL.Query().Get("url")
				switch target {
				case "node-v4":
					if probeURL != smartDNSUpstreamProbeURL { t.Errorf("IPv4 probe URL = %q", probeURL) }
					if !tc.v4OK { http.Error(w, "IPv4 unavailable", http.StatusBadGateway); return }
				case "node-v6":
					if probeURL != smartDNSIPv6UpstreamProbeURL { t.Errorf("IPv6 probe URL = %q", probeURL) }
					if !tc.v6OK { http.Error(w, "IPv6 unavailable", http.StatusBadGateway); return }
				default:
					t.Errorf("unexpected probe target %q", target)
					http.NotFound(w, r)
					return
				}
				fmt.Fprint(w, `{"delay":35}`)
			}))
			defer server.Close()

			config := fmt.Sprintf(`external-controller: %s
secret: test-secret
proxies:
  - {name: node-v4, type: socks5, server: 192.0.2.10, port: 1080}
  - {name: node-v6, type: socks5, server: 192.0.2.11, port: 1080}
proxy-groups:
  - name: SMARTDNS-PROXY
    type: fallback
    proxies: [node-v4, node-v6]
rules:
  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/0)),node-v4
  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0)),node-v6
  - PROCESS-NAME,smartdns,SMARTDNS-PROXY
  - MATCH,REJECT
`, server.URL)

			err := probeSmartDNSUpstreamRoute([]byte(config), server.Client())
			if tc.wantErr && !errors.Is(err, errSmartDNSUpstreamRouteNotReady) {
				t.Fatalf("error = %v, want route-not-ready", err)
			}
			if tc.wantErr {
				for _, expected := range []string{"node-v4", "node-v6", "protocol=HTTP", "probe_url="} {
					if !strings.Contains(err.Error(), expected) {
						t.Errorf("family failure diagnostic %q missing %q", err, expected)
					}
				}
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("one healthy family should allow startup, got %v", err)
			}
			if requests["node-v4"] != 1 || requests["node-v6"] != 1 {
				t.Fatalf("family probes = %#v, want each family checked once", requests)
			}
		})
	}
}

func TestParseSmartDNSFamilyDoHRouteRequiresExactGeneratedRule(t *testing.T) {
	for _, tc := range []struct{ rule, family, target string; ok bool }{
		{"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/0)),node-v4", "ipv4", "node-v4", true},
		{"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0)),node-v6", "ipv6", "node-v6", true},
		{"AND,((PROCESS-NAME,other),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0)),node-v6", "", "", false},
		{"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,53),(IP-CIDR6,::/0)),node-v6", "", "", false},
	} {
		family, target, ok := parseSmartDNSFamilyDoHRoute(tc.rule)
		if family != tc.family || target != tc.target || ok != tc.ok {
			t.Fatalf("parse(%q) = %q, %q, %v", tc.rule, family, target, ok)
		}
	}
}


func TestProbeSmartDNSUpstreamRouteRecoversEachAddressFamilyIndependently(t *testing.T) {
	states := map[string]bool{"node-v4": true, "node-v6": false}
	requests := map[string]int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/proxies/"), "/delay")
		requests[target]++
		if !states[target] {
			http.Error(w, "simulated family outage", http.StatusBadGateway)
			return
		}
		fmt.Fprint(w, `{"delay":25}`)
	}))
	defer server.Close()

	config := fmt.Sprintf(`external-controller: %s
secret: test-secret
proxies:
  - {name: node-v4, type: socks5, server: 192.0.2.10, port: 1080}
  - {name: node-v6, type: socks5, server: 192.0.2.11, port: 1080}
proxy-groups:
  - name: SMARTDNS-PROXY
    type: fallback
    proxies: [node-v4, node-v6]
rules:
  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/0)),node-v4
  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0)),node-v6
  - PROCESS-NAME,smartdns,SMARTDNS-PROXY
  - MATCH,REJECT
`, server.URL)

	probe := func(stage string, wantErr bool) {
		t.Helper()
		beforeV4, beforeV6 := requests["node-v4"], requests["node-v6"]
		err := probeSmartDNSUpstreamRoute([]byte(config), server.Client())
		if wantErr && !errors.Is(err, errSmartDNSUpstreamRouteNotReady) {
			t.Fatalf("%s: error = %v, want route-not-ready", stage, err)
		}
		if !wantErr && err != nil {
			t.Fatalf("%s: healthy address family should keep resolver ready, got %v", stage, err)
		}
		if requests["node-v4"] != beforeV4+1 || requests["node-v6"] != beforeV6+1 {
			t.Fatalf("%s: each family must be reprobed independently; requests=%v", stage, requests)
		}
	}

	probe("IPv4 healthy while IPv6 is down", false)
	states["node-v4"] = false
	states["node-v6"] = true
	probe("IPv6 recovers while IPv4 is down", false)
	states["node-v4"] = true
	states["node-v6"] = false
	probe("IPv4 recovers while IPv6 is down", false)
	states["node-v4"] = false
	states["node-v6"] = false
	probe("both families down", true)
	states["node-v6"] = true
	probe("IPv6 recovers after total outage", false)
}


func TestProbeSmartDNSUpstreamRouteFailsClosedOnMalformedOrDuplicateFamilyRules(t *testing.T) {
	validV4 := "AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/0)),node-v4"
	validV6 := "AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0)),node-v6"
	cases := []struct {
		name string
		rules string
	}{
		{name: "malformed family matcher", rules: "  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/1)),node-v4"},
		{name: "missing family target", rules: "  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0))"},
		{name: "duplicate IPv4 routes", rules: "  - " + validV4 + "\n  - " + validV4 + "\n  - " + validV6},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, `{"delay":25}`)
			}))
			defer server.Close()
			config := fmt.Sprintf(`external-controller: %s
proxies:
  - {name: node-v4, type: socks5, server: 192.0.2.10, port: 1080}
  - {name: node-v6, type: socks5, server: 192.0.2.11, port: 1080}
proxy-groups:
  - name: SMARTDNS-PROXY
    type: fallback
    proxies: [node-v4, node-v6]
rules:
%s
  - PROCESS-NAME,smartdns,SMARTDNS-PROXY
  - MATCH,REJECT
`, server.URL, tc.rules)
			err := probeSmartDNSUpstreamRoute([]byte(config), server.Client())
			if !errors.Is(err, errSmartDNSUpstreamRouteNotReady) {
				t.Fatalf("error = %v, want fail-closed route-not-ready", err)
			}
		})
	}
}


func TestProbeSmartDNSUpstreamRouteSkipsRejectedFamilyWithoutUsingSharedFallback(t *testing.T) {
	requests := map[string]int{}
	var requestsMu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/proxies/SMARTDNS-PROXY" {
			fmt.Fprint(w, `{"name":"SMARTDNS-PROXY","type":"Fallback","now":"node-v4","all":["node-v4"]}`)
			return
		}
		target := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/proxies/"), "/delay")
		requestsMu.Lock()
		requests[target]++
		requestsMu.Unlock()
		if target != "node-v4" {
			t.Errorf("unexpected probe target %q; IPv6 is explicitly REJECT", target)
			http.NotFound(w, r)
			return
		}
		if got, want := r.URL.Query().Get("url"), smartDNSUpstreamProbeURL; got != want {
			t.Errorf("IPv4 probe URL = %q, want %q", got, want)
		}
		fmt.Fprint(w, `{"delay":25}`)
	}))
	defer server.Close()

	config := fmt.Sprintf(`external-controller: %s
proxies:
  - {name: node-v4, type: socks5, server: 192.0.2.10, port: 1080}
proxy-groups:
  - name: SMARTDNS-PROXY
    type: fallback
    proxies: [node-v4]
rules:
  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/0)),node-v4
  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0)),REJECT
  - PROCESS-NAME,smartdns,SMARTDNS-PROXY
  - MATCH,REJECT
`, server.URL)

	if err := probeSmartDNSUpstreamRoute([]byte(config), server.Client()); err != nil {
		t.Fatalf("healthy IPv4 route should keep SmartDNS ready while IPv6 is rejected: %v", err)
	}
	requestsMu.Lock()
	defer requestsMu.Unlock()
	if requests["node-v4"] != 1 || requests["node-v6"] != 0 || requests["SMARTDNS-PROXY"] != 0 {
		t.Fatalf("unexpected probes; family isolation was bypassed: %#v", requests)
	}
}

func TestProbeSmartDNSUpstreamRouteRejectsWhenBothFamiliesAreRejected(t *testing.T) {
	config := `external-controller: http://127.0.0.1:9090
proxy-groups:
  - name: SMARTDNS-PROXY
    type: fallback
    proxies: []
rules:
  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/0)),REJECT
  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0)),REJECT
  - PROCESS-NAME,smartdns,REJECT
  - MATCH,REJECT
`
	err := probeSmartDNSUpstreamRoute([]byte(config), nil)
	if !errors.Is(err, errSmartDNSUpstreamRouteNotReady) {
		t.Fatalf("error = %v, want fail-closed route-not-ready", err)
	}
}

func TestProbeSmartDNSUpstreamRouteRejectsMissingAddressFamilyRule(t *testing.T) {
	config := `external-controller: http://127.0.0.1:9090
proxies:
  - {name: node-v4, type: socks5, server: 192.0.2.10, port: 1080}
rules:
  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/0)),node-v4
  - PROCESS-NAME,smartdns,node-v4
  - MATCH,REJECT
`
	err := probeSmartDNSUpstreamRoute([]byte(config), nil)
	if !errors.Is(err, errSmartDNSUpstreamRouteNotReady) {
		t.Fatalf("error = %v, want missing IPv6 family to fail closed", err)
	}
}

func TestProbeSmartDNSUpstreamRouteDiscardsResultWhenConfigChangesDuringProbe(t *testing.T) {
	first := []byte("mihomo-generation-one")
	second := []byte("mihomo-generation-two")
	reads := [][]byte{first, second, second, second}
	readIndex := 0
	var probed [][]byte

	err := probeSmartDNSUpstreamRouteWithStableConfig(
		func() ([]byte, error) {
			if readIndex >= len(reads) {
				t.Fatalf("unexpected config read %d", readIndex+1)
			}
			value := append([]byte(nil), reads[readIndex]...)
			readIndex++
			return value, nil
		},
		func(data []byte) error {
			probed = append(probed, append([]byte(nil), data...))
			if string(data) == string(first) {
				return errors.New("stale generation probe failed")
			}
			return nil
		},
	)
	if err != nil {
		t.Fatalf("probe should retry against the newly committed config generation: %v", err)
	}
	if len(probed) != 2 || string(probed[0]) != string(first) || string(probed[1]) != string(second) {
		t.Fatalf("probed config snapshots = %q, want old snapshot discarded and new snapshot probed", probed)
	}
}

func TestProbeSmartDNSUpstreamRouteReturnsStableGenerationFailure(t *testing.T) {
	config := []byte("stable-mihomo-generation")
	probeFailure := errors.New("proxy route unavailable")
	probeCalls := 0
	err := probeSmartDNSUpstreamRouteWithStableConfig(
		func() ([]byte, error) { return append([]byte(nil), config...), nil },
		func([]byte) error { probeCalls++; return probeFailure },
	)
	if !errors.Is(err, probeFailure) {
		t.Fatalf("error = %v, want stable probe failure", err)
	}
	if probeCalls != 1 {
		t.Fatalf("probe calls = %d, want one for a stable config generation", probeCalls)
	}
}

func TestProbeSmartDNSUpstreamRouteFailsClosedWhenConfigKeepsChanging(t *testing.T) {
	generation := 0
	err := probeSmartDNSUpstreamRouteWithStableConfig(
		func() ([]byte, error) {
			generation++
			return []byte(fmt.Sprintf("generation-%d", generation)), nil
		},
		func([]byte) error { return nil },
	)
	if !errors.Is(err, errSmartDNSUpstreamRouteNotReady) {
		t.Fatalf("error = %v, want fail-closed route-not-ready", err)
	}
}

