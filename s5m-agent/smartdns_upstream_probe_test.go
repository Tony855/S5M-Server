package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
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


func TestProbeSmartDNSUpstreamRouteDefaultProbeIsDNSIndependent(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/proxies/dns-egress":
			fmt.Fprint(w, `{"name":"dns-egress","type":"Selector","now":"node-a","all":["node-a"]}`)
		case "/proxies/node-a/delay":
			requests++
			if got, want := r.URL.Query().Get("url"), "http://1.1.1.1/cdn-cgi/trace"; got != want {
				t.Errorf("DNS-independent probe URL = %q, want %q", got, want)
			}
			if got, want := r.URL.Query().Get("expected"), "301"; got != want {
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
