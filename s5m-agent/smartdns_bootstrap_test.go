package main

import (
	"errors"
	"testing"
)

func TestValidateSmartDNSUpstreamRouteForDeployment(t *testing.T) {
 tests := []struct { name, yaml string; wantErr bool }{
  {name: "production process proxy", yaml: "proxies:\n  - name: node-a\nproxy-groups: []\nrules:\n  - PROCESS-NAME,smartdns,node-a\n  - MATCH,REJECT\n"},
  {name: "production rejects process direct", yaml: "proxies:\n  - name: node-a\nrules:\n  - PROCESS-NAME,smartdns,DIRECT\n  - MATCH,REJECT\n", wantErr: true},
  {name: "production rejects return mode direct fallback", yaml: "proxies:\n  - name: node-a\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies: [node-a]\nrules:\n  - GEOIP,CN,PROXY\n  - MATCH,DIRECT\n", wantErr: true},
  {name: "production allows terminal proxy", yaml: "proxies:\n  - name: node-a\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies: [node-a]\nrules:\n  - MATCH,PROXY\n"},
  {name: "reject process route after terminal direct match", yaml: "proxies:\n  - name: node-a\nrules:\n  - MATCH,DIRECT\n  - PROCESS-NAME,smartdns,node-a\n", wantErr: true},
  {name: "reject process route after terminal proxy match", yaml: "proxies:\n  - name: node-a\nrules:\n  - MATCH,node-a\n  - PROCESS-NAME,smartdns,node-a\n", wantErr: true},
  {name: "process proxy shields terminal direct", yaml: "proxies:\n  - name: node-a\nrules:\n  - PROCESS-NAME,smartdns,node-a\n  - MATCH,DIRECT\n"},
  {name: "family routes before process fallback", yaml: "proxies:\n  - name: node-v4\n  - name: node-v6\nrules:\n  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,853),(IP-CIDR,0.0.0.0/0)),node-v4\n  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,853),(IP-CIDR6,::/0)),node-v6\n  - PROCESS-NAME,smartdns,node-v4\n  - MATCH,REJECT\n"},
  {name: "reject IPv4 family route after process fallback", yaml: "proxies:\n  - name: node-v4\n  - name: node-v6\nrules:\n  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,853),(IP-CIDR6,::/0)),node-v6\n  - PROCESS-NAME,smartdns,node-v4\n  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,853),(IP-CIDR,0.0.0.0/0)),node-v4\n  - MATCH,REJECT\n", wantErr: true},
  {name: "reject family route after terminal match", yaml: "proxies:\n  - name: node-v4\n  - name: node-v6\nrules:\n  - PROCESS-NAME,smartdns,node-v4\n  - MATCH,REJECT\n  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,853),(IP-CIDR,0.0.0.0/0)),node-v4\n  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,853),(IP-CIDR6,::/0)),node-v6\n", wantErr: true},
  {name: "reject missing IPv6 family route", yaml: "proxies:\n  - name: node-v4\nrules:\n  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,853),(IP-CIDR,0.0.0.0/0)),node-v4\n  - PROCESS-NAME,smartdns,node-v4\n  - MATCH,REJECT\n", wantErr: true},
  {name: "reject family routes without process fallback", yaml: "proxies:\n  - name: node-v4\n  - name: node-v6\nrules:\n  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,853),(IP-CIDR,0.0.0.0/0)),node-v4\n  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,853),(IP-CIDR6,::/0)),node-v6\n  - MATCH,node-v4\n", wantErr: true},
  {name: "reject duplicate process fallbacks with family routes", yaml: "proxies:\n  - name: node-v4\n  - name: node-v6\nrules:\n  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,853),(IP-CIDR,0.0.0.0/0)),node-v4\n  - AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,853),(IP-CIDR6,::/0)),node-v6\n  - PROCESS-NAME,smartdns,node-v4\n  - PROCESS-NAME,smartdns,node-v6\n  - MATCH,REJECT\n", wantErr: true},
 }
 for _, tt := range tests {
  t.Run(tt.name, func(t *testing.T) {
   err := validateSmartDNSUpstreamRouteForDeployment([]byte(tt.yaml))
   if tt.wantErr {
    if err == nil { t.Fatal("expected production route validation failure") }
    if !errors.Is(err, errSmartDNSUpstreamRouteNotReady) { t.Fatalf("error = %v, want route-not-ready sentinel", err) }
    return
   }
   if err != nil { t.Fatalf("unexpected production route validation error: %v", err) }
  })
 }
}

func TestValidateSmartDNSUpstreamRoute(t *testing.T) {
	tests := []struct { name, yaml string; wantErr bool }{
		{name: "fresh install fail closed", yaml: "proxies: []\nproxy-groups: []\nrules:\n  - DOMAIN-SUFFIX,v2net.cc,DIRECT\n  - MATCH,REJECT\n", wantErr: true},
		{name: "process rule to real proxy", yaml: "proxies:\n  - name: node-a\nproxy-groups: []\nrules:\n  - PROCESS-NAME,smartdns,node-a\n  - MATCH,REJECT\n"},
		{name: "process rule to managed group", yaml: "proxies:\n  - name: node-a\nproxy-groups:\n  - name: SMARTDNS-PROXY\n    type: fallback\n    proxies: [node-a]\nrules:\n  - PROCESS-NAME,smartdns,SMARTDNS-PROXY\n  - MATCH,REJECT\n"},
		{name: "return mode terminal proxy", yaml: "proxies:\n  - name: node-a\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies: [node-a]\nrules:\n  - DOMAIN-SUFFIX,v2net.cc,DIRECT\n  - MATCH,PROXY\n"},
		{name: "return mode proxies China and sends overseas direct", yaml: "proxies:\n  - name: node-cn\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies: [node-cn]\nrules:\n  - GEOIP,CN,PROXY\n  - MATCH,DIRECT\n"},
		{name: "process rule cannot be overridden by match", yaml: "proxies:\n  - name: node-a\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies: [node-a]\nrules:\n  - PROCESS-NAME,smartdns,REJECT\n  - MATCH,PROXY\n", wantErr: true},
		{name: "explicit direct process route is accepted", yaml: "proxies:\n  - name: node-a\nrules:\n  - PROCESS-NAME,smartdns,DIRECT\n  - MATCH,REJECT\n"},
		{name: "group with direct fallback is unsafe", yaml: "proxies:\n  - name: node-a\nproxy-groups:\n  - name: SMARTDNS-PROXY\n    type: fallback\n    proxies: [node-a, DIRECT]\nrules:\n  - PROCESS-NAME,smartdns,SMARTDNS-PROXY\n  - MATCH,REJECT\n", wantErr: true},
		{name: "empty proxy group is not ready", yaml: "proxies: []\nproxy-groups:\n  - name: SMARTDNS-PROXY\n    type: fallback\n    proxies: []\nrules:\n  - PROCESS-NAME,smartdns,SMARTDNS-PROXY\n  - MATCH,REJECT\n", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateSmartDNSUpstreamRoute([]byte(tt.yaml))
			if tt.wantErr {
				if err == nil { t.Fatal("expected route validation failure") }
				if !errors.Is(err, errSmartDNSUpstreamRouteNotReady) { t.Fatalf("error = %v, want route-not-ready sentinel", err) }
				return
			}
			if err != nil { t.Fatalf("unexpected route validation error: %v", err) }
		})
	}
}

func TestValidateSmartDNSUpstreamRouteForServiceStartIsFailClosed(t *testing.T) {
	tests := []struct { name, yaml string; wantErr bool }{
		{name: "reject process direct", yaml: `proxies:
  - name: node-a
rules:
  - PROCESS-NAME,smartdns,DIRECT
  - MATCH,REJECT
`, wantErr: true},
		{name: "reject terminal direct without process route", yaml: `proxies:
  - name: node-a
rules:
  - GEOIP,CN,node-a
  - MATCH,DIRECT
`, wantErr: true},
		{name: "allow explicit proxy process route", yaml: `proxies:
  - name: node-a
proxy-groups:
  - name: dns-egress
    type: select
    proxies:
      - node-a
rules:
  - PROCESS-NAME,smartdns,dns-egress
  - MATCH,DIRECT
`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateSmartDNSUpstreamRouteForServiceStart([]byte(tt.yaml))
			if tt.wantErr {
				if err == nil { t.Fatal("expected production service-start route rejection") }
				if !errors.Is(err, errSmartDNSUpstreamRouteNotReady) { t.Fatalf("error = %v, want route-not-ready sentinel", err) }
				return
			}
			if err != nil { t.Fatalf("unexpected service-start route rejection: %v", err) }
		})
	}
}
