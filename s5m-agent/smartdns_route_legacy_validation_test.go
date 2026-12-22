package main

import "testing"

func TestLegacySmartDNSFamilyDoHRouteParsing(t *testing.T) {
	cases := []struct {
		rule, family, target string
		ok bool
	}{
		{"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,0.0.0.0/0)),node-v4", "ipv4", "node-v4", true},
		{"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0)),node-v6", "ipv6", "node-v6", true},
		{"AND,((PROCESS-NAME,other),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0)),node-v6", "", "", false},
		{"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,53),(IP-CIDR6,::/0)),node-v6", "", "", false},
		{"AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0)),node-v6,extra", "ipv6", "node-v6,extra", false},
	}
	for _, tc := range cases {
		family, target, ok := parseSmartDNSFamilyDoHRoute(tc.rule)
		if family != tc.family || target != tc.target || ok != tc.ok {
			t.Fatalf("parse(%q) = %q, %q, %v; want %q, %q, %v", tc.rule, family, target, ok, tc.family, tc.target, tc.ok)
		}
	}
}

func TestLegacySmartDNSFamilyDoHRouteCandidate(t *testing.T) {
	if !isSmartDNSFamilyDoHRouteCandidate("AND,((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,::/0)),node") {
		t.Fatal("expected malformed family route candidate to be detected")
	}
	if isSmartDNSFamilyDoHRouteCandidate("MATCH,example.com,DIRECT") {
		t.Fatal("ordinary route must not be treated as a SmartDNS family route candidate")
	}
}
