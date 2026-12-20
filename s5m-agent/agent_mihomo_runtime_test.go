package main

import "testing"

func TestMihomoLogicalPayloadNormalization(t *testing.T) {
	tests := []struct {
		name string
		ruleType string
		expected string
		actual string
		wantEqual bool
	}{
		{
			name: "AND YAML tuples match Mihomo API expression",
			ruleType: "AND",
			expected: "((PROCESS-NAME,smartdns),(NETWORK,udp),(DST-PORT,53))",
			actual: "((ProcessName,smartdns) && (Network,udp) && (DstPort,53))",
			wantEqual: true,
		},
		{
			name: "OR YAML tuples match Mihomo API expression",
			ruleType: "OR",
			expected: "((NETWORK,tcp),(DST-PORT,443))",
			actual: "((Network,tcp) || (DstPort,443))",
			wantEqual: true,
		},
		{
			name: "nested logical groups retain structure",
			ruleType: "AND",
			expected: "((PROCESS-NAME,smartdns),((NETWORK,udp),(DST-PORT,53)))",
			actual: "((ProcessName,smartdns) && ((Network,udp) && (DstPort,53)))",
			wantEqual: true,
		},
		{
			name: "IPv6 IP-CIDR6 YAML leaf matches Mihomo IPCIDR readback",
			ruleType: "AND",
			expected: "((PROCESS-NAME,smartdns),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR6,2001:db8:abcd::/48))",
			actual: "((ProcessName,smartdns) && (Network,tcp) && (DstPort,443) && (IPCIDR,2001:db8:abcd::/48))",
			wantEqual: true,
		},
		{
			name: "IPv4 IP-CIDR YAML leaf matches Mihomo IPCIDR readback",
			ruleType: "AND",
			expected: "((NETWORK,tcp),(IP-CIDR,192.0.2.0/24))",
			actual: "((Network,tcp) && (IPCIDR,192.0.2.0/24))",
			wantEqual: true,
		},
		{
			name: "IPv6 CIDR value mismatch is rejected",
			ruleType: "AND",
			expected: "((PROCESS-NAME,smartdns),(IP-CIDR6,2001:db8:abcd::/48))",
			actual: "((ProcessName,smartdns) && (IPCIDR,2001:db8:ffff::/48))",
		},
		{
			name: "IPv6 CIDR prefix mismatch is rejected",
			ruleType: "AND",
			expected: "((PROCESS-NAME,smartdns),(IP-CIDR6,2001:db8:abcd::/48))",
			actual: "((ProcessName,smartdns) && (IPCIDR,2001:db8:abcd::/64))",
		},
		{
			name: "different condition value is rejected",
			ruleType: "AND",
			expected: "((PROCESS-NAME,smartdns),(NETWORK,udp))",
			actual: "((ProcessName,smartdns) && (Network,tcp))",
		},
		{
			name: "different condition order is rejected",
			ruleType: "AND",
			expected: "((PROCESS-NAME,smartdns),(NETWORK,udp))",
			actual: "((Network,udp) && (ProcessName,smartdns))",
		},
		{
			name: "OR expression is not accepted as AND",
			ruleType: "AND",
			expected: "((PROCESS-NAME,smartdns),(NETWORK,udp))",
			actual: "((ProcessName,smartdns) || (Network,udp))",
		},
		{
			name: "malformed expression is rejected",
			ruleType: "AND",
			expected: "((PROCESS-NAME,smartdns),(NETWORK,udp))",
			actual: "((ProcessName,smartdns) && (Network,udp)",
		},
		{
			name: "regex parentheses remain part of leaf value",
			ruleType: "AND",
			expected: "((PROCESS-PATH-REGEX,(?i)^(chrome|chromium)$),(NETWORK,tcp))",
			actual: "((ProcessPathRegex,(?i)^(chrome|chromium)$) && (Network,tcp))",
			wantEqual: true,
		},
		{
			name: "regex character-class parentheses remain part of leaf value",
			ruleType: "AND",
			expected: "((PROCESS-PATH-REGEX,[(]),(NETWORK,tcp))",
			actual: "((ProcessPathRegex,[(]) && (Network,tcp))",
			wantEqual: true,
		},
		{
			name: "NOT rule normalizes field aliases",
			ruleType: "NOT",
			expected: "((DOMAIN,baidu.com))",
			actual: "((Domain,baidu.com))",
			wantEqual: true,
		},
		{
			name: "nested AND and NOT normalize recursively",
			ruleType: "AND",
			expected: "((AND,((NETWORK,tcp),(DST-PORT,443))),(NOT,((DOMAIN,baidu.com))))",
			actual: "((And,((Network,tcp) && (DstPort,443))) && (Not,((Domain,baidu.com))))",
			wantEqual: true,
		},
		{
			name: "SUB-RULE condition aliases normalize",
			ruleType: "SUB-RULE",
			expected: "(NETWORK,tcp)",
			actual: "(Network,tcp)",
			wantEqual: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := mihomoRulePayloadEqual(tt.ruleType, tt.expected, tt.actual)
			if got != tt.wantEqual {
				t.Fatalf("mihomoRulePayloadEqual() = %v, want %v", got, tt.wantEqual)
			}
		})
	}
}

func TestCompareMihomoRuntimeRulesAcceptsLogicalRuleReadback(t *testing.T) {
	expected := []mihomoRuntimeRule{{
		Type: "AND",
		Payload: "((PROCESS-NAME,smartdns),(NETWORK,udp),(DST-PORT,53))",
		Proxy: "REJECT",
	}}
	actual := []mihomoRuntimeRule{{
		Type: "And",
		Payload: "((ProcessName,smartdns) && (Network,udp) && (DstPort,53))",
		Proxy: "REJECT",
	}}
	if err := compareMihomoRuntimeRules(expected, actual); err != nil {
		t.Fatalf("semantically equivalent Mihomo logical rule rejected: %v", err)
	}
	actual[0].Proxy = "DIRECT"
	if err := compareMihomoRuntimeRules(expected, actual); err == nil {
		t.Fatal("logical rule comparison must continue enforcing the policy target")
	}
}
