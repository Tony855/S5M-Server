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
