package app

import (
	"strings"
	"testing"
)

func validAgentSmartDNSConfigSnapshotForTest() string {
	return strings.Join([]string{
		"bind 127.0.0.1:6053",
		"bind-tcp 127.0.0.1:6053",
		"bind [::1]:6053",
		"bind-tcp [::1]:6053",
		"bind 127.0.0.1:6054 -group china-dot",
		"bind-tcp 127.0.0.1:6054 -group china-dot",
		"server-https https://dns.alidns.com/dns-query -host-ip 223.5.5.5 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot -exclude-default-group",
		"server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group s5m-smartdns-group-10001 -proxy s5m-smartdns-10001 -exclude-default-group",
		"cache-persist yes",
		"cache-file /data/smartdns.cache",
		"cache-checkpoint-time 3600",
		"dualstack-ip-selection no",
		"dualstack-ip-selection-threshold 10",
		"dualstack-ip-allow-force-AAAA yes",
	}, "\n") + "\n"
}

func TestValidateAgentSmartDNSConfigSnapshotAcceptsManagedConfig(t *testing.T) {
	if err := validateAgentSmartDNSConfigSnapshot(validAgentSmartDNSConfigSnapshotForTest()); err != nil {
		t.Fatalf("managed SmartDNS snapshot rejected: %v", err)
	}
}

func TestValidateAgentSmartDNSConfigSnapshotAcceptsHostnameDoHWithPinnedBootstrap(t *testing.T) {
	base := validAgentSmartDNSConfigSnapshotForTest()
	bootstrap := "proxy-server socks5://127.0.0.1:7891 -name mihomo-bootstrap\nserver 223.5.5.5 -group bootstrap-dns -exclude-default-group -proxy mihomo-bootstrap\nnameserver /cloudflare-dns.com/bootstrap-dns\nnameserver /dns.google/bootstrap-dns\n"
	doh := "server-https https://cloudflare-dns.com/dns-query -group default -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com\n"
	if err := validateAgentSmartDNSConfigSnapshot(base + bootstrap + doh); err != nil {
		t.Fatalf("hostname DoH with pinned bootstrap was rejected: %v", err)
	}
	if err := validateAgentSmartDNSConfigSnapshot(base + doh); err == nil {
		t.Fatal("hostname DoH without bootstrap resolver must be rejected")
	}
	mismatch := strings.Replace(doh, "-host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com", "-host-name dns.google -tls-host-verify dns.google", 1)
	if err := validateAgentSmartDNSConfigSnapshot(base + bootstrap + mismatch); err == nil {
		t.Fatal("hostname DoH with a TLS identity different from its URL host must be rejected")
	}
}

func TestValidateAgentSmartDNSConfigSnapshotNormalizesCRLFButRejectsBareCR(t *testing.T) {
	valid := validAgentSmartDNSConfigSnapshotForTest()
	if err := validateAgentSmartDNSConfigSnapshot(strings.ReplaceAll(valid, "\n", "\r\n")); err != nil {
		t.Fatalf("CRLF managed snapshot rejected: %v", err)
	}
	bareCR := strings.Replace(valid, "cache-file /data/smartdns.cache", "cache-\rfile /data/smartdns.cache", 1)
	if !strings.ContainsRune(bareCR, '\r') {
		t.Fatal("bare CR fixture did not contain a carriage return")
	}
	if err := validateAgentSmartDNSConfigSnapshot(bareCR); err == nil {
		t.Fatal("bare CR control character was accepted")
	}
}

func TestValidateAgentSmartDNSConfigSnapshotRequiresTLSHostVerification(t *testing.T) {
	valid := validAgentSmartDNSConfigSnapshotForTest()
	original := "server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group s5m-smartdns-group-10001 -proxy s5m-smartdns-10001 -exclude-default-group"
	cases := []struct {
		name string
		line string
	}{
		{
			name: "DoT",
			line: "server-tls 1.1.1.1:853 -host-name cloudflare-dns.com -group s5m-smartdns-group-10001",
		},
		{
			name: "DoQ",
			line: "server-quic 1.1.1.1:853 -host-name cloudflare-dns.com -group s5m-smartdns-group-10001",
		},
		{
			name: "DoH",
			line: "server-https https://1.1.1.1/dns-query -host-name cloudflare-dns.com",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			config := strings.Replace(valid, original, tc.line, 1)
			if err := validateAgentSmartDNSConfigSnapshot(config); err == nil {
				t.Fatal("encrypted upstream without certificate verification was accepted")
			}
		})
	}
}

func TestValidateAgentSmartDNSConfigSnapshotRejectsTLSCertificateVerificationBypass(t *testing.T) {
	valid := validAgentSmartDNSConfigSnapshotForTest()
	original := "server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group s5m-smartdns-group-10001 -proxy s5m-smartdns-10001 -exclude-default-group"
	for _, flag := range []string{"-no-check-certificate", "-k"} {
		t.Run(flag, func(t *testing.T) {
			line := original + " " + flag
			config := strings.Replace(valid, original, line, 1)
			if err := validateAgentSmartDNSConfigSnapshot(config); err == nil {
				t.Fatalf("TLS verification bypass flag %q must be rejected", flag)
			}
		})
	}
}

func TestValidateAgentSmartDNSConfigSnapshotRejectsMismatchedOrDuplicateTLSNames(t *testing.T) {
	valid := validAgentSmartDNSConfigSnapshotForTest()
	original := "server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group s5m-smartdns-group-10001 -proxy s5m-smartdns-10001 -exclude-default-group"
	cases := []struct {
		name string
		line string
	}{
		{
			name: "mismatched",
			line: "server-tls 1.1.1.1:853 -host-name cloudflare-dns.com -tls-host-verify dns.google -group s5m-smartdns-group-10001 -proxy s5m-smartdns-10001 -exclude-default-group",
		},
		{
			name: "duplicate",
			line: "server-tls 1.1.1.1:853 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -tls-host-verify dns.google -group s5m-smartdns-group-10001 -proxy s5m-smartdns-10001 -exclude-default-group",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			config := strings.Replace(valid, original, tc.line, 1)
			if err := validateAgentSmartDNSConfigSnapshot(config); err == nil {
				t.Fatal("ambiguous TLS identity was accepted")
			}
		})
	}
}

func TestValidateAgentSmartDNSConfigSnapshotRejectsUnsafeCacheSettings(t *testing.T) {
	valid := validAgentSmartDNSConfigSnapshotForTest()
	cases := []struct {
		oldLine string
		newLine string
	}{
		{"cache-file /data/smartdns.cache", "cache-file /tmp/smartdns.cache"},
		{"cache-persist yes", "cache-persist no"},
		{"cache-checkpoint-time 3600", "cache-checkpoint-time 60"},
		{"dualstack-ip-selection no", "dualstack-ip-selection yes"},
	}
	for _, tc := range cases {
		t.Run(tc.newLine, func(t *testing.T) {
			config := strings.Replace(valid, tc.oldLine, tc.newLine, 1)
			if err := validateAgentSmartDNSConfigSnapshot(config); err == nil {
				t.Fatalf("unsafe runtime setting %q was accepted", tc.newLine)
			}
		})
	}
}

func TestValidateAgentSmartDNSConfigSnapshotRejectsUnsafeListenersPlaintextAndInvalidUTF8(t *testing.T) {
	valid := validAgentSmartDNSConfigSnapshotForTest()
	for _, suffix := range []string{
		"bind 0.0.0.0:53\n",
		"bind 172.31.10.2:6055\n",
		"bind [2001:db8::2]:6055\n",
		"server 8.8.8.8\n",
		"server 223.5.5.5\n",
		"proxy-server socks5://8.8.8.8:1080 -name mihomo-bootstrap\n",
		"server 223.6.6.6 -group bootstrap-dns -exclude-default-group\n",
		"server 223.5.5.5 -group bootstrap-dns\n",
		"nameserver /example.com/bootstrap-dns\n",
		
		"include /tmp/untrusted.conf\n",
	} {
		t.Run(strings.TrimSpace(suffix), func(t *testing.T) {
			if err := validateAgentSmartDNSConfigSnapshot(valid + suffix); err == nil {
				t.Fatalf("unsafe snapshot suffix %q was accepted", suffix)
			}
		})
	}
	if err := validateAgentSmartDNSConfigSnapshot(valid + string([]byte{0xff})); err == nil {
		t.Fatal("invalid UTF-8 snapshot was accepted")
	}
}


func TestValidateAgentSmartDNSConfigSnapshotAcceptsPinnedHostnameDoHWithoutBootstrap(t *testing.T) {
	config := validAgentSmartDNSConfigSnapshotForTest()
	old := "server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group s5m-smartdns-group-10001 -proxy s5m-smartdns-10001 -exclude-default-group"
	pinned := "server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group s5m-smartdns-group-10001 -proxy s5m-smartdns-10001 -exclude-default-group"
	config = strings.Replace(config, old, pinned, 1)
	if err := validateAgentSmartDNSConfigSnapshot(config); err != nil {
		t.Fatalf("pinned hostname DoH without bootstrap was rejected: %v", err)
	}
	invalid := strings.Replace(config, "-host-ip 1.1.1.1", "-host-ip invalid", 1)
	if err := validateAgentSmartDNSConfigSnapshot(invalid); err == nil {
		t.Fatal("invalid pinned DoH host IP was accepted")
	}
}


func TestValidateAgentSmartDNSConfigSnapshotRejectsVerifiedDoQUpstream(t *testing.T) {
	config := validAgentSmartDNSConfigSnapshotForTest()
	config += "server-quic 1.1.1.1:853 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -group s5m-smartdns-group-10001 -proxy s5m-smartdns-10001 -exclude-default-group\n"
	if err := validateAgentSmartDNSConfigSnapshot(config); err == nil {
		t.Fatal("fully verified DoQ/853 upstream must still be rejected")
	}
}
