package app

import "testing"

func TestActiveTransactionIngressMatchesStableContract(t *testing.T) {
	base := &SmartDNSAgentIngressContract{
		Version: 1, Ready: true, IPv4Address: "172.31.10.2",
		ClientCIDRs: []string{"192.168.50.0/24"},
		Mappings: []SmartDNSAgentIngressMapping{{
			ClientCIDR: "192.168.50.0/24", ProxyName: "proxy-a",
			ListenerName: "s5m-smartdns-18080", ListenerAddress: "127.0.0.1",
			ListenerPort: 18080,
		}},
		Generation: 12, MihomoSHA256: "old-mihomo", SmartDNSSHA256: "old-smartdns", MappingSHA256: "old-mapping",
	}
	payload := `{"ingress_contract":{"version":1,"ready":true,"ipv4_address":"172.31.10.2","client_cidrs":["192.168.50.0/24"],"mappings":[{"client_cidr":"192.168.50.0/24","proxy_name":"proxy-a","listener_name":"s5m-smartdns-18080","listener_address":"127.0.0.1","listener_port":18080}],"generation":12,"mihomo_sha256":"old-mihomo","smartdns_sha256":"old-smartdns","mapping_sha256":"old-mapping"}}`
	if !activeTransactionIngressMatches([]byte(payload), base) {
		t.Fatal("unchanged ingress identity must match despite generation/hash fields being assigned later")
	}

	changed := *base
	changed.Mappings = append([]SmartDNSAgentIngressMapping(nil), base.Mappings...)
	changed.Mappings[0].ListenerPort = 18081
	if activeTransactionIngressMatches([]byte(payload), &changed) {
		t.Fatal("changed per-client listener mapping must force a new config generation")
	}
	if activeTransactionIngressMatches([]byte(payload), nil) {
		t.Fatal("a previous per-client contract must not match shared mode")
	}
	if activeTransactionIngressMatches(nil, base) {
		t.Fatal("missing immutable transaction payload must fail closed")
	}
}
