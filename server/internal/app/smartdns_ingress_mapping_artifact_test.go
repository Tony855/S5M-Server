package app

import "testing"

func TestSmartDNSIngressMappingDigestIsStableAndContentBound(t *testing.T) {
	mappings := []SmartDNSAgentIngressMapping{{
		ClientCIDR: "192.168.50.0/24", ProxyName: "proxy-a",
		ListenerName: "s5m-smartdns-16000", ListenerAddress: "127.0.0.1", ListenerPort: 16000,
	}}
	first, err := smartDNSIngressMappingDigest(mappings)
	if err != nil { t.Fatal(err) }
	second, err := smartDNSIngressMappingDigest(append([]SmartDNSAgentIngressMapping(nil), mappings...))
	if err != nil { t.Fatal(err) }
	if first == "" || first != second { t.Fatalf("mapping digest is not stable: %q != %q", first, second) }
	mappings[0].ProxyName = "proxy-b"
	changed, err := smartDNSIngressMappingDigest(mappings)
	if err != nil { t.Fatal(err) }
	if changed == first { t.Fatal("mapping mutation did not change artifact digest") }
	if _, err := smartDNSIngressMappingDigest(nil); err == nil { t.Fatal("empty mapping artifact accepted") }
}
