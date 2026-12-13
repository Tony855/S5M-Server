package app

import (
	"strings"
	"testing"
)

func validDNSEgressPolicy(id, class, owner string) DNSEgressPolicy {
	mode, group := DNSEgressModeProxy, "DNS-OUT"
	if class == DNSEgressClassBootstrap {
		mode, group = DNSEgressModeBootstrap, ""
	}
	endpoint := DNSEgressEndpoint{Address:"resolver.example.net", Port:443, Transport:"doh", TLSServerName:"resolver.example.net", CertIdentity:"resolver.example.net"}
	if class == DNSEgressClassBootstrap {
		endpoint = DNSEgressEndpoint{Address:"9.9.9.9", Port:853, Transport:"dot", TLSServerName:"dns.quad9.net", CertIdentity:"dns.quad9.net"}
	}
	return DNSEgressPolicy{ID:id, ResolverClass:class, Endpoint:endpoint, EgressMode:mode, ProxyGroup:group, Owner:owner, LifecycleState:DNSEgressStateDesired, ValidatorVersion:"dns-egress-v1"}
}

func TestValidateDNSEgressPoliciesAcceptsExplicitIndependentPolicies(t *testing.T) {
	policies := []DNSEgressPolicy{
		validDNSEgressPolicy("bootstrap-v4", DNSEgressClassBootstrap, "agent"),
		validDNSEgressPolicy("international-shared", DNSEgressClassInternational, "shared-instance"),
		validDNSEgressPolicy("domestic-shared", DNSEgressClassDomestic, "shared-instance"),
		validDNSEgressPolicy("client-1", DNSEgressClassPerClient, "mapping-1"),
	}
	if err := ValidateDNSEgressPolicies(policies); err != nil {
		t.Fatalf("valid typed DNS policy rejected: %v", err)
	}
}

func TestValidateDNSEgressPoliciesRejectsAmbiguousOrUnsafePolicies(t *testing.T) {
	tests := []struct {
		name string
		mutate func(*DNSEgressPolicy)
		want string
	}{
		{"implicit direct", func(p *DNSEgressPolicy) { p.EgressMode = "direct"; p.ProxyGroup = "" }, "unsupported egress mode"},
		{"missing proxy group", func(p *DNSEgressPolicy) { p.ProxyGroup = "" }, "explicit proxy group"},
		{"direct proxy group", func(p *DNSEgressPolicy) { p.ProxyGroup = "DIRECT" }, "DIRECT/REJECT"},
		{"unknown class", func(p *DNSEgressPolicy) { p.ResolverClass = "business-rule" }, "unknown resolver class"},
		{"bootstrap class routed", func(p *DNSEgressPolicy) {
			p.ResolverClass = DNSEgressClassBootstrap
			p.Endpoint = DNSEgressEndpoint{Address:"9.9.9.9", Port:853, Transport:"dot", TLSServerName:"dns.quad9.net", CertIdentity:"dns.quad9.net"}
		}, "bootstrap resolver must use"},
		{"bootstrap direct for routed class", func(p *DNSEgressPolicy) { p.EgressMode = DNSEgressModeBootstrap; p.ProxyGroup = "" }, "reserved for bootstrap"},
		{"invalid port", func(p *DNSEgressPolicy) { p.Endpoint.Port = 0 }, "port is invalid"},
		{"missing TLS identity", func(p *DNSEgressPolicy) { p.Endpoint.CertIdentity = "" }, "certificate identity"},
		{"wildcard host", func(p *DNSEgressPolicy) { p.Endpoint.Address = "*.example.net" }, "hostname must be exact"},
		{"verified without evidence", func(p *DNSEgressPolicy) { p.LifecycleState = DNSEgressStateVerified }, "verified state requires"},
		{"desired with runtime evidence", func(p *DNSEgressPolicy) { p.RuntimeObservation = "socket seen" }, "desired state cannot claim"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := validDNSEgressPolicy("dns-policy", DNSEgressClassInternational, "shared")
			tt.mutate(&p)
			err := ValidateDNSEgressPolicies([]DNSEgressPolicy{p})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v, want error containing %q", err, tt.want)
			}
		})
	}
}

func TestValidateDNSEgressPoliciesRejectsDuplicateIDsAndEndpoints(t *testing.T) {
	first := validDNSEgressPolicy("dns-a", DNSEgressClassInternational, "shared")
	duplicateID := validDNSEgressPolicy("dns-a", DNSEgressClassDomestic, "other")
	if err := ValidateDNSEgressPolicies([]DNSEgressPolicy{first, duplicateID}); err == nil || !strings.Contains(err.Error(), "duplicate DNS egress policy id") {
		t.Fatalf("duplicate policy id must fail, got %v", err)
	}
	duplicateEndpoint := validDNSEgressPolicy("dns-b", DNSEgressClassInternational, "shared")
	if err := ValidateDNSEgressPolicies([]DNSEgressPolicy{first, duplicateEndpoint}); err == nil || !strings.Contains(err.Error(), "duplicate DNS egress endpoint") {
		t.Fatalf("duplicate endpoint must fail, got %v", err)
	}
	secondEndpoint := duplicateEndpoint
	secondEndpoint.ID = "dns-c"
	secondEndpoint.Endpoint.Address = "resolver-2.example.net"
	if err := ValidateDNSEgressPolicies([]DNSEgressPolicy{first, secondEndpoint}); err != nil {
		t.Fatalf("multiple upstreams for one owner must be allowed: %v", err)
	}
}

func TestValidateDNSEgressPoliciesLifecycleEvidenceRequirements(t *testing.T) {
	applied := validDNSEgressPolicy("dns-applied", DNSEgressClassInternational, "shared")
	applied.LifecycleState = DNSEgressStateApplied
	applied.ConfigDigest = strings.Repeat("a", 64)
	if err := ValidateDNSEgressPolicies([]DNSEgressPolicy{applied}); err != nil {
		t.Fatalf("applied policy rejected: %v", err)
	}
	verified := applied
	verified.ID = "dns-verified"
	verified.Owner = "shared-verified"
	verified.LifecycleState = DNSEgressStateVerified
	verified.EndpointIdentity = "resolver.example.net"
	verified.RuntimeObservation = "proxy socket observed"
	if err := ValidateDNSEgressPolicies([]DNSEgressPolicy{verified}); err != nil {
		t.Fatalf("verified policy rejected: %v", err)
	}
}
