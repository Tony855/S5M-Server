package app

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
)

const (
	DNSEgressClassBootstrap     = "bootstrap"
	DNSEgressClassInternational = "international"
	DNSEgressClassDomestic     = "domestic"
	DNSEgressClassPerClient    = "per-client"

	DNSEgressModeProxy    = "proxy"
	DNSEgressModeBootstrap = "bootstrap"

	DNSEgressStateDesired  = "desired"
	DNSEgressStateApplied  = "applied"
	DNSEgressStateVerified = "verified"
)

var dnsEgressIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$`)
var dnsEgressDigestPattern = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)

// DNSEgressEndpoint is an explicit remote resolver endpoint. TLS identity is
// deliberately separate from the network host so an IP endpoint can still
// require a specific DNS certificate identity.
type DNSEgressEndpoint struct {
	Address       string `json:"address"`
	Port          int    `json:"port"`
	Transport     string `json:"transport"`
	TLSServerName string `json:"tls_server_name,omitempty"`
	CertIdentity  string `json:"certificate_identity,omitempty"`
}

// DNSEgressPolicy describes DNS transport independently of business routing.
// DIRECT is never a valid routed-DNS mode; the bootstrap class is the only
// narrowly-scoped direct exception.
type DNSEgressPolicy struct {
	ID                 string             `json:"id"`
	ResolverClass      string             `json:"resolver_class"`
	Endpoint           DNSEgressEndpoint  `json:"endpoint"`
	EgressMode         string             `json:"egress_mode"`
	ProxyGroup         string             `json:"proxy_group,omitempty"`
	Owner              string             `json:"owner"`
	LifecycleState     string             `json:"lifecycle_state"`
	ConfigDigest       string             `json:"config_digest,omitempty"`
	ValidatorVersion   string             `json:"validator_version"`
	EndpointIdentity   string             `json:"endpoint_identity,omitempty"`
	RuntimeObservation string             `json:"runtime_observation,omitempty"`
}

// ValidateDNSEgressPolicies validates a complete DNS-only policy set. It has
// no business-mode input and cannot inherit DIRECT/fallback behavior from it.
func ValidateDNSEgressPolicies(policies []DNSEgressPolicy) error {
	if len(policies) == 0 || len(policies) > 128 {
		return fmt.Errorf("DNS egress policy count must be between 1 and 128")
	}
	ids := make(map[string]bool, len(policies))
	endpoints := make(map[string]bool, len(policies))
	for i, policy := range policies {
		if !dnsEgressIDPattern.MatchString(policy.ID) {
			return fmt.Errorf("DNS egress policy %d has invalid id", i+1)
		}
		if ids[policy.ID] {
			return fmt.Errorf("duplicate DNS egress policy id %q", policy.ID)
		}
		ids[policy.ID] = true
		if strings.TrimSpace(policy.Owner) == "" || len(policy.Owner) > 128 {
			return fmt.Errorf("DNS egress policy %q requires an exact owner", policy.ID)
		}
		endpointKey := strings.ToLower(policy.ResolverClass + "|" + policy.Owner + "|" +
			policy.Endpoint.Address + "|" + fmt.Sprint(policy.Endpoint.Port) + "|" + policy.Endpoint.Transport)
		if endpoints[endpointKey] {
			return fmt.Errorf("duplicate DNS egress endpoint for owner %q and class %q", policy.Owner, policy.ResolverClass)
		}
		endpoints[endpointKey] = true
		if strings.TrimSpace(policy.ValidatorVersion) == "" || len(policy.ValidatorVersion) > 64 {
			return fmt.Errorf("DNS egress policy %q requires a validator version", policy.ID)
		}
		if err := validateDNSEgressClass(policy.ResolverClass); err != nil {
			return fmt.Errorf("DNS egress policy %q: %w", policy.ID, err)
		}
		if err := validateDNSEgressEndpoint(policy.ResolverClass, policy.Endpoint); err != nil {
			return fmt.Errorf("DNS egress policy %q: %w", policy.ID, err)
		}
		switch policy.EgressMode {
		case DNSEgressModeBootstrap:
			if policy.ResolverClass != DNSEgressClassBootstrap {
				return fmt.Errorf("DNS egress policy %q: direct bootstrap path is reserved for bootstrap resolver class", policy.ID)
			}
			if strings.TrimSpace(policy.ProxyGroup) != "" {
				return fmt.Errorf("DNS egress policy %q: bootstrap path must not name a proxy group", policy.ID)
			}
		case DNSEgressModeProxy:
			if policy.ResolverClass == DNSEgressClassBootstrap {
				return fmt.Errorf("DNS egress policy %q: bootstrap resolver must use its explicit bootstrap path", policy.ID)
			}
			if strings.TrimSpace(policy.ProxyGroup) == "" || len(policy.ProxyGroup) > 100 {
				return fmt.Errorf("DNS egress policy %q: routed DNS requires an explicit proxy group", policy.ID)
			}
			if strings.EqualFold(strings.TrimSpace(policy.ProxyGroup), "DIRECT") ||
				strings.EqualFold(strings.TrimSpace(policy.ProxyGroup), "REJECT") {
				return fmt.Errorf("DNS egress policy %q: DIRECT/REJECT cannot be a DNS proxy group", policy.ID)
			}
		default:
			return fmt.Errorf("DNS egress policy %q has unsupported egress mode %q", policy.ID, policy.EgressMode)
		}
		switch policy.LifecycleState {
		case DNSEgressStateDesired:
			if policy.ConfigDigest != "" || policy.RuntimeObservation != "" {
				return fmt.Errorf("DNS egress policy %q: desired state cannot claim applied digest or runtime observation", policy.ID)
			}
		case DNSEgressStateApplied:
			if !dnsEgressDigestPattern.MatchString(policy.ConfigDigest) {
				return fmt.Errorf("DNS egress policy %q: applied state requires a SHA-256 config digest", policy.ID)
			}
		case DNSEgressStateVerified:
			if !dnsEgressDigestPattern.MatchString(policy.ConfigDigest) ||
				strings.TrimSpace(policy.EndpointIdentity) == "" ||
				strings.TrimSpace(policy.RuntimeObservation) == "" {
				return fmt.Errorf("DNS egress policy %q: verified state requires digest, endpoint identity and runtime observation", policy.ID)
			}
		default:
			return fmt.Errorf("DNS egress policy %q has unsupported lifecycle state %q", policy.ID, policy.LifecycleState)
		}
	}
	return nil
}

func validateDNSEgressClass(class string) error {
	switch class {
	case DNSEgressClassBootstrap, DNSEgressClassInternational, DNSEgressClassDomestic, DNSEgressClassPerClient:
		return nil
	default:
		return fmt.Errorf("unknown resolver class %q", class)
	}
}

func validateDNSEgressEndpoint(class string, endpoint DNSEgressEndpoint) error {
	host := strings.TrimSpace(endpoint.Address)
	if host == "" || len(host) > 253 || strings.ContainsAny(host, " \t\r\n") {
		return fmt.Errorf("resolver endpoint requires one exact address")
	}
	if endpoint.Port < 1 || endpoint.Port > 65535 {
		return fmt.Errorf("resolver endpoint port is invalid")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			return fmt.Errorf("resolver endpoint address must be a usable unicast address")
		}
	} else {
		if net.ParseIP(host) != nil || strings.ContainsAny(host, "*/:@[]") || strings.HasSuffix(host, ".") {
			return fmt.Errorf("resolver endpoint hostname must be exact")
		}
		for _, label := range strings.Split(strings.ToLower(host), ".") {
			if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return fmt.Errorf("resolver endpoint hostname is invalid")
			}
			for _, r := range label {
				if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
					return fmt.Errorf("resolver endpoint hostname is invalid")
				}
			}
		}
	}
	switch endpoint.Transport {
	case "udp", "tcp":
		if endpoint.TLSServerName != "" || endpoint.CertIdentity != "" {
			return fmt.Errorf("non-TLS resolver transport cannot carry TLS identity fields")
		}
	case "dot", "doh", "doq", "doh3":
		validPort := false
		switch endpoint.Transport {
		case "dot", "doq":
			validPort = endpoint.Port == 853
		case "doh", "doh3":
			validPort = endpoint.Port == 443 || endpoint.Port == 8443
		}
		if !validPort || strings.TrimSpace(endpoint.TLSServerName) == "" ||
			strings.TrimSpace(endpoint.CertIdentity) == "" {
			return fmt.Errorf("TLS resolver transport requires its supported port, TLS server name and certificate identity")
		}
		if strings.ContainsAny(endpoint.TLSServerName, " \t\r\n*/") ||
			strings.ContainsAny(endpoint.CertIdentity, " \t\r\n") {
			return fmt.Errorf("TLS resolver identity must be exact")
		}
	default:
		return fmt.Errorf("unsupported resolver transport %q", endpoint.Transport)
	}
	if class == DNSEgressClassBootstrap && endpoint.Transport != "dot" {
		return fmt.Errorf("bootstrap resolver must use DNS-over-TLS")
	}
	return nil
}
