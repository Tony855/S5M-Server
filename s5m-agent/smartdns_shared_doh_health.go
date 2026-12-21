package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const smartDNSSharedDoHDiagnosticPath = "/usr/local/bin/s5m-smartdns-doh-diagnose"

type smartDNSSharedDoHUpstreamHealth struct {
	Family   string `json:"family"`
	Group    string `json:"group"`
	Endpoint string `json:"endpoint"`
	Protocol string `json:"protocol"`
	RecordType string `json:"record_type"`
	Healthy  bool   `json:"healthy"`
	Error    string `json:"error,omitempty"`
}

type smartDNSSharedDoHGroupHealth struct {
	Group   string `json:"group"`
	Healthy int    `json:"healthy"`
	Total   int    `json:"total"`
}

type smartDNSSharedDoHFamilyHealth struct {
	Family  string `json:"family"`
	Healthy int    `json:"healthy"`
	Total   int    `json:"total"`
}

type smartDNSSharedDoHSnapshot struct {
	Upstreams []smartDNSSharedDoHUpstreamHealth `json:"upstreams,omitempty"`
	Groups    []smartDNSSharedDoHGroupHealth    `json:"groups,omitempty"`
	Families  []smartDNSSharedDoHFamilyHealth   `json:"families,omitempty"`
	Error     string                            `json:"error,omitempty"`
	Available bool                              `json:"available"`
	Pending   bool                              `json:"pending"`
}

var (
	smartDNSSharedDoHEndpointLine = regexp.MustCompile(`^(IPv4|IPv6) (OK|FAIL) (\S+) \(group=([^,]+),.*\)$`)
	smartDNSSharedDoHGroupLine = regexp.MustCompile(`^DoH/443 group summary: (\S+) ([0-9]+)/([0-9]+) healthypackage main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const smartDNSSharedDoHDiagnosticPath = "/usr/local/bin/s5m-smartdns-doh-diagnose"

type smartDNSSharedDoHUpstreamHealth struct {
	Family   string `json:"family"`
	Group    string `json:"group"`
	Endpoint string `json:"endpoint"`
	Protocol string `json:"protocol"`
	RecordType string `json:"record_type"`
	Healthy  bool   `json:"healthy"`
	Error    string `json:"error,omitempty"`
}

type smartDNSSharedDoHGroupHealth struct {
	Group   string `json:"group"`
	Healthy int    `json:"healthy"`
	Total   int    `json:"total"`
}

type smartDNSSharedDoHFamilyHealth struct {
	Family  string `json:"family"`
	Healthy int    `json:"healthy"`
	Total   int    `json:"total"`
}

type smartDNSSharedDoHSnapshot struct {
	Upstreams []smartDNSSharedDoHUpstreamHealth `json:"upstreams,omitempty"`
	Groups    []smartDNSSharedDoHGroupHealth    `json:"groups,omitempty"`
	Families  []smartDNSSharedDoHFamilyHealth   `json:"families,omitempty"`
	Error     string                            `json:"error,omitempty"`
	Available bool                              `json:"available"`
	Pending   bool                              `json:"pending"`
}

var (
	smartDNSSharedDoHEndpointLine = regexp.MustCompile(`^(IPv4|IPv6) (OK|FAIL) (\S+) \(group=([^,]+),.*\)$`)
	)
	smartDNSSharedDoHDetailLine = regexp.MustCompile(`^DoH/443 detail (\S+): (.*)package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const smartDNSSharedDoHDiagnosticPath = "/usr/local/bin/s5m-smartdns-doh-diagnose"

type smartDNSSharedDoHUpstreamHealth struct {
	Family   string `json:"family"`
	Group    string `json:"group"`
	Endpoint string `json:"endpoint"`
	Protocol string `json:"protocol"`
	RecordType string `json:"record_type"`
	Healthy  bool   `json:"healthy"`
	Error    string `json:"error,omitempty"`
}

type smartDNSSharedDoHGroupHealth struct {
	Group   string `json:"group"`
	Healthy int    `json:"healthy"`
	Total   int    `json:"total"`
}

type smartDNSSharedDoHFamilyHealth struct {
	Family  string `json:"family"`
	Healthy int    `json:"healthy"`
	Total   int    `json:"total"`
}

type smartDNSSharedDoHSnapshot struct {
	Upstreams []smartDNSSharedDoHUpstreamHealth `json:"upstreams,omitempty"`
	Groups    []smartDNSSharedDoHGroupHealth    `json:"groups,omitempty"`
	Families  []smartDNSSharedDoHFamilyHealth   `json:"families,omitempty"`
	Error     string                            `json:"error,omitempty"`
	Available bool                              `json:"available"`
	Pending   bool                              `json:"pending"`
}

var (
	smartDNSSharedDoHEndpointLine = regexp.MustCompile(`^(IPv4|IPv6) (OK|FAIL) (\S+) \(group=([^,]+),.*\)$`)
	)
)

var smartDNSSharedDoHCache = struct {
	sync.Mutex
	key       string
	snapshot  smartDNSSharedDoHSnapshot
	updatedAt time.Time
	running   bool
}{}

// Status collection must not block a Master heartbeat for the duration of
// several sequential TLS probes. Refresh in the background and reuse a
// config-hash-scoped snapshot for at most 30 seconds.
func smartDNSSharedDoHHealthSnapshot(configPath string) smartDNSSharedDoHSnapshot {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return smartDNSSharedDoHSnapshot{Error: safeSmartDNSDiagnostic(err.Error())}
	}
	sum := sha256.Sum256(data)
	key := configPath + ":" + hex.EncodeToString(sum[:])
	smartDNSSharedDoHCache.Lock()
	if smartDNSSharedDoHCache.key != key {
		smartDNSSharedDoHCache.key = key
		smartDNSSharedDoHCache.snapshot = smartDNSSharedDoHSnapshot{Pending: true}
		smartDNSSharedDoHCache.updatedAt = time.Time{}
	}
	if smartDNSSharedDoHCache.running {
		snapshot := smartDNSSharedDoHCache.snapshot
		snapshot.Pending = true
		smartDNSSharedDoHCache.Unlock()
		return snapshot
	}
	if !smartDNSSharedDoHCache.updatedAt.IsZero() && time.Since(smartDNSSharedDoHCache.updatedAt) < 30*time.Second {
		snapshot := smartDNSSharedDoHCache.snapshot
		smartDNSSharedDoHCache.Unlock()
		return snapshot
	}
	smartDNSSharedDoHCache.running = true
	smartDNSSharedDoHCache.snapshot.Pending = true
	snapshot := smartDNSSharedDoHCache.snapshot
	smartDNSSharedDoHCache.Unlock()

	go func() {
		result := smartDNSSharedDoHHealthSnapshotWithRunner(configPath, func(ctx context.Context, path string) ([]byte, error) {
			return exec.CommandContext(ctx, smartDNSSharedDoHDiagnosticPath, path).CombinedOutput()
		})
		smartDNSSharedDoHCache.Lock()
		if smartDNSSharedDoHCache.key == key {
			result.Pending = false
			smartDNSSharedDoHCache.snapshot = result
			smartDNSSharedDoHCache.updatedAt = time.Now()
		}
		smartDNSSharedDoHCache.running = false
		smartDNSSharedDoHCache.Unlock()
	}()
	return snapshot
}

// The diagnostic runs a temporary SmartDNS process so Mihomo's existing
// PROCESS-NAME,smartdns rules and upstream TLS policy remain authoritative.
// It never edits the active config or changes SmartDNS's live upstream policy.
func smartDNSSharedDoHHealthSnapshotWithRunner(
	configPath string,
	run func(context.Context, string) ([]byte, error),
) smartDNSSharedDoHSnapshot {
	if run == nil {
		return smartDNSSharedDoHSnapshot{Error: "shared DoH diagnostic runner is unavailable"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	output, runErr := run(ctx, configPath)
	snapshot := parseSmartDNSSharedDoHDiagnosticOutput(output)
	if len(snapshot.Upstreams) == 0 {
		if runErr != nil {
			snapshot.Error = safeSmartDNSDiagnostic(strings.TrimSpace(string(output) + " " + runErr.Error()))
		} else {
			snapshot.Error = "shared DoH diagnostic returned no upstream results"
		}
		return snapshot
	}
	snapshot.Available = true
	if runErr != nil {
		// The script exits non-zero when at least one configured group has no
		// verified endpoint. Preserve its per-endpoint results instead of
		// collapsing a partial-family outage into a generic command failure.
		snapshot.Error = safeSmartDNSDiagnostic(runErr.Error())
	}
	return snapshot
}

func parseSmartDNSSharedDoHDiagnosticOutput(output []byte) smartDNSSharedDoHSnapshot {
	snapshot := smartDNSSharedDoHSnapshot{}
	families := map[string]*smartDNSSharedDoHFamilyHealth{}
	for _, raw := range strings.Split(string(output), "\n") {
		line := strings.TrimSpace(raw)
		if match := smartDNSSharedDoHDetailLine.FindStringSubmatch(line); match != nil {
			for i := len(snapshot.Upstreams)-1; i >= 0; i-- {
				if snapshot.Upstreams[i].Endpoint == match[1] && !snapshot.Upstreams[i].Healthy {
					detail := safeSmartDNSDiagnostic(match[2])
					if snapshot.Upstreams[i].Error != "" { snapshot.Upstreams[i].Error += "; " }
					snapshot.Upstreams[i].Error += detail
					break
				}
			}
			continue
		}
		if match := smartDNSSharedDoHEndpointLine.FindStringSubmatch(line); match != nil {
			family := strings.ToLower(match[1])
			item := smartDNSSharedDoHUpstreamHealth{
				Family: family, Group: match[4], Endpoint: match[3], Protocol: "DoH/HTTPS", RecordType: "A", Healthy: match[2] == "OK",
			}
			if !item.Healthy {
				if reason := strings.Index(line, "reason="); reason >= 0 {
					value := line[reason+len("reason="):]
					if end := strings.Index(value, ")"); end >= 0 {
						value = value[:end]
					}
					item.Error = strings.TrimSpace(value)
				}
			}
			snapshot.Upstreams = append(snapshot.Upstreams, item)
			stats := families[family]
			if stats == nil {
				stats = &smartDNSSharedDoHFamilyHealth{Family: family}
				families[family] = stats
			}
			stats.Total++
			if item.Healthy {
				stats.Healthy++
			}
			continue
		}
		if match := smartDNSSharedDoHGroupLine.FindStringSubmatch(line); match != nil {
			healthy, _ := strconv.Atoi(match[2])
			total, _ := strconv.Atoi(match[3])
			snapshot.Groups = append(snapshot.Groups, smartDNSSharedDoHGroupHealth{
				Group: match[1], Healthy: healthy, Total: total,
			})
		}
	}
	for _, family := range []string{"ipv4", "ipv6"} {
		if stats := families[family]; stats != nil {
			snapshot.Families = append(snapshot.Families, *stats)
		}
	}
	return snapshot
}

func (snapshot smartDNSSharedDoHSnapshot) ready() bool {
	if !snapshot.Available || len(snapshot.Upstreams) == 0 {
		return false
	}
	if len(snapshot.Groups) > 0 {
		for _, group := range snapshot.Groups {
			if group.Total > 0 && group.Healthy == 0 {
				return false
			}
		}
		return true
	}
	for _, upstream := range snapshot.Upstreams {
		if upstream.Healthy {
			return true
		}
	}
	return false
}

func (snapshot smartDNSSharedDoHSnapshot) degraded() bool {
	if !snapshot.Available {
		return false
	}
	for _, upstream := range snapshot.Upstreams {
		if !upstream.Healthy {
			return true
		}
	}
	for _, group := range snapshot.Groups {
		if group.Total > 0 && group.Healthy == 0 {
			return true
		}
	}
	return false
}
