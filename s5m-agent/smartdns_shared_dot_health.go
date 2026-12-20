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

const smartDNSSharedDoTDiagnosticPath = "/usr/local/bin/s5m-smartdns-dot-diagnose"

type smartDNSSharedDoTUpstreamHealth struct {
	Family   string `json:"family"`
	Group    string `json:"group"`
	Endpoint string `json:"endpoint"`
	Healthy  bool   `json:"healthy"`
	Error    string `json:"error,omitempty"`
}

type smartDNSSharedDoTGroupHealth struct {
	Group   string `json:"group"`
	Healthy int    `json:"healthy"`
	Total   int    `json:"total"`
}

type smartDNSSharedDoTFamilyHealth struct {
	Family  string `json:"family"`
	Healthy int    `json:"healthy"`
	Total   int    `json:"total"`
}

type smartDNSSharedDoTSnapshot struct {
	Upstreams []smartDNSSharedDoTUpstreamHealth `json:"upstreams,omitempty"`
	Groups    []smartDNSSharedDoTGroupHealth    `json:"groups,omitempty"`
	Families  []smartDNSSharedDoTFamilyHealth   `json:"families,omitempty"`
	Error     string                            `json:"error,omitempty"`
	Available bool                              `json:"available"`
	Pending   bool                              `json:"pending"`
}

var (
	smartDNSSharedDoTEndpointLine = regexp.MustCompile(`^(IPv4|IPv6) (OK|FAIL) (\S+) \(group=([^,]+),.*\)$`)
	smartDNSSharedDoTGroupLine = regexp.MustCompile(`^DoH/443 group summary: (\S+) ([0-9]+)/([0-9]+) healthy$`)
)

var smartDNSSharedDoTCache = struct {
	sync.Mutex
	key       string
	snapshot  smartDNSSharedDoTSnapshot
	updatedAt time.Time
	running   bool
}{}

// Status collection must not block a Master heartbeat for the duration of
// several sequential TLS probes. Refresh in the background and reuse a
// config-hash-scoped snapshot for at most 30 seconds.
func smartDNSSharedDoTHealthSnapshot(configPath string) smartDNSSharedDoTSnapshot {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return smartDNSSharedDoTSnapshot{Error: safeSmartDNSDiagnostic(err.Error())}
	}
	sum := sha256.Sum256(data)
	key := configPath + ":" + hex.EncodeToString(sum[:])
	smartDNSSharedDoTCache.Lock()
	if smartDNSSharedDoTCache.key != key {
		smartDNSSharedDoTCache.key = key
		smartDNSSharedDoTCache.snapshot = smartDNSSharedDoTSnapshot{Pending: true}
		smartDNSSharedDoTCache.updatedAt = time.Time{}
	}
	if smartDNSSharedDoTCache.running {
		snapshot := smartDNSSharedDoTCache.snapshot
		snapshot.Pending = true
		smartDNSSharedDoTCache.Unlock()
		return snapshot
	}
	if !smartDNSSharedDoTCache.updatedAt.IsZero() && time.Since(smartDNSSharedDoTCache.updatedAt) < 30*time.Second {
		snapshot := smartDNSSharedDoTCache.snapshot
		smartDNSSharedDoTCache.Unlock()
		return snapshot
	}
	smartDNSSharedDoTCache.running = true
	smartDNSSharedDoTCache.snapshot.Pending = true
	snapshot := smartDNSSharedDoTCache.snapshot
	smartDNSSharedDoTCache.Unlock()

	go func() {
		result := smartDNSSharedDoTHealthSnapshotWithRunner(configPath, func(ctx context.Context, path string) ([]byte, error) {
			return exec.CommandContext(ctx, smartDNSSharedDoTDiagnosticPath, path).CombinedOutput()
		})
		smartDNSSharedDoTCache.Lock()
		if smartDNSSharedDoTCache.key == key {
			result.Pending = false
			smartDNSSharedDoTCache.snapshot = result
			smartDNSSharedDoTCache.updatedAt = time.Now()
		}
		smartDNSSharedDoTCache.running = false
		smartDNSSharedDoTCache.Unlock()
	}()
	return snapshot
}

// The diagnostic runs a temporary SmartDNS process so Mihomo's existing
// PROCESS-NAME,smartdns rules and upstream TLS policy remain authoritative.
// It never edits the active config or changes SmartDNS's live upstream policy.
func smartDNSSharedDoTHealthSnapshotWithRunner(
	configPath string,
	run func(context.Context, string) ([]byte, error),
) smartDNSSharedDoTSnapshot {
	if run == nil {
		return smartDNSSharedDoTSnapshot{Error: "shared DoH diagnostic runner is unavailable"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	output, runErr := run(ctx, configPath)
	snapshot := parseSmartDNSSharedDoTDiagnosticOutput(output)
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

func parseSmartDNSSharedDoTDiagnosticOutput(output []byte) smartDNSSharedDoTSnapshot {
	snapshot := smartDNSSharedDoTSnapshot{}
	families := map[string]*smartDNSSharedDoTFamilyHealth{}
	for _, raw := range strings.Split(string(output), "\n") {
		line := strings.TrimSpace(raw)
		if match := smartDNSSharedDoTEndpointLine.FindStringSubmatch(line); match != nil {
			family := strings.ToLower(match[1])
			item := smartDNSSharedDoTUpstreamHealth{
				Family: family, Group: match[4], Endpoint: match[3], Healthy: match[2] == "OK",
			}
			if !item.Healthy {
				if reason := strings.Index(line, "reason="); reason >= 0 {
					value := line[reason+len("reason="):]
					if end := strings.IndexAny(value, ",)"); end >= 0 {
						value = value[:end]
					}
					item.Error = strings.TrimSpace(value)
				}
			}
			snapshot.Upstreams = append(snapshot.Upstreams, item)
			stats := families[family]
			if stats == nil {
				stats = &smartDNSSharedDoTFamilyHealth{Family: family}
				families[family] = stats
			}
			stats.Total++
			if item.Healthy {
				stats.Healthy++
			}
			continue
		}
		if match := smartDNSSharedDoTGroupLine.FindStringSubmatch(line); match != nil {
			healthy, _ := strconv.Atoi(match[2])
			total, _ := strconv.Atoi(match[3])
			snapshot.Groups = append(snapshot.Groups, smartDNSSharedDoTGroupHealth{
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

func (snapshot smartDNSSharedDoTSnapshot) ready() bool {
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

func (snapshot smartDNSSharedDoTSnapshot) degraded() bool {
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
