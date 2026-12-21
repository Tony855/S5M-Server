package main

import (
	"context"
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const smartDNSPerClientDoHProbeTimeout = 3 * time.Second

type smartDNSPerClientDoHUpstream struct {
	Group    string
	Family   string
	Listener string
	Proxy    string
	Endpoint string
	ServerName string
	URLHost string
	Path string
}

type smartDNSPerClientDoHHealth struct {
	ClientGroup string `json:"client_group"`
	Family string `json:"family"`
	Listener string `json:"listener"`
	Endpoint string `json:"endpoint"`
	Protocol string `json:"protocol"`
	RecordType string `json:"record_type"`
	Healthy bool `json:"healthy"`
	Error string `json:"error,omitempty"`
}

func parseSmartDNSPerClientDoHUpstreams(data []byte) ([]smartDNSPerClientDoHUpstream, error) {
	listeners := make(map[string]string)
	upstreams := make([]smartDNSPerClientDoHUpstream, 0)
	for lineNo, raw := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		fields := strings.Fields(strings.TrimSpace(raw))
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") || strings.HasPrefix(fields[0], ";") { continue }
		switch fields[0] {
		case "proxy-server":
			if len(fields) != 4 || !strings.HasPrefix(fields[1], "socks5://") || fields[2] != "-name" {
				return nil, fmt.Errorf("line %d: invalid per-client SOCKS listener declaration", lineNo+1)
			}
			name := fields[3]
			host, port, err := net.SplitHostPort(strings.TrimPrefix(fields[1], "socks5://"))
			ip := net.ParseIP(strings.Trim(host, "[]"))
			if err != nil || ip == nil || !ip.IsLoopback() { return nil, fmt.Errorf("line %d: per-client SOCKS listener must use a loopback IP", lineNo+1) }
			p, err := strconv.Atoi(port)
			if err != nil || p < 1 || p > 65535 { return nil, fmt.Errorf("line %d: invalid SOCKS listener port", lineNo+1) }
			if _, exists := listeners[name]; exists { return nil, fmt.Errorf("line %d: duplicate SOCKS listener %q", lineNo+1, name) }
			listeners[name] = net.JoinHostPort(host, port)
		case "server-https":
			if len(fields) < 2 { return nil, fmt.Errorf("line %d: missing DoH URL", lineNo+1) }
			endpointURL, err := url.Parse(fields[1])
			if err != nil || endpointURL.Scheme != "https" || endpointURL.Hostname() == "" || endpointURL.User != nil || endpointURL.Fragment != "" || (endpointURL.Port() != "" && endpointURL.Port() != "443") {
				return nil, fmt.Errorf("line %d: invalid HTTPS DoH endpoint", lineNo+1)
			}
			hostIP, group, proxy, serverName, verifyName := "", "", "", "", ""
			for i := 2; i < len(fields); i++ {
				// SmartDNS boolean flags do not take a following value.
				if fields[i] == "-exclude-default-group" {
					continue
				}
				if i+1 >= len(fields) { return nil, fmt.Errorf("line %d: option %s has no value", lineNo+1, fields[i]) }
				switch fields[i] {
				case "-host-ip": hostIP = fields[i+1]; i++
				case "-group": group = fields[i+1]; i++
				case "-proxy": proxy = fields[i+1]; i++
				case "-host-name": serverName = fields[i+1]; i++
				case "-tls-host-verify": verifyName = fields[i+1]; i++
				}
			}
			if proxy == "" { continue } // Shared-mode DoH is probed by the shared-upstream health path.
			ip := net.ParseIP(strings.Trim(hostIP, "[]"))
			if ip == nil || group == "" || serverName == "" || verifyName != serverName || !strings.EqualFold(endpointURL.Hostname(), serverName) {
				return nil, fmt.Errorf("line %d: incomplete per-client DoH upstream or mismatched TLS identity", lineNo+1)
			}
			family := "ipv4"
			if ip.To4() == nil { family = "ipv6" }
			path := endpointURL.EscapedPath()
			if path == "" { path = "/" }
			upstreams = append(upstreams, smartDNSPerClientDoHUpstream{
				Group: group, Family: family, Listener: proxy, Proxy: proxy,
				Endpoint: net.JoinHostPort(ip.String(), "443"), ServerName: serverName,
				URLHost: endpointURL.Host, Path: path,
			})
		}
	}
	if len(upstreams) == 0 { return nil, fmt.Errorf("no per-client DoH upstreams found") }
	for _, upstream := range upstreams {
		if _, ok := listeners[upstream.Listener]; !ok { return nil, fmt.Errorf("DoH upstream references unknown SOCKS listener %q", upstream.Listener) }
		want := "ipv4"
		if strings.Contains(upstream.Listener, "-ipv6-") { want = "ipv6" }
		if !strings.Contains(upstream.Listener, "-"+want+"-") || want != upstream.Family {
			return nil, fmt.Errorf("DoH endpoint %s family does not match listener %s", upstream.Endpoint, upstream.Listener)
		}
	}
	for name := range listeners {
		if !strings.Contains(name, "-ipv4-") && !strings.Contains(name, "-ipv6-") { return nil, fmt.Errorf("unknown per-client listener family %q", name) }
	}
	return upstreams, nil
}

func probeSmartDNSPerClientDoHUpstream(ctx context.Context, listenerAddress string, upstream smartDNSPerClientDoHUpstream) error {
	return probeSmartDNSPerClientDoHUpstreamWithRootCAs(ctx, listenerAddress, upstream, nil)
}

func probeSmartDNSPerClientDoHUpstreamWithRootCAs(ctx context.Context, listenerAddress string, upstream smartDNSPerClientDoHUpstream, roots *x509.CertPool) error {
	dialer := &net.Dialer{Timeout: smartDNSPerClientDoHProbeTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", listenerAddress)
	if err != nil { return fmt.Errorf("connect SOCKS listener: %w", err) }
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(smartDNSPerClientDoHProbeTimeout)); err != nil { return fmt.Errorf("set SOCKS5 connection deadline: %w", err) }
	if _, err = conn.Write([]byte{5, 1, 0}); err != nil { return fmt.Errorf("SOCKS greeting: %w", err) }
	var greeting [2]byte
	if _, err = io.ReadFull(conn, greeting[:]); err != nil { return fmt.Errorf("SOCKS5 greeting response: %w", err) }; if greeting != [2]byte{5, 0} { return fmt.Errorf("SOCKS5 no-auth negotiation rejected: version=%d method=%d", greeting[0], greeting[1]) }
	host, portText, err := net.SplitHostPort(upstream.Endpoint)
	if err != nil { return fmt.Errorf("invalid DoH endpoint: %w", err) }
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil { return fmt.Errorf("DoH endpoint must use a pinned literal IP: %w", err) }
	port, err := strconv.Atoi(portText)
	if err != nil || port != 443 { return fmt.Errorf("DoH endpoint must use HTTPS/443") }
	request := []byte{5, 1, 0}
	if ip.Is4() { request = append(request, 1); a := ip.As4(); request = append(request, a[:]...) } else { request = append(request, 4); a := ip.As16(); request = append(request, a[:]...) }
	request = append(request, byte(port>>8), byte(port))
	if _, err = conn.Write(request); err != nil { return fmt.Errorf("SOCKS CONNECT: %w", err) }
	var reply [4]byte
	if _, err = io.ReadFull(conn, reply[:]); err != nil { return fmt.Errorf("SOCKS5 CONNECT response: %w", err) }; if reply[0] != 5 || reply[1] != 0 { return fmt.Errorf("SOCKS5 CONNECT rejected: version=%d reply=%d", reply[0], reply[1]) }
	switch reply[3] {
	case 1: var b [4]byte; if _,err=io.ReadFull(conn,b[:]);err!=nil{return fmt.Errorf("read SOCKS IPv4 bind address: %w",err)}
	case 4: var b [16]byte; if _,err=io.ReadFull(conn,b[:]);err!=nil{return fmt.Errorf("read SOCKS IPv6 bind address: %w",err)}
	case 3: var n [1]byte; if _,err=io.ReadFull(conn,n[:]);err!=nil{return fmt.Errorf("read SOCKS5 domain bind address length: %w",err)}; b:=make([]byte,int(n[0])+2);if _,err=io.ReadFull(conn,b);err!=nil{return fmt.Errorf("read SOCKS5 domain bind address and port: %w",err)}
	default: return fmt.Errorf("invalid SOCKS bind address type")
	}
	var bindPort [2]byte
	if reply[3] != 3 { if _,err=io.ReadFull(conn,bindPort[:]);err!=nil{return fmt.Errorf("read SOCKS5 bind port: %w",err)} }
	tlsConn := tls.Client(conn, &tls.Config{MinVersion:tls.VersionTLS12, ServerName:upstream.ServerName, RootCAs: roots})
	if err := tlsConn.HandshakeContext(ctx); err != nil { return fmt.Errorf("DoH TLS verification: %w", err) }
	defer tlsConn.Close()
	query := make([]byte, 12)
	if _, err := rand.Read(query[:2]); err != nil { return fmt.Errorf("DNS transaction ID: %w", err) }
	binary.BigEndian.PutUint16(query[2:4], 0x0100)
	binary.BigEndian.PutUint16(query[4:6], 1)
	for _, label := range []string{"cloudflare", "com"} { query=append(query,byte(len(label))); query=append(query,label...) }
	query=append(query,0,0,1,0,1)
	path := upstream.Path; if path == "" { path = "/dns-query" }
	hostHeader := upstream.URLHost; if hostHeader == "" { hostHeader = upstream.ServerName }
	req, err := http.NewRequest(http.MethodPost, "https://"+hostHeader+path, bytes.NewReader(query))
	if err != nil { return fmt.Errorf("build DoH request: %w", err) }
	req.Host = hostHeader
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("User-Agent", "S5M-DoH-Health-Probe")
	if err := req.Write(tlsConn); err != nil { return fmt.Errorf("write DoH HTTP request: %w", err) }
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), req)
	if err != nil { return fmt.Errorf("read DoH HTTP response: %w", err) }
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK { return fmt.Errorf("DoH endpoint returned HTTP %d", resp.StatusCode) }
	if !strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "application/dns-message") { return fmt.Errorf("DoH endpoint returned unexpected Content-Type %q", resp.Header.Get("Content-Type")) }
	response, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil { return fmt.Errorf("read DoH DNS response: %w", err) }
	if len(response) > 4096 { return fmt.Errorf("DoH DNS response exceeds 4096 bytes: %d", len(response)) }; if err := smartDNSResponseValidationError(response, binary.BigEndian.Uint16(query[:2]), 1); err != nil { return fmt.Errorf("DoH DNS record_type=A: %w", err) }
	return nil
}

func smartDNSPerClientDoHHealthSnapshot(data []byte) []smartDNSPerClientDoHHealth {
	return smartDNSPerClientDoHHealthSnapshotWithProbe(data, probeSmartDNSPerClientDoHUpstream)
}

// smartDNSPerClientDoHHealthSnapshotWithProbe refreshes every configured
// client/family tuple on each collection. Keeping the probe injectable makes
// tuple isolation and recovery observable in deterministic tests without
// replacing the production SOCKS5/TLS/DNS probe.
func smartDNSPerClientDoHHealthSnapshotWithProbe(
	data []byte,
	probe func(context.Context, string, smartDNSPerClientDoHUpstream) error,
) []smartDNSPerClientDoHHealth {
	upstreams, err := parseSmartDNSPerClientDoHUpstreams(data)
	if err != nil {
		return []smartDNSPerClientDoHHealth{{Protocol: "configuration", RecordType: "A", Error: safeSmartDNSDiagnostic(fmt.Sprintf("check=per-client-doh-config target=smartdns.conf protocol=configuration record_type=A: %s", err.Error()))}}
	}
	listeners := make(map[string]string)
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 4 && fields[0] == "proxy-server" && fields[2] == "-name" {
			u := strings.TrimPrefix(fields[1], "socks5://")
			if host, port, err := net.SplitHostPort(u); err == nil {
				listeners[fields[3]] = net.JoinHostPort(host, port)
			}
		}
	}
	results := make([]smartDNSPerClientDoHHealth, len(upstreams))
	var wg sync.WaitGroup
	for i, upstream := range upstreams {
		wg.Add(1)
		go func(i int, u smartDNSPerClientDoHUpstream) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), smartDNSPerClientDoHProbeTimeout)
			defer cancel()
			results[i] = smartDNSPerClientDoHHealth{
				ClientGroup: u.Group,
				Family:      u.Family,
				Listener:    u.Listener,
				Endpoint:    u.Endpoint,
				Protocol:    "SOCKS5+TLS/HTTPS",
				RecordType:  "A",
			}
			if probe == nil {
				results[i].Error = fmt.Sprintf("target=%s listener=%s protocol=%s record_type=%s: DoH probe is unavailable", u.Endpoint, listeners[u.Listener], results[i].Protocol, results[i].RecordType)
				return
			}
			if err := probe(ctx, listeners[u.Listener], u); err != nil {
				results[i].Error = safeSmartDNSDiagnostic(fmt.Sprintf("target=%s listener=%s protocol=%s record_type=%s: %s", u.Endpoint, listeners[u.Listener], results[i].Protocol, results[i].RecordType, err.Error()))
			} else {
				results[i].Healthy = true
			}
		}(i, upstream)
	}
	wg.Wait()
	return results
}

func smartDNSPerClientDoHFamilyHealthy(health []smartDNSPerClientDoHHealth, group, family string) bool {
	for _,item:=range health{if item.ClientGroup==group&&item.Family==family&&item.Healthy{return true}}
	return false
}

func smartDNSPerClientDoHGroupHealthy(health []smartDNSPerClientDoHHealth, group string) bool {
	for _,item:=range health{if item.ClientGroup==group&&item.Healthy{return true}}
	return false
}

func smartDNSPerClientDoHHealthDegraded(health []smartDNSPerClientDoHHealth) bool {
	for _, item := range health {
		if !item.Healthy {
			return true
		}
	}
	return false
}

func smartDNSPerClientDoHHealthReady(data []byte, health []smartDNSPerClientDoHHealth) bool {
	if _,err:=parseSmartDNSPerClientDoHUpstreams(data);err!=nil{return false}
	// Do not convert a single client/family outage into a global SmartDNS
	// restart. Keep the resolver service available while any pinned client
	// upstream remains healthy; the tuple snapshot reports degraded paths
	// individually so the controller can recover only the affected tuple.
	for _,item:=range health{if item.Healthy{return true}}
	return false
}

func smartDNSPerClientDoHHealthy(data []byte) bool {
	return smartDNSPerClientDoHHealthReady(data, smartDNSPerClientDoHHealthSnapshot(data))
}
