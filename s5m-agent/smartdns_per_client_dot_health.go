package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const smartDNSPerClientDoTProbeTimeout = 3 * time.Second

type smartDNSPerClientDoTUpstream struct {
	Group    string
	Family   string
	Listener string
	Proxy    string
	Endpoint string
	ServerName string
}

type smartDNSPerClientDoTHealth struct {
	ClientGroup string `json:"client_group"`
	Family string `json:"family"`
	Listener string `json:"listener"`
	Endpoint string `json:"endpoint"`
	Healthy bool `json:"healthy"`
	Error string `json:"error,omitempty"`
}

func parseSmartDNSPerClientDoTUpstreams(data []byte) ([]smartDNSPerClientDoTUpstream, error) {
	listeners := make(map[string]string)
	upstreams := make([]smartDNSPerClientDoTUpstream, 0)
	for lineNo, raw := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		fields := strings.Fields(strings.TrimSpace(raw))
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") || strings.HasPrefix(fields[0], ";") { continue }
		switch fields[0] {
		case "proxy-server":
			if len(fields) != 4 || !strings.HasPrefix(fields[1], "socks5://") || fields[2] != "-name" {
				return nil, fmt.Errorf("line %d: invalid per-client SOCKS listener declaration", lineNo+1)
			}
			name := fields[3]
			u := strings.TrimPrefix(fields[1], "socks5://")
			host, port, err := net.SplitHostPort(u)
			if err != nil || net.ParseIP(strings.Trim(host, "[]")) == nil || !net.ParseIP(strings.Trim(host, "[]")).IsLoopback() {
				return nil, fmt.Errorf("line %d: per-client SOCKS listener must use a loopback IP", lineNo+1)
			}
			if _, err := strconv.Atoi(port); err != nil { return nil, fmt.Errorf("line %d: invalid SOCKS listener port", lineNo+1) }
			if _, exists := listeners[name]; exists { return nil, fmt.Errorf("line %d: duplicate SOCKS listener %q", lineNo+1, name) }
			listeners[name] = net.JoinHostPort(host, port)
		case "server-tls":
			if len(fields) < 2 { continue }
			host, port, err := net.SplitHostPort(strings.Trim(fields[1], "[]"))
			if err != nil {
				// net.SplitHostPort requires bracketed IPv6; preserve the original endpoint below.
				host, port, err = net.SplitHostPort(fields[1])
			}
			if err != nil || net.ParseIP(strings.Trim(host, "[]")) == nil { continue }
			ip := net.ParseIP(strings.Trim(host, "[]"))
			family := "ipv4"
			if ip.To4() == nil { family = "ipv6" }
			group, proxy, serverName := "", "", ""
			for i := 2; i < len(fields); i++ {
				if i+1 >= len(fields) { break }
				switch fields[i] {
				case "-group": group = fields[i+1]; i++
				case "-proxy": proxy = fields[i+1]; i++
				case "-host-name": serverName = fields[i+1]; i++
				case "-tls-host-verify": i++
				}
			}
			if proxy == "" { continue } // Shared-mode upstreams are not per-client probes.
			if group == "" || serverName == "" || port != "853" { return nil, fmt.Errorf("line %d: incomplete per-client DoT upstream", lineNo+1) }
			upstreams = append(upstreams, smartDNSPerClientDoTUpstream{Group:group, Family:family, Listener:proxy, Proxy:proxy, Endpoint:net.JoinHostPort(ip.String(), port), ServerName:serverName})
		}
	}
	if len(upstreams) == 0 { return nil, fmt.Errorf("no per-client DoT upstreams found") }
	for _, upstream := range upstreams {
		if _, ok := listeners[upstream.Listener]; !ok { return nil, fmt.Errorf("DoT upstream references unknown SOCKS listener %q", upstream.Listener) }
		want := "ipv4"
		if strings.Contains(upstream.Listener, "-ipv6-") { want = "ipv6" }
		if !strings.Contains(upstream.Listener, "-"+want+"-") || want != upstream.Family {
			return nil, fmt.Errorf("DoT endpoint %s family does not match listener %s", upstream.Endpoint, upstream.Listener)
		}
	}
	for name := range listeners {
		if !strings.Contains(name, "-ipv4-") && !strings.Contains(name, "-ipv6-") { return nil, fmt.Errorf("unknown per-client listener family %q", name) }
	}
	return upstreams, nil
}

func probeSmartDNSPerClientDoTUpstream(ctx context.Context, listenerAddress string, upstream smartDNSPerClientDoTUpstream) error {
	return probeSmartDNSPerClientDoTUpstreamWithRootCAs(ctx, listenerAddress, upstream, nil)
}

func probeSmartDNSPerClientDoTUpstreamWithRootCAs(ctx context.Context, listenerAddress string, upstream smartDNSPerClientDoTUpstream, roots *x509.CertPool) error {
	dialer := &net.Dialer{Timeout: smartDNSPerClientDoTProbeTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", listenerAddress)
	if err != nil { return fmt.Errorf("connect SOCKS listener: %w", err) }
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(smartDNSPerClientDoTProbeTimeout))
	// SOCKS5 no-auth negotiation.
	if _, err = conn.Write([]byte{5, 1, 0}); err != nil { return fmt.Errorf("SOCKS greeting: %w", err) }
	var greeting [2]byte
	if _, err = io.ReadFull(conn, greeting[:]); err != nil || greeting != [2]byte{5, 0} { return fmt.Errorf("SOCKS listener rejected no-auth negotiation") }
	host, portText, err := net.SplitHostPort(upstream.Endpoint)
	if err != nil { return fmt.Errorf("invalid DoT endpoint: %w", err) }
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil { return fmt.Errorf("DoT endpoint must be a literal IP: %w", err) }
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 { return fmt.Errorf("invalid DoT port") }
	request := []byte{5, 1, 0}
	if ip.Is4() {
		request = append(request, 1)
		a := ip.As4(); request = append(request, a[:]...)
	} else {
		request = append(request, 4)
		a := ip.As16(); request = append(request, a[:]...)
	}
	request = append(request, byte(port>>8), byte(port))
	if _, err = conn.Write(request); err != nil { return fmt.Errorf("SOCKS CONNECT: %w", err) }
	var reply [4]byte
	if _, err = io.ReadFull(conn, reply[:]); err != nil || reply[0] != 5 || reply[1] != 0 { return fmt.Errorf("SOCKS CONNECT to DoT endpoint failed") }
	switch reply[3] {
	case 1: var b [4]byte; if _, err=io.ReadFull(conn,b[:]); err!=nil{return fmt.Errorf("read SOCKS IPv4 bind address: %w",err)}
	case 4: var b [16]byte; if _, err=io.ReadFull(conn,b[:]); err!=nil{return fmt.Errorf("read SOCKS IPv6 bind address: %w",err)}
	case 3: var n [1]byte; if _,err=io.ReadFull(conn,n[:]);err!=nil{return err}; b:=make([]byte,int(n[0])+2);if _,err=io.ReadFull(conn,b);err!=nil{return err}
	default: return fmt.Errorf("invalid SOCKS bind address type")
	}
	var bindPort [2]byte
	if reply[3] != 3 { if _,err=io.ReadFull(conn,bindPort[:]);err!=nil{return err} }
	tlsConn := tls.Client(conn, &tls.Config{MinVersion:tls.VersionTLS12, ServerName:upstream.ServerName, RootCAs: roots})
	if err := tlsConn.HandshakeContext(ctx); err != nil { return fmt.Errorf("DoT TLS verification: %w", err) }
	defer tlsConn.Close()
	query := make([]byte, 12)
	if _, err := rand.Read(query[:2]); err != nil { return fmt.Errorf("DNS transaction ID: %w", err) }
	binary.BigEndian.PutUint16(query[2:4], 0x0100)
	binary.BigEndian.PutUint16(query[4:6], 1)
	for _, label := range []string{"cloudflare", "com"} { query=append(query,byte(len(label))); query=append(query,label...) }
	query=append(query,0,0,1,0,1) // A IN query.
	frame:=make([]byte,2,len(query)+2); binary.BigEndian.PutUint16(frame,uint16(len(query))); frame=append(frame,query...)
	if _,err=tlsConn.Write(frame);err!=nil{return fmt.Errorf("write DNS-over-TLS query: %w",err)}
	var size [2]byte
	if _,err=io.ReadFull(tlsConn,size[:]);err!=nil{return fmt.Errorf("read DNS-over-TLS length: %w",err)}
	n:=int(binary.BigEndian.Uint16(size[:]));if n<12||n>4096{return fmt.Errorf("invalid DNS-over-TLS response length")}
	response:=make([]byte,n)
	if _,err=io.ReadFull(tlsConn,response);err!=nil{return fmt.Errorf("read DNS-over-TLS response: %w",err)}
	if !smartDNSResponseHasAnswer(response,binary.BigEndian.Uint16(query[:2]),1){return fmt.Errorf("DoT response has no valid A answer")}
	return nil
}

func smartDNSPerClientDoTHealthSnapshot(data []byte) []smartDNSPerClientDoTHealth {
	return smartDNSPerClientDoTHealthSnapshotWithProbe(data, probeSmartDNSPerClientDoTUpstream)
}

// smartDNSPerClientDoTHealthSnapshotWithProbe refreshes every configured
// client/family tuple on each collection. Keeping the probe injectable makes
// tuple isolation and recovery observable in deterministic tests without
// replacing the production SOCKS5/TLS/DNS probe.
func smartDNSPerClientDoTHealthSnapshotWithProbe(
	data []byte,
	probe func(context.Context, string, smartDNSPerClientDoTUpstream) error,
) []smartDNSPerClientDoTHealth {
	upstreams, err := parseSmartDNSPerClientDoTUpstreams(data)
	if err != nil {
		return []smartDNSPerClientDoTHealth{{Error: err.Error()}}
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
	results := make([]smartDNSPerClientDoTHealth, len(upstreams))
	var wg sync.WaitGroup
	for i, upstream := range upstreams {
		wg.Add(1)
		go func(i int, u smartDNSPerClientDoTUpstream) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), smartDNSPerClientDoTProbeTimeout)
			defer cancel()
			results[i] = smartDNSPerClientDoTHealth{
				ClientGroup: u.Group,
				Family:      u.Family,
				Listener:    u.Listener,
				Endpoint:    u.Endpoint,
			}
			if probe == nil {
				results[i].Error = "DoT probe is unavailable"
				return
			}
			if err := probe(ctx, listeners[u.Listener], u); err != nil {
				results[i].Error = err.Error()
			} else {
				results[i].Healthy = true
			}
		}(i, upstream)
	}
	wg.Wait()
	return results
}

func smartDNSPerClientDoTFamilyHealthy(health []smartDNSPerClientDoTHealth, group, family string) bool {
	for _,item:=range health{if item.ClientGroup==group&&item.Family==family&&item.Healthy{return true}}
	return false
}

func smartDNSPerClientDoTGroupHealthy(health []smartDNSPerClientDoTHealth, group string) bool {
	for _,item:=range health{if item.ClientGroup==group&&item.Healthy{return true}}
	return false
}

func smartDNSPerClientDoTHealthDegraded(health []smartDNSPerClientDoTHealth) bool {
	for _, item := range health {
		if !item.Healthy {
			return true
		}
	}
	return false
}

func smartDNSPerClientDoTHealthReady(data []byte, health []smartDNSPerClientDoTHealth) bool {
	if _,err:=parseSmartDNSPerClientDoTUpstreams(data);err!=nil{return false}
	// Do not convert a single client/family outage into a global SmartDNS
	// restart. Keep the resolver service available while any pinned client
	// upstream remains healthy; the tuple snapshot reports degraded paths
	// individually so the controller can recover only the affected tuple.
	for _,item:=range health{if item.Healthy{return true}}
	return false
}

func smartDNSPerClientDoTHealthy(data []byte) bool {
	return smartDNSPerClientDoTHealthReady(data, smartDNSPerClientDoTHealthSnapshot(data))
}
