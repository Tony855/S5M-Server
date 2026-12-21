package main

import (
	"bytes"
	"errors"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSmartDNSConfigErrorProbePreservesTargetProtocolAndRecordType(t *testing.T) {
	want := errors.New("read tcp: i/o timeout")
	err := probeSmartDNSDNSWithConfigAndTypeErrorProbes([]byte("bind 127.0.0.1:6053\nbind-tcp 127.0.0.1:6053\nbind 127.0.0.1:6054 -group china-dot\nbind-tcp 127.0.0.1:6054 -group china-dot\n"),
		func(address string, qtype uint16) error { return nil },
		func(address string, qtype uint16) error {
			if address == "127.0.0.1:6054" && qtype == 28 { return want }
			return nil
		},
	)
	if !errors.Is(err, want) { t.Fatalf("underlying probe error not preserved: %v", err) }
	for _, expected := range []string{"127.0.0.1:6054", "protocol=TCP", "record_type=AAAA", "i/o timeout"} {
		if !strings.Contains(err.Error(), expected) { t.Errorf("diagnostic %q missing %q", err, expected) }
	}
}

func TestRecoverUnhealthySmartDNSReplayRestartsAndWaitsForHealth(t *testing.T) {
	restartCalls, healthCalls := 0, 0
	err := recoverUnhealthySmartDNSReplay(
		func() error { restartCalls++; return nil },
		func(timeout time.Duration) error {
			healthCalls++
			if timeout != 5*time.Second { t.Fatalf("health timeout = %s, want 5s", timeout) }
			return nil
		},
	)
	if err != nil { t.Fatalf("recover identical unhealthy config: %v", err) }
	if restartCalls != 1 || healthCalls != 1 {
		t.Fatalf("restart/health calls = %d/%d, want 1/1", restartCalls, healthCalls)
	}
}

func TestRecoverUnhealthySmartDNSReplayPreservesRestartFailure(t *testing.T) {
	restartErr := errors.New("injected s6 restart failure")
	healthCalls := 0
	err := recoverUnhealthySmartDNSReplay(
		func() error { return restartErr },
		func(time.Duration) error { healthCalls++; return nil },
	)
	if !errors.Is(err, restartErr) { t.Fatalf("restart error not preserved: %v", err) }
	if healthCalls != 0 { t.Fatalf("health probe ran after restart failure: %d", healthCalls) }
}

func TestRecoverUnhealthySmartDNSReplayRejectsUnhealthyRestart(t *testing.T) {
	restartCalls := 0
	err := recoverUnhealthySmartDNSReplay(
		func() error { restartCalls++; return nil },
		func(time.Duration) error { return errors.New("127.0.0.1:6054 TCP AAAA: read tcp: i/o timeout") },
	)
	if err == nil || !strings.Contains(err.Error(), "127.0.0.1:6054 TCP AAAA") || !strings.Contains(err.Error(), "i/o timeout") {
		t.Fatalf("expected explicit post-restart DNS health failure, got %v", err)
	}
	if restartCalls != 1 { t.Fatalf("restart calls = %d, want 1", restartCalls) }
}

func TestBoundedDiagnosticBufferCapsOutput(t *testing.T) {
	var output boundedDiagnosticBuffer
	large := bytes.Repeat([]byte("x"), smartDNSPreflightOutputLimit+1024)
	written, err := output.Write(large)
	if err != nil {
		t.Fatalf("Write returned error: %v", err)
	}
	if written != len(large) {
		t.Fatalf("Write consumed %d bytes, want %d", written, len(large))
	}
	if got := len(output.String()); got != smartDNSPreflightOutputLimit {
		t.Fatalf("buffer length = %d, want %d", got, smartDNSPreflightOutputLimit)
	}
	if !output.Truncated() {
		t.Fatal("buffer did not report truncated output")
	}
}

func TestBoundedDiagnosticBufferAcceptsExactLimit(t *testing.T) {
	var output boundedDiagnosticBuffer
	data := bytes.Repeat([]byte("a"), smartDNSPreflightOutputLimit)
	if _, err := output.Write(data); err != nil {
		t.Fatal(err)
	}
	if output.Truncated() {
		t.Fatal("exact-limit output must not be marked truncated")
	}
	if output.String() != string(data) {
		t.Fatal("buffer content differs from input")
	}
}

func TestProbeSmartDNSDNSAtRequiresSuccessfulAnswer(t *testing.T) {
	tests := []struct {
		name        string
		flags       uint16
		answerCount uint16
		want        bool
	}{
		{name: "successful A answer", flags: 0x8180, answerCount: 1, want: true},
		{name: "NOERROR without answers", flags: 0x8180, answerCount: 0, want: false},
		{name: "NXDOMAIN", flags: 0x8183, answerCount: 0, want: false},
		{name: "SERVFAIL", flags: 0x8182, answerCount: 0, want: false},
		{name: "REFUSED", flags: 0x8185, answerCount: 0, want: false},
		{name: "not a DNS response", flags: 0x0100, answerCount: 1, want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
			if err != nil {
				t.Fatalf("listen UDP: %v", err)
			}
			defer conn.Close()

			done := make(chan error, 1)
			go func() {
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				query := make([]byte, 1500)
				n, client, err := conn.ReadFromUDP(query)
				if err != nil {
					done <- err
					return
				}
				response := append([]byte(nil), query[:n]...)
				binary.BigEndian.PutUint16(response[2:4], tt.flags)
				binary.BigEndian.PutUint16(response[6:8], tt.answerCount)
				if tt.answerCount > 0 {
					// Compressed owner name (pointer to QNAME), A/IN, TTL 60, 1.2.3.4.
					response = append(response, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01,
						0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 1, 2, 3, 4)
				}
				_, err = conn.WriteToUDP(response, client)
				done <- err
			}()

			got := probeSmartDNSDNSAtType(conn.LocalAddr().String(), 1)
			if got != tt.want {
				t.Errorf("probeSmartDNSDNSAt() = %v, want %v", got, tt.want)
			}
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("DNS test server: %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("DNS test server did not finish")
			}
		})
	}
}

func TestSmartDNSResponseRequiresRequestedAddressRecord(t *testing.T) {
	makeResponse := func(rrType uint16, rdata []byte) []byte {
		message := make([]byte, 12)
		binary.BigEndian.PutUint16(message[0:2], 0x534d)
		binary.BigEndian.PutUint16(message[2:4], 0x8180)
		binary.BigEndian.PutUint16(message[4:6], 1)
		binary.BigEndian.PutUint16(message[6:8], 1)
		message = append(message, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0)
		message = append(message, 0, 28, 0, 1)
		message = append(message, 0xc0, 0x0c)
		record := make([]byte, 10)
		binary.BigEndian.PutUint16(record[0:2], rrType)
		binary.BigEndian.PutUint16(record[2:4], 1)
		binary.BigEndian.PutUint32(record[4:8], 60)
		binary.BigEndian.PutUint16(record[8:10], uint16(len(rdata)))
		message = append(message, record...)
		message = append(message, rdata...)
		return message
	}

	t.Run("AAAA address record passes", func(t *testing.T) {
		response := makeResponse(28, make([]byte, net.IPv6len))
		if !smartDNSResponseHasAnswer(response, 0x534d, 28) {
			t.Fatal("valid AAAA answer was rejected")
		}
	})
	t.Run("CNAME only does not pass AAAA health", func(t *testing.T) {
		response := makeResponse(5, []byte{0xc0, 0x0c})
		if smartDNSResponseHasAnswer(response, 0x534d, 28) {
			t.Fatal("CNAME-only response incorrectly passed AAAA health")
		}
	})
	t.Run("wrong address family does not pass", func(t *testing.T) {
		response := makeResponse(1, make([]byte, net.IPv4len))
		if smartDNSResponseHasAnswer(response, 0x534d, 28) {
			t.Fatal("A record incorrectly passed AAAA health")
		}
	})
}


func TestSmartDNSResponseRejectsMalformedTrailingAnswerAfterMatchingRecord(t *testing.T) {
	makeResponse := func() []byte {
		message := make([]byte, 12)
		binary.BigEndian.PutUint16(message[0:2], 0x534d)
		binary.BigEndian.PutUint16(message[2:4], 0x8180)
		binary.BigEndian.PutUint16(message[4:6], 1)
		binary.BigEndian.PutUint16(message[6:8], 2)
		message = append(message, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0)
		message = append(message, 0, 1, 0, 1)
		// A valid first A answer must not mask a truncated second answer.
		message = append(message, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4)
		message = append(message, 0xc0, 0x0c, 0, 1)
		return message
	}
	if smartDNSResponseHasAnswer(makeResponse(), 0x534d, 1) {
		t.Fatal("valid early A answer must not hide a malformed trailing answer RR")
	}
}

func TestSmartDNSResponseRejectsMalformedAuthorityAndAdditionalRecords(t *testing.T) {
	for _, section := range []struct {
		name string
		headerOffset int
	}{
		{name: "authority", headerOffset: 8},
		{name: "additional", headerOffset: 10},
	} {
		t.Run(section.name, func(t *testing.T) {
			message := make([]byte, 12)
			binary.BigEndian.PutUint16(message[0:2], 0x534d)
			binary.BigEndian.PutUint16(message[2:4], 0x8180)
			binary.BigEndian.PutUint16(message[4:6], 1)
			binary.BigEndian.PutUint16(message[6:8], 1)
			binary.BigEndian.PutUint16(message[section.headerOffset:section.headerOffset+2], 1)
			message = append(message, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0)
			message = append(message, 0, 1, 0, 1)
			// A valid requested A answer, followed by a declared but truncated RR.
			message = append(message, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4)
			message = append(message, 0xc0, 0x0c, 0, 2)
			if smartDNSResponseHasAnswer(message, 0x534d, 1) {
				t.Fatal("matching answer must not hide a malformed trailing resource record")
			}
		})
	}
}

func TestSmartDNSResponseRejectsUndeclaredTrailingBytes(t *testing.T) {
	message := make([]byte, 12)
	binary.BigEndian.PutUint16(message[0:2], 0x534d)
	binary.BigEndian.PutUint16(message[2:4], 0x8180)
	binary.BigEndian.PutUint16(message[4:6], 1)
	binary.BigEndian.PutUint16(message[6:8], 1)
	message = append(message, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0)
	message = append(message, 0, 1, 0, 1)
	message = append(message, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4)
	message = append(message, 0xff)
	if smartDNSResponseHasAnswer(message, 0x534d, 1) {
		t.Fatal("DNS response with undeclared trailing byte must be rejected")
	}
}

func TestSmartDNSResponseValidatesAllAnswersBeforeAcceptingMatch(t *testing.T) {
	message := make([]byte, 12)
	binary.BigEndian.PutUint16(message[0:2], 0x534d)
	binary.BigEndian.PutUint16(message[2:4], 0x8180)
	binary.BigEndian.PutUint16(message[4:6], 1)
	binary.BigEndian.PutUint16(message[6:8], 2)
	message = append(message, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0)
	message = append(message, 0, 1, 0, 1)
	// A complete unrelated CNAME RR followed by the requested A RR.
	message = append(message, 0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 0x0c)
	message = append(message, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4)
	if !smartDNSResponseHasAnswer(message, 0x534d, 1) {
		t.Fatal("complete answer section containing requested A RR should pass")
	}
}

func TestProbeSmartDNSDNSAtQueriesAAAAAfterA(t *testing.T) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	done := make(chan error, 1)
	go func() {
		for i := 0; i < 2; i++ {
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			query := make([]byte, 1500)
			n, client, readErr := conn.ReadFromUDP(query)
			if readErr != nil {
				done <- readErr
				return
			}
			qtype := binary.BigEndian.Uint16(query[n-4 : n-2])
			response := append([]byte(nil), query[:n]...)
			binary.BigEndian.PutUint16(response[2:4], 0x8180)
			// Return a complete, valid A RR, but an empty NOERROR AAAA response.
			if qtype == 1 {
				binary.BigEndian.PutUint16(response[6:8], 1)
				response = append(response, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4)
			} else {
				binary.BigEndian.PutUint16(response[6:8], 0)
			}
			if _, writeErr := conn.WriteToUDP(response, client); writeErr != nil {
				done <- writeErr
				return
			}
		}
		done <- nil
	}()

	if probeSmartDNSDNSAt(conn.LocalAddr().String()) {
		t.Fatal("A success must not hide an empty AAAA response")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSkipSmartDNSNameRejectsForwardAndSelfCompressionPointers(t *testing.T) {
	for _, tc := range []struct {
		name string
		message []byte
	}{
		{name: "self pointer", message: []byte{0xc0, 0x00}},
		{name: "forward pointer", message: []byte{0xc0, 0x02, 0x00}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, ok := skipSmartDNSName(tc.message, 0); ok {
				t.Fatal("invalid compression pointer was accepted")
			}
		})
	}
}

func TestSkipSmartDNSNameAcceptsBackwardCompressionPointer(t *testing.T) {
	message := []byte{1, 'a', 0, 0xc0, 0x00}
	if offset, ok := skipSmartDNSName(message, 3); !ok || offset != 5 {
		t.Fatalf("valid backward compression pointer rejected: offset=%d ok=%v", offset, ok)
	}
}

func TestProbeSmartDNSDNSTCPAtQueriesAAAAAfterA(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	done := make(chan error, 1)
	go func() {
		for i := 0; i < 2; i++ {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				done <- acceptErr
				return
			}
			var size [2]byte
			if _, readErr := io.ReadFull(conn, size[:]); readErr != nil {
				conn.Close()
				done <- readErr
				return
			}
			query := make([]byte, int(binary.BigEndian.Uint16(size[:])))
			if _, readErr := io.ReadFull(conn, query); readErr != nil {
				conn.Close()
				done <- readErr
				return
			}
			qtype := binary.BigEndian.Uint16(query[len(query)-4 : len(query)-2])
			binary.BigEndian.PutUint16(query[2:4], 0x8180)
			if qtype == 1 {
				binary.BigEndian.PutUint16(query[6:8], 1)
				query = append(query, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4)
			} else {
				binary.BigEndian.PutUint16(query[6:8], 0)
			}
			binary.BigEndian.PutUint16(size[:], uint16(len(query)))
			_, writeErr := conn.Write(size[:])
			if writeErr == nil {
				_, writeErr = conn.Write(query)
			}
			conn.Close()
			if writeErr != nil {
				done <- writeErr
				return
			}
		}
		done <- nil
	}()

	if probeSmartDNSDNSTCPAt(listener.Addr().String()) {
		t.Fatal("A success must not hide an empty AAAA TCP response")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestProbeSmartDNSDNSAtRejectsMismatchedTransactionID(t *testing.T) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	done := make(chan error, 1)
	go func() {
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		query := make([]byte, 1500)
		n, client, err := conn.ReadFromUDP(query)
		if err != nil {
			done <- err
			return
		}
		response := append([]byte(nil), query[:n]...)
		binary.BigEndian.PutUint16(response[:2], 0xffff)
		binary.BigEndian.PutUint16(response[2:4], 0x8180)
		binary.BigEndian.PutUint16(response[6:8], 1)
		response = append(response, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 1, 2, 3, 4)
		_, err = conn.WriteToUDP(response, client)
		done <- err
	}()

	if probeSmartDNSDNSAtType(conn.LocalAddr().String(), 1) {
		t.Fatal("probe accepted a response with a mismatched transaction ID")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestProbeSmartDNSDNSTCPAt(t *testing.T) {
	for _, answerCount := range []uint16{0, 1} {
		t.Run(map[bool]string{true: "answer", false: "empty"}[answerCount > 0], func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			done := make(chan error, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					done <- err
					return
				}
				defer conn.Close()
				var size [2]byte
				if _, err = io.ReadFull(conn, size[:]); err != nil {
					done <- err
					return
				}
				query := make([]byte, int(binary.BigEndian.Uint16(size[:])))
				if _, err = io.ReadFull(conn, query); err != nil {
					done <- err
					return
				}
				binary.BigEndian.PutUint16(query[2:4], 0x8180)
				binary.BigEndian.PutUint16(query[6:8], answerCount)
				if answerCount > 0 {
					query = append(query, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 1, 2, 3, 4)
				}
				binary.BigEndian.PutUint16(size[:], uint16(len(query)))
				if _, err = conn.Write(size[:]); err == nil {
					_, err = conn.Write(query)
				}
				done <- err
			}()
			got := probeSmartDNSDNSTCPAtType(listener.Addr().String(), 1)
			if got != (answerCount > 0) {
				t.Fatalf("probe = %v, want %v", got, answerCount > 0)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRestoreSmartDNSConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "smartdns.conf")
	if err := os.WriteFile(path, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := restoreSmartDNSConfig(path, []byte("old"), true); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "old" {
		t.Fatalf("restored config = %q, err=%v", got, err)
	}
	if err := restoreSmartDNSConfig(path, nil, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("expected removed config, stat err=%v", err)
	}
}

func TestRestoreSmartDNSConfigReportsDirectorySyncFailureAfterRestore(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "smartdns.conf")
	if err := os.WriteFile(path, []byte("new config"), 0600); err != nil {
		t.Fatal(err)
	}
	originalSync := smartDNSDirectorySync
	smartDNSDirectorySync = func(string) error { return os.ErrInvalid }
	defer func() { smartDNSDirectorySync = originalSync }()

	err := restoreSmartDNSConfig(path, []byte("old config"), true)
	if err == nil {
		t.Fatal("expected directory sync failure")
	}
	if !smartDNSConfigMatches(path, []byte("old config"), true) {
		t.Fatal("rollback did not restore the old file despite sync failure")
	}
}

func TestRestoreSmartDNSConfigVerifiedContinuesAfterDirectorySyncFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "smartdns.conf")
	if err := os.WriteFile(path, []byte("new config"), 0600); err != nil {
		t.Fatal(err)
	}
	originalSync := smartDNSDirectorySync
	smartDNSDirectorySync = func(string) error { return os.ErrInvalid }
	defer func() { smartDNSDirectorySync = originalSync }()

	restored, err := restoreSmartDNSConfigVerified(path, []byte("old config"), true)
	if !restored {
		t.Fatalf("expected restored content to be recoverable, err=%v", err)
	}
	if err == nil {
		t.Fatal("expected directory sync warning to be preserved")
	}
	if !smartDNSConfigMatches(path, []byte("old config"), true) {
		t.Fatal("old config content was not restored")
	}
}

func TestRestoreSmartDNSConfigVerifiedRejectsUnrestoredContent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "smartdns.conf")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	restored, err := restoreSmartDNSConfigVerified(path, []byte("old config"), true)
	if restored {
		t.Fatal("directory target must not be considered restored")
	}
	if err == nil {
		t.Fatal("expected restore error")
	}
}

func TestValidateSmartDNSConfigRestrictsPersistentCachePathsAndOptions(t *testing.T) {
	base := "bind 127.0.0.1:6053\nbind-tcp 127.0.0.1:6053\nserver-https https://cloudflare-dns.com/dns-query -host-ip 2606:4700:4700::1111 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com\n"
	valid := base + "cache-persist yes\ncache-file /data/smartdns.cache\ncache-checkpoint-time 3600\n"
	if err := validateSmartDNSConfig([]byte(valid)); err != nil {
		t.Fatalf("valid persistent cache config rejected: %v", err)
	}
	cases := []struct{name, line string}{
		{name: "cache persistence disabled", line: "cache-persist no"},
		{name: "cache path escapes data volume", line: "cache-file /etc/passwd"},
		{name: "checkpoint too frequent", line: "cache-checkpoint-time 60"},
		{name: "cache path has extra arguments", line: "cache-file /data/smartdns.cache extra"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			candidate := base + tc.line + "\n"
			if err := validateSmartDNSConfig([]byte(candidate)); err == nil {
				t.Fatal("unsafe persistent cache setting must be rejected")
			}
		})
	}
}

func TestValidateSmartDNSConfigRejectsTLSCertificateVerificationBypass(t *testing.T) {
	for _, flag := range []string{"-no-check-certificate", "-k"} {
		t.Run(flag, func(t *testing.T) {
			config := []byte("bind 127.0.0.1:6053\nbind-tcp 127.0.0.1:6053\nserver-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com " + flag + "\n")
			if err := validateSmartDNSConfig(config); err == nil {
				t.Fatalf("TLS verification bypass flag %q must be rejected", flag)
			}
		})
	}
}

func TestValidateSmartDNSConfigRequiresEncryptedUpstream(t *testing.T) {
	secure := []byte("bind 127.0.0.1:6053\nbind-tcp 127.0.0.1:6053\nserver-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com\n")
	if err := validateSmartDNSConfig(secure); err != nil {
		t.Fatalf("valid encrypted upstream rejected: %v", err)
	}
	plain := []byte("bind 127.0.0.1:6053\nbind-tcp 127.0.0.1:6053\nserver 223.5.5.5\n")
	if err := validateSmartDNSConfig(plain); err == nil {
		t.Fatal("plaintext DNS upstream must be rejected")
	}
	missing := []byte("bind 127.0.0.1:6053\nbind-tcp 127.0.0.1:6053\n")
	if err := validateSmartDNSConfig(missing); err == nil {
		t.Fatal("config without encrypted upstream must be rejected")
	}
}

func TestValidateSmartDNSConfigAcceptsDomesticDoHGroupAndRejectsUnapprovedResolvers(t *testing.T) {
	valid := []byte(`bind 127.0.0.1:6053
bind-tcp 127.0.0.1:6053
bind 127.0.0.1:6054 -group china-dot
bind-tcp 127.0.0.1:6054 -group china-dot
server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com
server-https https://dns.alidns.com/dns-query -host-ip 2400:3200::1 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot -exclude-default-group
`)
	if err := validateSmartDNSConfig(valid); err != nil {
		t.Fatalf("valid domestic DoH group rejected: %v", err)
	}
	invalid := strings.Replace(string(valid), "https://dns.alidns.com/dns-query -host-ip 2400:3200::1 -host-name dns.alidns.com -tls-host-verify dns.alidns.com", "https://dns.alidns.com/dns-query -host-ip 2001:db8::53 -host-name dns.alidns.com -tls-host-verify dns.alidns.com", 1)
	if err := validateSmartDNSConfig([]byte(invalid)); err == nil {
		t.Fatal("unapproved resolver must not enter china-dot group")
	}
	missingTCP := strings.Replace(string(valid), "bind-tcp 127.0.0.1:6054 -group china-dot\n", "", 1)
	if err := validateSmartDNSConfig([]byte(missingTCP)); err == nil {
		t.Fatal("domestic listener without matching TCP bind must be rejected")
	}
}

func TestValidateSmartDNSConfigRejectsBootstrapDependentEncryptedUpstreams(t *testing.T) {
	cases := []struct {
		name string
		line string
	}{
		{"hostname endpoint", "server-tls dns.cloudflare.com:853 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com"},
		{"missing TLS name", "server-tls 1.1.1.1:853"},
		{"invalid endpoint", "server-tls 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com"},
		{"DoQ is no longer accepted", "server-quic [2606:4700:4700::1111]:853 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			config := []byte("bind 127.0.0.1:6053\nbind-tcp 127.0.0.1:6053\n" + tc.line + "\n")
			if err := validateSmartDNSConfig(config); err == nil {
				t.Fatalf("bootstrap-dependent upstream must be rejected: %s", tc.line)
			}
		})
	}
}

func TestValidateSmartDNSConfigAcceptsVerifiedEncryptedUpstreams(t *testing.T) {
	cases := []string{
		"server-https https://cloudflare-dns.com/dns-query -group default -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com",
		"server-https https://dns.google/dns-query -group default -host-name dns.google -tls-host-verify dns.google",
		"server-https https://1.1.1.1/dns-query -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com",

		"server-https https://cloudflare-dns.com/dns-query -host-ip 2606:4700:4700::1111 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com",
		"server-https https://cloudflare-dns.com/dns-query -host-ip 2606:4700:4700::1111 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com",
		"server-https https://cloudflare-dns.com/dns-query -host-ip 2606:4700:4700::1111 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com",
		"server-https https://cloudflare-dns.com/dns-query -host-ip 2606:4700:4700::1111 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com",
	}
	for _, upstream := range cases {
		t.Run(upstream, func(t *testing.T) {
			// Keep bootstrap mappings attached to actual hostname-based DoH upstreams.
			// Pinned-IP DoH endpoints do not need bootstrap DNS.
			config := []byte("bind 127.0.0.1:6053\nbind-tcp 127.0.0.1:6053\n" +
				"server-https https://cloudflare-dns.com/dns-query -group default -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com\n" +
				"server-https https://dns.google/dns-query -group default -host-name dns.google -tls-host-verify dns.google\n" +
				"proxy-server socks5://127.0.0.1:7891 -name mihomo-bootstrap\nserver 223.5.5.5 -group bootstrap-dns -exclude-default-group -proxy mihomo-bootstrap\nnameserver /cloudflare-dns.com/bootstrap-dns\nnameserver /dns.google/bootstrap-dns\n" +
				upstream + "\n")
			if err := validateSmartDNSConfig(config); err != nil {
				t.Fatalf("verified encrypted upstream rejected: %v", err)
			}
		})
	}
}

func TestBundledSmartDNSConfigUsesEncryptedUpstreams(t *testing.T) {
	config, err := os.ReadFile(filepath.Join("smartdns", "smartdns.conf"))
	if err != nil {
		t.Fatalf("read bundled SmartDNS config: %v", err)
	}
	if err := validateSmartDNSConfig(config); err != nil {
		t.Fatalf("bundled SmartDNS config violates policy: %v", err)
	}
	text := string(config)
	for _, want := range []string{
		"bind 127.0.0.1:6053",
		"bind-tcp 127.0.0.1:6053",
		"server-https https://cloudflare-dns.com/dns-query -group default -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com",
		"server-https https://dns.google/dns-query -group default -host-name dns.google -tls-host-verify dns.google",
		"bind 127.0.0.1:6054 -group china-dot",
		"bind-tcp 127.0.0.1:6054 -group china-dot",
		"server-https https://dns.alidns.com/dns-query -host-ip 2400:3200::1 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot -exclude-default-group",
		"server-https https://dns.alidns.com/dns-query -host-ip 2400:3200:baba::1 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot -exclude-default-group",
		"cache-persist yes",
		"cache-file /data/smartdns.cache",
		"cache-checkpoint-time 3600",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("bundled SmartDNS config missing %q", want)
		}
	}
	for _, required := range []string{"server-https https://cloudflare-dns.com/dns-query", "server-https https://dns.google/dns-query", "server-https https://dns.alidns.com/dns-query -host-ip 223.5.5.5", "server-https https://dns.alidns.com/dns-query -host-ip 223.6.6.6", "server-https https://doh.pub/dns-query -host-ip 1.12.12.12", "server-https https://doh.pub/dns-query -host-ip 120.53.53.53"} {
		if !strings.Contains(text, required) { t.Fatalf("bundled SmartDNS config missing required encrypted upstream: %s", required) }
	}
	if !strings.Contains(text, "proxy-server socks5://127.0.0.1:7891 -name mihomo-bootstrap") || !strings.Contains(text, "server 223.5.5.5 -group bootstrap-dns -exclude-default-group -proxy mihomo-bootstrap") || !strings.Contains(text, "nameserver /cloudflare-dns.com/bootstrap-dns") || !strings.Contains(text, "nameserver /dns.google/bootstrap-dns") || strings.Contains(text, "server 119.29.29.29") {
		t.Fatal("bundled SmartDNS config must use only the isolated bootstrap resolver through local Mihomo SOCKS")
	}
	for _, blocked := range []string{"server-tls 1.1.1.1:853", "server-tls 8.8.8.8:853", "server-tls [2606:4700:4700::1111]:853", "server-tls [2001:4860:4860::8888]:853"} {
		if strings.Contains(text, blocked) { t.Fatalf("overseas DoT must be replaced by DoH/443: %s", blocked) }
	}
}

func TestBackupSmartDNSConfigPreservesLiveFileOnBackupFailure(t *testing.T) {
	t.Run("existing live config remains unchanged", func(t *testing.T) {
		root := t.TempDir()
		livePath := filepath.Join(root, "smartdns.conf")
		if err := os.WriteFile(livePath, []byte("old live config"), 0600); err != nil {
			t.Fatal(err)
		}
		blocker := filepath.Join(root, "not-a-directory")
		if err := os.WriteFile(blocker, []byte("blocker"), 0600); err != nil {
			t.Fatal(err)
		}
		_, _, err := backupSmartDNSConfig(livePath, filepath.Join(blocker, "backup.conf"))
		if err == nil {
			t.Fatal("expected backup failure")
		}
		got, readErr := os.ReadFile(livePath)
		if readErr != nil {
			t.Fatalf("live config became unreadable: %v", readErr)
		}
		if string(got) != "old live config" {
			t.Fatalf("live config changed after backup failure: %q", got)
		}
	})

	t.Run("missing live config needs no backup", func(t *testing.T) {
		livePath := filepath.Join(t.TempDir(), "missing.conf")
		data, hadOld, err := backupSmartDNSConfig(livePath, livePath+".previous")
		if err != nil {
			t.Fatalf("backup missing config: %v", err)
		}
		if hadOld || data != nil {
			t.Fatalf("expected no previous config, got hadOld=%v data=%q", hadOld, data)
		}
	})
}

func TestBackupSmartDNSConfigRemovesStaleBackupWhenLiveConfigMissing(t *testing.T) {
	dir := t.TempDir()
	livePath := filepath.Join(dir, "smartdns.conf")
	backupPath := livePath + ".previous"
	if err := os.WriteFile(backupPath, []byte("stale backup"), 0600); err != nil {
		t.Fatal(err)
	}
	data, hadOld, err := backupSmartDNSConfig(livePath, backupPath)
	if err != nil {
		t.Fatalf("backup missing live config: %v", err)
	}
	if hadOld || data != nil {
		t.Fatalf("expected no previous live config, hadOld=%v data=%q", hadOld, data)
	}
	if _, err := os.Stat(backupPath); !os.IsNotExist(err) {
		t.Fatalf("stale backup still exists, stat err=%v", err)
	}
}

func TestBackupSmartDNSConfigDoesNotProceedWhenStaleBackupCleanupCannotSync(t *testing.T) {
	dir := t.TempDir()
	livePath := filepath.Join(dir, "smartdns.conf")
	backupPath := livePath + ".previous"
	if err := os.WriteFile(backupPath, []byte("stale backup"), 0600); err != nil {
		t.Fatal(err)
	}
	originalSync := smartDNSDirectorySync
	smartDNSDirectorySync = func(string) error { return os.ErrInvalid }
	defer func() { smartDNSDirectorySync = originalSync }()

	_, hadOld, err := backupSmartDNSConfig(livePath, backupPath)
	if err == nil {
		t.Fatal("expected stale backup cleanup directory sync failure")
	}
	if hadOld {
		t.Fatal("missing live config must not be reported as having an old config")
	}
	if _, statErr := os.Stat(backupPath); !os.IsNotExist(statErr) {
		t.Fatalf("stale backup unexpectedly remains, stat err=%v", statErr)
	}
}

func TestWriteSmartDNSFileAtomicallyFailureModes(t *testing.T) {
	t.Run("backup directory unavailable", func(t *testing.T) {
		root := t.TempDir()
		blocker := filepath.Join(root, "not-a-directory")
		if err := os.WriteFile(blocker, []byte("blocker"), 0600); err != nil {
			t.Fatal(err)
		}
		backupPath := filepath.Join(blocker, "smartdns.conf.previous")
		if err := writeSmartDNSFileAtomically(backupPath, []byte("old config"), 0600); err == nil {
			t.Fatal("expected backup write to fail when parent is not a directory")
		}
	})

	t.Run("atomic replacement target is a directory", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "smartdns.conf")
		if err := os.Mkdir(target, 0700); err != nil {
			t.Fatal(err)
		}
		if err := writeSmartDNSFileAtomically(target, []byte("new config"), 0600); err == nil {
			t.Fatal("expected atomic replacement of a directory to fail")
		}
		info, err := os.Stat(target)
		if err != nil {
			t.Fatalf("original target disappeared after failed replacement: %v", err)
		}
		if !info.IsDir() {
			t.Fatal("failed replacement unexpectedly changed the original target")
		}
	})
}

func TestRestoreSmartDNSConfigWhenPreviousConfigDoesNotExist(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "smartdns.conf")
	if err := os.WriteFile(path, []byte("new config"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := restoreSmartDNSConfig(path, nil, false); err != nil {
		t.Fatalf("rollback without previous config: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("new config should be removed on rollback, stat err=%v", err)
	}
}

func TestProbeSmartDNSDNSTCPAtRejectsInvalidDNSResponses(t *testing.T) {
	tests := []struct {
		name  string
		flags uint16
		qd    uint16
		an    uint16
	}{
		{name: "not a response", flags: 0x0100, qd: 1, an: 1},
		{name: "truncated", flags: 0x8380, qd: 1, an: 1},
		{name: "NXDOMAIN", flags: 0x8183, qd: 1, an: 0},
		{name: "SERVFAIL", flags: 0x8182, qd: 1, an: 0},
		{name: "empty question", flags: 0x8180, qd: 0, an: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil { t.Fatal(err) }
			defer listener.Close()
			done := make(chan error, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil { done <- err; return }
				defer conn.Close()
				var size [2]byte
				if _, err = io.ReadFull(conn, size[:]); err != nil { done <- err; return }
				query := make([]byte, int(binary.BigEndian.Uint16(size[:])))
				if _, err = io.ReadFull(conn, query); err != nil { done <- err; return }
				binary.BigEndian.PutUint16(query[2:4], tt.flags)
				binary.BigEndian.PutUint16(query[4:6], tt.qd)
				binary.BigEndian.PutUint16(query[6:8], tt.an)
				if tt.an > 0 {
					query = append(query, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 1, 2, 3, 4)
				}
				binary.BigEndian.PutUint16(size[:], uint16(len(query)))
				if _, err = conn.Write(size[:]); err == nil { _, err = conn.Write(query) }
				done <- err
			}()
			if probeSmartDNSDNSTCPAtType(listener.Addr().String(), 1) {
				t.Fatal("probe accepted an invalid DNS response")
			}
			if err := <-done; err != nil { t.Fatal(err) }
		})
	}
}

func TestProbeSmartDNSDNSTCPAtRejectsMismatchedTransactionID(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		var size [2]byte
		if _, err = io.ReadFull(conn, size[:]); err != nil {
			done <- err
			return
		}
		query := make([]byte, int(binary.BigEndian.Uint16(size[:])))
		if _, err = io.ReadFull(conn, query); err != nil {
			done <- err
			return
		}
		binary.BigEndian.PutUint16(query[:2], 0xffff)
		binary.BigEndian.PutUint16(query[2:4], 0x8180)
		binary.BigEndian.PutUint16(query[6:8], 1)
		query = append(query, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 1, 2, 3, 4)
		binary.BigEndian.PutUint16(size[:], uint16(len(query)))
		if _, err = conn.Write(size[:]); err == nil {
			_, err = conn.Write(query)
		}
		done <- err
	}()

	if probeSmartDNSDNSTCPAtType(listener.Addr().String(), 1) {
		t.Fatal("probe accepted a response with a mismatched transaction ID")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}


func TestAppendSmartDNSStatusErrorPreservesFirstDiagnostic(t *testing.T) {
	status := map[string]any{"smartdns_last_error": ""}
	appendSmartDNSStatusError(status, "")
	if got := status["smartdns_last_error"]; got != "" {
		t.Fatalf("empty diagnostic changed status: %#v", got)
	}
	appendSmartDNSStatusError(status, "读取版本失败")
	appendSmartDNSStatusError(status, "进程未运行")
	if got := status["smartdns_last_error"]; got != "读取版本失败" {
		t.Fatalf("first actionable diagnostic was not preserved: %#v", got)
	}
}

func TestSmartDNSBinaryInfoAvailability(t *testing.T) {
	dir := t.TempDir()
	executable := filepath.Join(dir, "smartdns-executable")
	if err := os.WriteFile(executable, []byte("binary"), 0700); err != nil {
		t.Fatal(err)
	}
	nonExecutable := filepath.Join(dir, "smartdns-non-executable")
	if err := os.WriteFile(nonExecutable, []byte("binary"), 0600); err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(dir, "smartdns-directory")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		path string
		want bool
	}{
		{name: "executable", path: executable, want: true},
		{name: "non executable", path: nonExecutable, want: false},
		{name: "directory", path: directory, want: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			info, err := os.Stat(tt.path)
			if err != nil {
				t.Fatal(err)
			}
			if got := smartDNSBinaryInfoAvailable(info); got != tt.want {
				t.Fatalf("smartDNSBinaryInfoAvailable() = %v, want %v", got, tt.want)
			}
		})
	}
	if smartDNSBinaryInfoAvailable(nil) {
		t.Fatal("nil file info must not be considered an available binary")
	}
}


func TestCollectSmartDNSStatusWithDependencies(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "smartdns")
	if err := os.WriteFile(binary, []byte("binary"), 0700); err != nil {
		t.Fatal(err)
	}
	binaryInfo, err := os.Stat(binary)
	if err != nil {
		t.Fatal(err)
	}
	config := []byte("bind 127.0.0.1:6053\nbind-tcp 127.0.0.1:6053\nserver-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com\n")
	configHash := sha256.Sum256(config)
	good := smartDNSStatusDependencies{
		binaryInfo: func() (os.FileInfo, error) { return binaryInfo, nil },
		readConfig: func(string) ([]byte, error) { return config, nil },
		version:    func() ([]byte, error) { return []byte("SmartDNS 1.2026"), nil },
		process:    func() ([]byte, error) { return []byte("1234"), nil },
		probe:      func() bool { return true },
	}
	assert := func(t *testing.T, status map[string]any, key string, want any) {
		t.Helper()
		if got := status[key]; got != want {
			t.Fatalf("%s = %#v, want %#v", key, got, want)
		}
	}

	t.Run("healthy", func(t *testing.T) {
		status := map[string]any{}
		collectSmartDNSStatusWithDependencies(status, good)
		assert(t, status, "smartdns_available", true)
		assert(t, status, "smartdns_image_included", true)
		assert(t, status, "smartdns_running", true)
		assert(t, status, "smartdns_dns_healthy", true)
		assert(t, status, "smartdns_domestic_listener", false)
		assert(t, status, "smartdns_version", "SmartDNS 1.2026")
		assert(t, status, "smartdns_config_sha256", hex.EncodeToString(configHash[:]))
		assert(t, status, "smartdns_last_error", "")
	})

	t.Run("no SmartDNS image", func(t *testing.T) {
		previous := agentSupportsSmartDNS
		agentSupportsSmartDNS = "false"
		defer func() { agentSupportsSmartDNS = previous }()
		status := map[string]any{}
		collectSmartDNSStatusWithDependencies(status, good)
		assert(t, status, "smartdns_image_included", false)
		assert(t, status, "smartdns_available", false)
		assert(t, status, "smartdns_last_error", "当前 Agent 镜像不包含 SmartDNS，控制功能不可用")
	})

	t.Run("missing binary", func(t *testing.T) {
		deps := good
		deps.binaryInfo = func() (os.FileInfo, error) { return nil, os.ErrNotExist }
		status := map[string]any{}
		collectSmartDNSStatusWithDependencies(status, deps)
		assert(t, status, "smartdns_available", false)
		assert(t, status, "smartdns_running", false)
		assert(t, status, "smartdns_dns_healthy", false)
		assert(t, status, "smartdns_last_error", "SmartDNS 二进制不存在、不可执行或文件类型无效")
	})

	t.Run("config read failure forces DNS fallback", func(t *testing.T) {
		deps := good
		deps.readConfig = func(string) ([]byte, error) { return nil, os.ErrPermission }
		restartCalls := 0
		deps.restart = func() error { restartCalls++; return nil }
		status := map[string]any{}
		collectSmartDNSStatusWithDependencies(status, deps)
		assert(t, status, "smartdns_available", true)
		assert(t, status, "smartdns_running", true)
		assert(t, status, "smartdns_dns_healthy", false)
		if restartCalls != 0 { t.Fatalf("invalid config must not be restarted, calls=%d", restartCalls) }
		if got, _ := status["smartdns_last_error"].(string); !strings.Contains(got, "读取 SmartDNS 配置失败") {
			t.Fatalf("config diagnostic missing: %q", got)
		}
	})

	t.Run("plaintext upstream config forces DNS fallback", func(t *testing.T) {
		deps := good
		deps.readConfig = func(string) ([]byte, error) {
			return []byte("bind 127.0.0.1:6053\nbind-tcp 127.0.0.1:6053\nserver 223.5.5.5\n"), nil
		}
		deps.restart = func() error { t.Fatal("policy-invalid config must not be restarted"); return nil }
		status := map[string]any{}
		collectSmartDNSStatusWithDependencies(status, deps)
		assert(t, status, "smartdns_running", true)
		assert(t, status, "smartdns_dns_healthy", false)
		if got, _ := status["smartdns_last_error"].(string); !strings.Contains(got, "加密上游策略校验") {
			t.Fatalf("policy diagnostic missing: %q", got)
		}
	})

	t.Run("version command failure", func(t *testing.T) {
		deps := good
		deps.version = func() ([]byte, error) { return []byte("version unavailable"), os.ErrPermission }
		status := map[string]any{}
		collectSmartDNSStatusWithDependencies(status, deps)
		assert(t, status, "smartdns_running", true)
		assert(t, status, "smartdns_dns_healthy", true)
		if got, _ := status["smartdns_last_error"].(string); !strings.Contains(got, "读取 SmartDNS 版本失败") {
			t.Fatalf("version diagnostic missing: %q", got)
		}
	})

	t.Run("empty version output", func(t *testing.T) {
		deps := good
		deps.version = func() ([]byte, error) { return nil, nil }
		status := map[string]any{}
		collectSmartDNSStatusWithDependencies(status, deps)
		assert(t, status, "smartdns_version", "")
		assert(t, status, "smartdns_last_error", "SmartDNS 版本命令返回空结果")
	})

	t.Run("process detection failure", func(t *testing.T) {
		deps := good
		deps.process = func() ([]byte, error) { return nil, os.ErrNotExist }
		status := map[string]any{}
		collectSmartDNSStatusWithDependencies(status, deps)
		assert(t, status, "smartdns_available", true)
		assert(t, status, "smartdns_running", false)
		assert(t, status, "smartdns_dns_healthy", false)
		assert(t, status, "smartdns_last_error", "SmartDNS 进程未运行或进程检测失败")
	})

	t.Run("DNS probe failure", func(t *testing.T) {
		deps := good
		deps.probe = func() bool { return false }
		status := map[string]any{}
		collectSmartDNSStatusWithDependencies(status, deps)
		assert(t, status, "smartdns_running", true)
		assert(t, status, "smartdns_dns_healthy", false)
		assert(t, status, "smartdns_last_error", "SmartDNS A/AAAA UDP/TCP DNS 查询探测失败")
	})

	t.Run("stopped process is restarted by s6 before controller fallback", func(t *testing.T) {
		deps := good
		deps.process = func() ([]byte, error) { return nil, os.ErrNotExist }
		deps.probe = func() bool { return false }
		restartCalls, waitCalls := 0, 0
		deps.restart = func() error { restartCalls++; return nil }
		deps.waitHealthy = func(timeout time.Duration) bool {
			waitCalls++
			if timeout != 5*time.Second { t.Fatalf("health wait timeout = %v, want 5s", timeout) }
			return true
		}
		status := map[string]any{}
		collectSmartDNSStatusWithDependencies(status, deps)
		assert(t, status, "smartdns_available", true)
		assert(t, status, "smartdns_running", true)
		assert(t, status, "smartdns_dns_healthy", true)
		assert(t, status, "smartdns_recovery", "restarted")
		assert(t, status, "smartdns_last_error", "")
		if restartCalls != 1 || waitCalls != 1 {
			t.Fatalf("restart calls=%d wait calls=%d; want one each", restartCalls, waitCalls)
		}
	})

	t.Run("restart recovers unhealthy resolver before fallback", func(t *testing.T) {
		deps := good
		probeCalls, restartCalls := 0, 0
		deps.probe = func() bool { probeCalls++; return probeCalls > 1 }
		deps.restart = func() error { restartCalls++; return nil }
		deps.waitHealthy = func(timeout time.Duration) bool { return true }
		status := map[string]any{}
		collectSmartDNSStatusWithDependencies(status, deps)
		assert(t, status, "smartdns_running", true)
		assert(t, status, "smartdns_dns_healthy", true)
		assert(t, status, "smartdns_recovery", "restarted")
		if restartCalls != 1 { t.Fatalf("restart calls = %d, want 1", restartCalls) }
	})

	t.Run("failed restart reports unhealthy for controller DNS fallback", func(t *testing.T) {
		deps := good
		deps.probe = func() bool { return false }
		restartCalls := 0
		deps.restart = func() error { restartCalls++; return os.ErrPermission }
		deps.waitHealthy = func(time.Duration) bool { t.Fatal("must not wait after restart command failure"); return false }
		status := map[string]any{}
		collectSmartDNSStatusWithDependencies(status, deps)
		assert(t, status, "smartdns_running", true)
		assert(t, status, "smartdns_dns_healthy", false)
		if restartCalls != 1 { t.Fatalf("restart calls = %d, want 1", restartCalls) }
		if got, _ := status["smartdns_last_error"].(string); !strings.Contains(got, "s6 重启失败") {
			t.Fatalf("restart failure diagnostic missing: %q", got)
		}
	})

	t.Run("restart command succeeds but DNS remains unhealthy", func(t *testing.T) {
		deps := good
		deps.probe = func() bool { return false }
		deps.restart = func() error { return nil }
		deps.waitHealthy = func(time.Duration) bool { return false }
		status := map[string]any{}
		collectSmartDNSStatusWithDependencies(status, deps)
		assert(t, status, "smartdns_dns_healthy", false)
		if got, _ := status["smartdns_last_error"].(string); !strings.Contains(got, "主控应切换备用 DNS") {
			t.Fatalf("fallback diagnostic missing: %q", got)
		}
	})

	t.Run("first failure diagnostic wins", func(t *testing.T) {
		deps := good
		deps.readConfig = func(string) ([]byte, error) { return nil, os.ErrPermission }
		deps.version = func() ([]byte, error) { return nil, os.ErrPermission }
		deps.process = func() ([]byte, error) { return nil, os.ErrNotExist }
		status := map[string]any{}
		collectSmartDNSStatusWithDependencies(status, deps)
		if got, _ := status["smartdns_last_error"].(string); !strings.Contains(got, "读取 SmartDNS 配置失败") {
			t.Fatalf("first diagnostic was not preserved: %q", got)
		}
	})
}

func TestSafeSmartDNSDiagnosticRedactsCredentials(t *testing.T) {
	input := "fetch https://admin:supersecret@example.com/config Bearer abc.def.ghi password=hunter2 token=secret123 api_key=key123"
	got := safeSmartDNSDiagnostic(input)
	for _, secret := range []string{"supersecret", "abc.def.ghi", "hunter2", "secret123", "key123", "admin:"} {
		if strings.Contains(got, secret) {
			t.Fatalf("diagnostic leaked %q: %s", secret, got)
		}
	}
	for _, marker := range []string{"[REDACTED]"} {
		if !strings.Contains(got, marker) {
			t.Fatalf("redaction marker %q missing: %s", marker, got)
		}
	}
}

func TestSafeSmartDNSDiagnosticNormalizesAndBoundsOutput(t *testing.T) {
	got := safeSmartDNSDiagnostic("  first\n\tsecond  " + strings.Repeat("x", 600))
	if strings.ContainsAny(got, "\n\t") {
		t.Fatalf("diagnostic whitespace was not normalized: %q", got)
	}
	if len(got) > 504 {
		t.Fatalf("diagnostic exceeds bounded length: %d", len(got))
	}
}

func TestSafeSmartDNSDiagnosticTruncatesAtUTF8Boundary(t *testing.T) {
	input := strings.Repeat("a", 499) + "中" + strings.Repeat("b", 20)
	got := safeSmartDNSDiagnostic(input)
	if !strings.Contains(got, "…") {
		t.Fatalf("expected truncation marker: %q", got)
	}
	if strings.ToValidUTF8(got, "") != got {
		t.Fatalf("diagnostic is not valid UTF-8: %q", got)
	}
	if !strings.HasPrefix(got, strings.Repeat("a", 499)) {
		t.Fatalf("valid prefix was not preserved: %q", got)
	}
}

func TestReadSmartDNSConfigAtRejectsSymlinksAndInvalidFiles(t *testing.T) {
	dir := t.TempDir()
	valid := []byte("bind 127.0.0.1:6053\nbind-tcp 127.0.0.1:6053\nserver-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com\n")
	target := filepath.Join(dir, "target.conf")
	if err := os.WriteFile(target, valid, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.conf")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readSmartDNSConfigAt(link); err == nil {
		t.Fatal("symlink configuration must be rejected")
	}
	if got, err := readSmartDNSConfigAt(target); err != nil || !bytes.Equal(got, valid) {
		t.Fatalf("valid regular config read = %q, err=%v", got, err)
	}
	empty := filepath.Join(dir, "empty.conf")
	if err := os.WriteFile(empty, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSmartDNSConfigAt(empty); err == nil {
		t.Fatal("empty config must be rejected")
	}
	large := filepath.Join(dir, "large.conf")
	if err := os.WriteFile(large, bytes.Repeat([]byte("x"), (8<<10)+1), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSmartDNSConfigAt(large); err == nil {
		t.Fatal("oversized config must be rejected")
	}
	if _, err := readSmartDNSConfigAt(dir); err == nil {
		t.Fatal("directory must be rejected")
	}
}


func TestReadSmartDNSFileNoFollowRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.conf")
	link := filepath.Join(dir, "smartdns.conf")
	if err := os.WriteFile(target, []byte("bind 127.0.0.1:6053\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readSmartDNSFileNoFollow(link, 8<<10); err == nil {
		t.Fatal("expected symlink read to be rejected")
	}
	if _, _, err := backupSmartDNSConfig(link, link+".previous"); err == nil {
		t.Fatal("expected symlink rollback snapshot to be rejected")
	}
}

func TestBoundedDiagnosticBufferConcurrentWrites(t *testing.T) {
	var output boundedDiagnosticBuffer
	const writers = 8
	const each = smartDNSPreflightOutputLimit
	var wg sync.WaitGroup
	wg.Add(writers)
	for i := 0; i < writers; i++ {
		go func() {
			defer wg.Done()
			_, _ = output.Write(bytes.Repeat([]byte("z"), each))
		}()
	}
	wg.Wait()
	if got := len(output.String()); got != smartDNSPreflightOutputLimit {
		t.Fatalf("concurrent buffer length = %d, want %d", got, smartDNSPreflightOutputLimit)
	}
	if !output.Truncated() {
		t.Fatal("concurrent writes should mark output truncated")
	}
}


func TestSmartDNSConfigAlreadyApplied(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "smartdns.conf")
	candidate := []byte("bind 127.0.0.1:6053\n")
	if err := os.WriteFile(path, candidate, 0600); err != nil {
		t.Fatal(err)
	}
	applied, err := smartDNSConfigAlreadyApplied(path, candidate)
	if err != nil || !applied {
		t.Fatalf("identical config: applied=%v err=%v", applied, err)
	}
	applied, err = smartDNSConfigAlreadyApplied(path, []byte("different config"))
	if err != nil || applied {
		t.Fatalf("different config: applied=%v err=%v", applied, err)
	}
	missing, err := smartDNSConfigAlreadyApplied(filepath.Join(dir, "missing.conf"), candidate)
	if err != nil || missing {
		t.Fatalf("missing config: applied=%v err=%v", missing, err)
	}
}


func TestSmartDNSReplayRequiresHealthyUDPAndTCPProbe(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "smartdns.conf")
	candidate := []byte("bind 127.0.0.1:6053\nbind-tcp 127.0.0.1:6053\nserver 1.1.1.1\n")
	if err := os.WriteFile(path, candidate, 0600); err != nil {
		t.Fatal(err)
	}
	called := false
	ok, err := smartDNSReplayIsHealthy(path, candidate, func() bool {
		called = true
		return true
	})
	if err != nil || !ok || !called {
		t.Fatalf("healthy replay = %v, err=%v, probe called=%v", ok, err, called)
	}
	called = false
	ok, err = smartDNSReplayIsHealthy(path, candidate, func() bool {
		called = true
		return false
	})
	if err != nil || ok || !called {
		t.Fatalf("unhealthy replay = %v, err=%v, probe called=%v", ok, err, called)
	}
	called = false
	ok, err = smartDNSReplayIsHealthy(path, []byte("different"), func() bool {
		called = true
		return true
	})
	if err != nil || ok || called {
		t.Fatalf("different config replay = %v, err=%v, probe called=%v", ok, err, called)
	}
}


func TestSmartDNSRestartGateEnforcesCooldownAndAllowsRetry(t *testing.T) {
	gate := &smartDNSRestartGate{}
	start := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	if ok, remaining := gate.TryAcquire(start, 30*time.Second); !ok || remaining != 0 {
		t.Fatalf("first restart acquire = %v, remaining=%v; want true, 0", ok, remaining)
	}
	if ok, remaining := gate.TryAcquire(start.Add(10*time.Second), 30*time.Second); ok || remaining != 20*time.Second {
		t.Fatalf("cooldown acquire = %v, remaining=%v; want false, 20s", ok, remaining)
	}
	if ok, remaining := gate.TryAcquire(start.Add(30*time.Second), 30*time.Second); !ok || remaining != 0 {
		t.Fatalf("retry after cooldown = %v, remaining=%v; want true, 0", ok, remaining)
	}
}

func TestSmartDNSRestartGateSerializesConcurrentAttempts(t *testing.T) {
	gate := &smartDNSRestartGate{}
	now := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	const callers = 32
	var wg sync.WaitGroup
	var mu sync.Mutex
	acquired := 0
	wg.Add(callers)
	for i := 0; i < callers; i++ {
		go func() {
			defer wg.Done()
			if ok, _ := gate.TryAcquire(now, smartDNSRestartCooldown); ok {
				mu.Lock()
				acquired++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if acquired != 1 {
		t.Fatalf("concurrent restart acquisitions = %d, want exactly 1", acquired)
	}
}


func TestCollectSmartDNSStatusReportsFallbackDuringRestartCooldown(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "smartdns")
	if err := os.WriteFile(binary, []byte("binary"), 0700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(binary)
	if err != nil {
		t.Fatal(err)
	}
	restartCalls := 0
	deps := smartDNSStatusDependencies{
		binaryInfo: func() (os.FileInfo, error) { return info, nil },
		readConfig: func(string) ([]byte, error) { return []byte("bind 127.0.0.1:6053\nbind-tcp 127.0.0.1:6053\nserver-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com\n"), nil },
		version: func() ([]byte, error) { return []byte("SmartDNS test"), nil },
		process: func() ([]byte, error) { return []byte("1234"), nil },
		probe: func() bool { return false },
		restart: func() error { restartCalls++; return errSmartDNSRestartCooldown },
		waitHealthy: func(time.Duration) bool { t.Fatal("must not wait when restart is rate-limited"); return false },
	}
	status := map[string]any{}
	collectSmartDNSStatusWithDependencies(status, deps)
	if status["smartdns_running"] != true || status["smartdns_dns_healthy"] != false {
		t.Fatalf("cooldown must retain running-but-unhealthy state: %#v", status)
	}
	if restartCalls != 1 {
		t.Fatalf("restart attempts = %d, want 1", restartCalls)
	}
	message, _ := status["smartdns_last_error"].(string)
	if !strings.Contains(message, "备用 DNS") || !strings.Contains(message, "冷却期") {
		t.Fatalf("fallback/cooldown diagnostic missing: %q", message)
	}
}


func TestValidateSmartDNSUpstreamRejectsMalformedPortsAndTLSNames(t *testing.T) {
	cases := []struct {
		name string
		line string
	}{
		{name: "zero DoT port", line: "server-tls 1.1.1.1:0 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com"},
		{name: "out of range DoT port", line: "server-tls 1.1.1.1:65536 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com"},
		{name: "nonnumeric DoT port", line: "server-tls 1.1.1.1:https -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com"},
		{name: "missing TLS name value", line: "server-tls 1.1.1.1:853 -host-name"},
		{name: "TLS name parsed as option", line: "server-tls 1.1.1.1:853 -host-name -group"},
		{name: "invalid TLS name", line: "server-tls 1.1.1.1:853 -host-name bad -tls-host-verify bad_name.example"},
		{name: "duplicate TLS name", line: "server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -host-name dns.google -tls-host-verify dns.google"},
		{name: "missing certificate hostname verification", line: "server-tls 1.1.1.1:853 -host-name cloudflare-dns.com"},
		{name: "certificate hostname mismatch", line: "server-tls 1.1.1.1:853 -host-name cloudflare-dns.com -tls-host-verify dns.google"},
		{name: "duplicate certificate hostname verification", line: "server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com -tls-host-verify dns.google"},
		{name: "missing certificate hostname value", line: "server-tls 1.1.1.1:853 -host-name cloudflare-dns.com -tls-host-verify"},
		{name: "DoH hostname mismatch", line: "server-https https://cloudflare-dns.com/dns-query -host-name dns.google -tls-host-verify dns.google"},
		{name: "DoH userinfo", line: "server-https https://user:pass@1.1.1.1/dns-query -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com"},
		{name: "DoH query string", line: "server-https https://1.1.1.1/dns-query?token=secret -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com"},
		{name: "DoH fragment", line: "server-https https://1.1.1.1/dns-query#fragment -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com"},
		{name: "invalid DoH port", line: "server-https https://1.1.1.1:70000/dns-query -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			config := []byte("bind 127.0.0.1:6053\nbind-tcp 127.0.0.1:6053\n" + tc.line + "\n")
			if err := validateSmartDNSConfig(config); err == nil {
				t.Fatalf("unsafe encrypted upstream accepted: %s", tc.line)
			}
		})
	}
}

func TestValidateSmartDNSConfigAllowsOnlyPinnedBootstrapResolver(t *testing.T) {
	base := "bind 127.0.0.1:6053\nbind-tcp 127.0.0.1:6053\nserver-https https://cloudflare-dns.com/dns-query -group default -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com\n"
	valid := base + "proxy-server socks5://127.0.0.1:7891 -name mihomo-bootstrap\nserver 223.5.5.5 -group bootstrap-dns -exclude-default-group -proxy mihomo-bootstrap\nnameserver /cloudflare-dns.com/bootstrap-dns\nnameserver /dns.google/bootstrap-dns\n"
	if err := validateSmartDNSConfig([]byte(base)); err == nil {
		t.Fatal("hostname DoH without a bootstrap resolver must be rejected")
	}
	if err := validateSmartDNSConfig([]byte(valid)); err != nil {
		t.Fatalf("pinned bootstrap resolver rejected: %v", err)
	}
	cases := []struct {
		name string
		line string
	}{
		{name: "ordinary plaintext DNS", line: "server 8.8.8.8"},
		{name: "bootstrap marker missing", line: "server 223.5.5.5 -bootstrap-dns"},
		{name: "unapproved bootstrap IP", line: "server 223.6.6.6 -group bootstrap-dns -exclude-default-group"},
		{name: "bootstrap not excluded from default", line: "server 223.5.5.5 -group bootstrap-dns"},
		{name: "unapproved bootstrap domain mapping", line: "nameserver /example.com/bootstrap-dns"},

		{name: "plaintext TCP DNS", line: "server-tcp 223.5.5.5"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateSmartDNSConfig([]byte(base + tc.line + "\n")); err == nil {
				t.Fatalf("unsafe plaintext DNS directive accepted: %s", tc.line)
			}
		})
	}
}

func TestValidateSmartDNSUpstreamAcceptsValidTLSNamesAndPorts(t *testing.T) {
	cases := []string{
		"server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com",
		"server-https https://1.1.1.1:443/dns-query -host-name dns.google -tls-host-verify dns.google",
		"server-https https://cloudflare-dns.com/dns-query -host-ip 2606:4700:4700::1111 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com",
	}
	for _, line := range cases {
		t.Run(line, func(t *testing.T) {
			config := []byte("bind 127.0.0.1:6053\nbind-tcp 127.0.0.1:6053\n" + line + "\n")
			if err := validateSmartDNSConfig(config); err != nil {
				t.Fatalf("valid encrypted upstream rejected: %v", err)
			}
		})
	}
}

func TestValidateSmartDNSConfigFailsClosedForPerClientRoutingDirectives(t *testing.T) {
	base := "bind 127.0.0.1:6053\nbind-tcp 127.0.0.1:6053\nserver-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com\n"
	cases := []struct {
		name string
		line string
	}{
		{name: "proxy-server SOCKS mapping", line: "proxy-server socks5://127.0.0.1:16000 -name s5m-client-a"},
		{name: "client CIDR group match", line: "group-match -client-ip 192.168.1.10/32 -g s5m-client-a"},
		{name: "group scope", line: "group-begin s5m-client-a"},
		{name: "group end", line: "group-end"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateSmartDNSConfig([]byte(base + tc.line + "\n")); err == nil {
				t.Fatalf("per-client directive must remain rejected until isolated DNS runtime is implemented: %s", tc.line)
			}
		})
	}
}


func TestBackupSmartDNSConfigRestoresPriorSidecarAfterPostRenameSyncFailure(t *testing.T) {
	dir := t.TempDir()
	livePath := filepath.Join(dir, "smartdns.conf")
	backupPath := livePath + ".previous"
	if err := os.WriteFile(livePath, []byte("live config"), 0600); err != nil {
		t.Fatal(err)
	}
	prior := []byte("prior recovery point")
	if err := os.WriteFile(backupPath, prior, 0600); err != nil {
		t.Fatal(err)
	}
	originalSync := smartDNSDirectorySync
	calls := 0
	smartDNSDirectorySync = func(path string) error {
		calls++
		if calls == 1 {
			return os.ErrInvalid
		}
		return originalSync(path)
	}
	defer func() { smartDNSDirectorySync = originalSync }()

	_, _, err := backupSmartDNSConfig(livePath, backupPath)
	if err == nil {
		t.Fatal("expected injected post-rename directory sync failure")
	}
	got, readErr := os.ReadFile(backupPath)
	if readErr != nil {
		t.Fatalf("read prior backup after failure: %v", readErr)
	}
	if !bytes.Equal(got, prior) {
		t.Fatalf("prior SmartDNS backup overwritten: got %q want %q", got, prior)
	}
	live, readErr := os.ReadFile(livePath)
	if readErr != nil || string(live) != "live config" {
		t.Fatalf("live SmartDNS config changed: %q, err=%v", live, readErr)
	}
}

func TestBackupSmartDNSConfigRemovesNewSidecarAfterPostRenameSyncFailure(t *testing.T) {
	dir := t.TempDir()
	livePath := filepath.Join(dir, "smartdns.conf")
	backupPath := livePath + ".previous"
	if err := os.WriteFile(livePath, []byte("live config"), 0600); err != nil {
		t.Fatal(err)
	}
	originalSync := smartDNSDirectorySync
	calls := 0
	smartDNSDirectorySync = func(path string) error {
		calls++
		if calls == 1 {
			return os.ErrInvalid
		}
		return originalSync(path)
	}
	defer func() { smartDNSDirectorySync = originalSync }()

	_, _, err := backupSmartDNSConfig(livePath, backupPath)
	if err == nil {
		t.Fatal("expected injected post-rename directory sync failure")
	}
	if _, statErr := os.Lstat(backupPath); !os.IsNotExist(statErr) {
		t.Fatalf("failed first-install snapshot left sidecar behind, stat error=%v", statErr)
	}
}


func TestPersistSmartDNSDisabledMarkerIsDurableAndReversible(t *testing.T) {
	oldPath := smartDNSDisabledPath
	smartDNSDisabledPath = filepath.Join(t.TempDir(), "smartdns.disabled")
	t.Cleanup(func() { smartDNSDisabledPath = oldPath })
	if !smartDNSRuntimeEnabled() { t.Fatal("SmartDNS should default to enabled when no disable marker exists") }
	if err := persistSmartDNSDisabled(true); err != nil { t.Fatalf("persist disabled state: %v", err) }
	if smartDNSRuntimeEnabled() { t.Fatal("disable marker did not disable SmartDNS runtime state") }
	if err := persistSmartDNSDisabled(false); err != nil { t.Fatalf("clear disabled state: %v", err) }
	if !smartDNSRuntimeEnabled() { t.Fatal("clearing disable marker did not restore enabled state") }
}

func TestCollectSmartDNSStatusDoesNotRestartExplicitlyDisabledService(t *testing.T) {
	config := []byte(`bind 127.0.0.1:6053
bind-tcp 127.0.0.1:6053
bind 127.0.0.1:6054 -group china-dot
bind-tcp 127.0.0.1:6054 -group china-dot
server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com
server-https https://dns.google/dns-query -host-ip 8.8.8.8 -host-name dns.google -tls-host-verify dns.google
server-https https://dns.alidns.com/dns-query -host-ip 223.5.5.5 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot -exclude-default-group
dualstack-ip-selection no
dualstack-ip-selection-threshold 10
dualstack-ip-allow-force-AAAA yes
`)
	bin := filepath.Join(t.TempDir(), "smartdns")
	if err := os.WriteFile(bin, []byte("test"), 0700); err != nil { t.Fatal(err) }
	binaryInfo, err := os.Stat(bin)
	if err != nil { t.Fatal(err) }
	restarts := 0
	status := map[string]any{}
	collectSmartDNSStatusWithDependencies(status, smartDNSStatusDependencies{
		enabled: func() bool { return false },
		binaryInfo: func() (os.FileInfo, error) { return binaryInfo, nil },
		readConfig: func(string) ([]byte, error) { return config, nil },
		version: func() ([]byte, error) { return []byte("SmartDNS test"), nil },
		process: func() ([]byte, error) { return []byte("1234"), nil },
		probe: func() bool { t.Fatal("disabled SmartDNS must not be probed"); return false },
		restart: func() error { restarts++; return nil },
		waitHealthy: func(time.Duration) bool { return false },
	})
	if status["smartdns_available"] != true || status["smartdns_control_supported"] != true || status["smartdns_enabled"] != false {
		t.Fatalf("unexpected disabled capability state: %#v", status)
	}
	if status["smartdns_running"] != true || status["smartdns_dns_healthy"] != false {
		t.Fatalf("running-but-disabled service should not be reported healthy: %#v", status)
	}
	if restarts != 0 { t.Fatalf("disabled SmartDNS was auto-restarted %d times", restarts) }
}


func TestProbeMihomoDNSFallbackUsesLocalListenerAndAddressFamilies(t *testing.T) {
	dir := t.TempDir()
	dig := filepath.Join(dir, "dig")
	script := `#!/bin/sh
case "$*" in
  *" AAAA") echo ";; ->>HEADER<<- opcode: QUERY, status: NOERROR"; echo "cloudflare.com. 300 IN AAAA 2001:db8::1" ;;
  *" A") echo "192.0.2.10" ;;
  *) exit 1 ;;
esac
`
	if err := os.WriteFile(dig, []byte(script), 0700); err != nil { t.Fatal(err) }
	t.Setenv("PATH", dir)
	config := []byte("dns:\n  listen: 127.0.0.1:5353\n  ipv6: true\n")
	if !probeMihomoDNSFallback(config) { t.Fatal("valid local A/AAAA fallback probes should pass") }
	if probeMihomoDNSFallback([]byte("dns:\n  listen: 8.8.8.8:53\n  ipv6: true\n")) {
		t.Fatal("remote DNS listener must not be treated as a local fallback resolver")
	}
	if probeMihomoDNSFallback([]byte("dns:\n  ipv6: true\n")) {
		t.Fatal("missing local DNS listener must fail closed")
	}
}


func TestValidateAgentSmartDNSDNSModeRequiresSafeListenerReferences(t *testing.T) {
	enabled := []byte(`dns:
  nameserver:
    - 127.0.0.1:6053
  nameserver-policy:
    geosite:cn: 127.0.0.1:6054
`)
	if err := validateAgentSmartDNSDNSMode(enabled, true); err != nil {
		t.Fatalf("valid enabled DNS config rejected: %v", err)
	}
	fallback := []byte(`dns:
  nameserver:
    - https://dns.cloudflare.com/dns-query
  nameserver-policy:
    geosite:cn:
      - https://dns.alidns.com/dns-query
`)
	if err := validateAgentSmartDNSDNSMode(fallback, false); err != nil {
		t.Fatalf("valid fallback DNS config rejected: %v", err)
	}
	if err := validateAgentSmartDNSDNSMode(enabled, false); err == nil {
		t.Fatal("disabled mode must reject any remaining SmartDNS loopback references")
	}
	ipv6Domestic := []byte(`dns:
  nameserver:
    - https://dns.cloudflare.com/dns-query
  nameserver-policy:
    geosite:cn:
      - "[::1]:6054"
`)
	if err := validateAgentSmartDNSDNSMode(ipv6Domestic, false); err == nil {
		t.Fatal("disabled mode must reject the IPv6 domestic SmartDNS listener too")
	}
	missingDomestic := []byte(`dns:
  nameserver:
    - 127.0.0.1:6053
  nameserver-policy:
    geosite:cn:
      - https://dns.alidns.com/dns-query
`)
	if err := validateAgentSmartDNSDNSMode(missingDomestic, true); err == nil {
		t.Fatal("enabled mode must require the domestic SmartDNS listener")
	}
}


func TestProbeMihomoDNSFallbackRequiresUDPAndTCPForAllEnabledFamilies(t *testing.T) {
	config := []byte(`dns:
  listen: 127.0.0.1:1053
  ipv6: true
`)
	calls := make([]string, 0, 6)
	run := func(args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		calls = append(calls, joined)
		if strings.Contains(joined, " AAAA") { return []byte(";; ->>HEADER<<- opcode: QUERY, status: NOERROR\ncloudflare.com. 300 IN AAAA 2001:db8::10\n"), nil }
		return []byte("203.0.113.10\n"), nil
	}
	if !probeMihomoDNSFallbackWithDig(config, run) {
		t.Fatal("valid UDP/TCP A and AAAA fallback probes should pass")
	}
	if len(calls) != 6 { t.Fatalf("probe count = %d, want 6: %#v", len(calls), calls) }
	udp, tcp := 0, 0
	for _, call := range calls {
		if strings.Contains(call, "+tcp") { tcp++ } else { udp++ }
	}
	if udp != 3 || tcp != 3 { t.Fatalf("transport probe counts UDP=%d TCP=%d, want 3 each", udp, tcp) }

	failedTCP := func(args ...string) ([]byte, error) {
		if strings.Contains(strings.Join(args, " "), "+tcp") { return nil, errors.New("TCP unavailable") }
		return []byte("203.0.113.10\n"), nil
	}
	if probeMihomoDNSFallbackWithDig([]byte(`dns:
  listen: 127.0.0.1:1053
  ipv6: false
`), failedTCP) {
		t.Fatal("fallback must not pass when TCP DNS is unavailable")
	}
}
