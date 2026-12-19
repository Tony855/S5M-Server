package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"strconv"
	"syscall"
	"testing"
	"time"
)

func TestSmartDNSServiceRunWaitsForIngressProofAndStopsWhenProofIsLost(t *testing.T) {
	scriptPath := filepath.Join("smartdns", "services", "smartdns", "run")
	script, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("read SmartDNS service run script: %v", err)
	}

	dir := t.TempDir()
	binding := filepath.Join(dir, "agent.json")
	ready := filepath.Join(dir, "ingress.ready")
	started := filepath.Join(dir, "smartdns.started")
	stopped := filepath.Join(dir, "smartdns.stopped")
	mockAgent := filepath.Join(dir, "agent")
	mockSmartDNS := filepath.Join(dir, "smartdns")
	if err := os.WriteFile(mockAgent, []byte("#!/bin/sh\n[ -f \"$READY_FILE\" ]\n"), 0700); err != nil {
		t.Fatalf("write mock Agent guard: %v", err)
	}
	mock := "#!/bin/sh\ntrap 'printf stopped > \"$STOPPED_FILE\"; exit 0' TERM INT\nprintf started > \"$STARTED_FILE\"\nwhile :; do sleep 1; done\n"
	if err := os.WriteFile(mockSmartDNS, []byte(mock), 0700); err != nil {
		t.Fatalf("write mock SmartDNS: %v", err)
	}

	runScript := string(script)
	runScript = strings.ReplaceAll(runScript, "/usr/sbin/smartdns", mockSmartDNS)
	runScript = strings.ReplaceAll(runScript, "/app/s5m-agent", mockAgent)
	runScript = strings.ReplaceAll(runScript, "sleep 5", "sleep 0.05")
	cmd := exec.Command("sh", "-c", runScript)
	cmd.Env = append(os.Environ(), "MIHOMO_HOME="+dir, "READY_FILE="+ready, "STARTED_FILE="+started, "STOPPED_FILE="+stopped, "SMARTDNS_DISABLED_PATH="+filepath.Join(dir, "smartdns.disabled"))
	if err := cmd.Start(); err != nil {
		t.Fatalf("start service run script: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			_, _ = cmd.Process.Wait()
		}
	})

	time.Sleep(100 * time.Millisecond)
	if _, err := os.Stat(started); !os.IsNotExist(err) {
		t.Fatalf("SmartDNS started without ingress proof, stat err=%v", err)
	}
	if err := os.WriteFile(binding, []byte("{\"central_url\":\"https://master.invalid\",\"token\":\"test-token\"}"), 0600); err != nil {
		t.Fatalf("publish delayed Agent binding: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	if _, err := os.Stat(started); !os.IsNotExist(err) {
		t.Fatalf("SmartDNS started before ingress proof was ready, stat err=%v", err)
	}
	if err := os.WriteFile(ready, []byte("ready"), 0600); err != nil {
		t.Fatalf("publish mock ingress proof: %v", err)
	}
	waitFor := func(path string) bool {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(path); err == nil {
				return true
			}
			time.Sleep(10 * time.Millisecond)
		}
		return false
	}
	if !waitFor(started) {
		t.Fatal("SmartDNS did not start after ingress proof became valid")
	}
	if err := os.Remove(ready); err != nil {
		t.Fatalf("remove mock ingress proof: %v", err)
	}
	if !waitFor(stopped) {
		t.Fatal("SmartDNS listener was not stopped after ingress proof was lost")
	}
}

func TestSmartDNSServiceRunWakesAfterDisabledMarkerRemoved(t *testing.T) {
	scriptPath := filepath.Join("smartdns", "services", "smartdns", "run")
	script, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("read SmartDNS service run script: %v", err)
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "agent.json"), []byte("{\"central_url\":\"https://master.invalid\",\"token\":\"test-token\"}"), 0600); err != nil {
		t.Fatalf("write Agent binding fixture: %v", err)
	}
	marker := filepath.Join(dir, "smartdns.disabled")
	started := filepath.Join(dir, "smartdns.started")
	mockSmartDNS := filepath.Join(dir, "smartdns")
	mockAgent := filepath.Join(dir, "agent")
	mock := "#!/bin/sh\nprintf started > " + started + "\nexec sleep 30\n"
	if err := os.WriteFile(mockSmartDNS, []byte(mock), 0700); err != nil {
		t.Fatalf("write mock SmartDNS: %v", err)
	}
	if err := os.WriteFile(mockAgent, []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatalf("write mock Agent guard: %v", err)
	}
	if err := os.WriteFile(marker, []byte("disabled\n"), 0600); err != nil {
		t.Fatalf("create disabled marker: %v", err)
	}

	runScript := string(script)
	runScript = strings.ReplaceAll(runScript, "/usr/sbin/smartdns", mockSmartDNS)
	runScript = strings.ReplaceAll(runScript, "/app/s5m-agent", mockAgent)
	cmd := exec.Command("sh", "-c", runScript)
	cmd.Env = append(os.Environ(), "MIHOMO_HOME="+dir, "SMARTDNS_DISABLED_PATH="+marker)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start service run script: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			_, _ = cmd.Process.Wait()
		}
	})

	time.Sleep(100 * time.Millisecond)
	if _, err := os.Stat(started); !os.IsNotExist(err) {
		t.Fatalf("SmartDNS started while disabled marker exists, stat err=%v", err)
	}
	if err := os.Remove(marker); err != nil {
		t.Fatalf("remove disabled marker: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(started); err == nil && string(data) == "started" {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("SmartDNS service did not start after the disabled marker was removed")
}


func TestSmartDNSServiceRunDoesNotRepeatGuardDiagnosticsWhileWaiting(t *testing.T) {
	scriptPath := filepath.Join("smartdns", "services", "smartdns", "run")
	script, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("read SmartDNS service run script: %v", err)
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "agent.json"), []byte("{\"central_url\":\"https://master.invalid\",\"token\":\"test-token\"}"), 0600); err != nil {
		t.Fatalf("write Agent binding fixture: %v", err)
	}
	ready := filepath.Join(dir, "ingress.ready")
	started := filepath.Join(dir, "smartdns.started")
	mockAgent := filepath.Join(dir, "agent")
	mockSmartDNS := filepath.Join(dir, "smartdns")
	agentScript := "#!/bin/sh\ncase \"$1\" in\n" +
		"  --validate-smartdns-ingress-before-service)\n" +
		"    if [ -f \"$READY_FILE\" ]; then exit 0; fi\n" +
		"    echo 'simulated ingress guard rejection' >&2; exit 1;;\n" +
		"  --probe-smartdns-upstream-before-service) exit 0;;\n" +
		"  *) exit 1;;\n" +
		"esac\n"
	if err := os.WriteFile(mockAgent, []byte(agentScript), 0700); err != nil {
		t.Fatalf("write mock Agent guard: %v", err)
	}
	smartDNSScript := "#!/bin/sh\nprintf started > \"$STARTED_FILE\"\nexec sleep 30\n"
	if err := os.WriteFile(mockSmartDNS, []byte(smartDNSScript), 0700); err != nil {
		t.Fatalf("write mock SmartDNS: %v", err)
	}

	runScript := string(script)
	runScript = strings.ReplaceAll(runScript, "/usr/sbin/smartdns", mockSmartDNS)
	runScript = strings.ReplaceAll(runScript, "/app/s5m-agent", mockAgent)
	runScript = strings.ReplaceAll(runScript, "sleep 5", "sleep 0.02")
	logPath := filepath.Join(dir, "guard.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatalf("create guard log: %v", err)
	}
	cmd := exec.Command("sh", "-c", runScript)
	cmd.Env = append(os.Environ(), "MIHOMO_HOME="+dir, "READY_FILE="+ready, "STARTED_FILE="+started, "SMARTDNS_DISABLED_PATH="+filepath.Join(dir, "smartdns.disabled"))
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		t.Fatalf("start service run script: %v", err)
	}
	_ = logFile.Close()
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			_, _ = cmd.Process.Wait()
		}
	})

	time.Sleep(120 * time.Millisecond)
	logs, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read guard log: %v", err)
	}
	if got := strings.Count(string(logs), "simulated ingress guard rejection"); got != 1 {
		t.Fatalf("guard diagnostic count while waiting = %d, want exactly one; logs: %s", got, logs)
	}
	if err := os.WriteFile(ready, []byte("ready"), 0600); err != nil {
		t.Fatalf("publish mock ingress proof: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(started); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("SmartDNS did not start after ingress proof became valid")
}


func TestSmartDNSServiceRunWaitsForLiveProxyEgress(t *testing.T) {
	scriptPath := filepath.Join("smartdns", "services", "smartdns", "run")
	script, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("read SmartDNS service run script: %v", err)
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "agent.json"), []byte("{\"central_url\":\"https://master.invalid\",\"token\":\"test-token\"}"), 0600); err != nil {
		t.Fatalf("write Agent binding fixture: %v", err)
	}
	ready := filepath.Join(dir, "proxy.ready")
	started := filepath.Join(dir, "smartdns.started")
	mockAgent := filepath.Join(dir, "agent")
	mockSmartDNS := filepath.Join(dir, "smartdns")
	agentScript := "#!/bin/sh\ncase \"$1\" in\n" +
		"  --validate-smartdns-ingress-before-service) exit 0;;\n" +
		"  --validate-smartdns-upstream-before-service) exit 0;;\n" +
		"  --probe-smartdns-upstream-before-service)\n" +
		"    if [ -f \"$READY_FILE\" ]; then exit 0; fi\n" +
		"    echo 'simulated proxy egress unavailable' >&2; exit 2;;\n" +
		"  *) exit 1;;\n" +
		"esac\n"
	if err := os.WriteFile(mockAgent, []byte(agentScript), 0700); err != nil {
		t.Fatalf("write mock Agent guard: %v", err)
	}
	smartDNSScript := "#!/bin/sh\nprintf started > \"$STARTED_FILE\"\nexec sleep 30\n"
	if err := os.WriteFile(mockSmartDNS, []byte(smartDNSScript), 0700); err != nil {
		t.Fatalf("write mock SmartDNS: %v", err)
	}

	runScript := string(script)
	runScript = strings.ReplaceAll(runScript, "/usr/sbin/smartdns", mockSmartDNS)
	runScript = strings.ReplaceAll(runScript, "/app/s5m-agent", mockAgent)
	runScript = strings.ReplaceAll(runScript, "sleep 5", "sleep 0.02")
	logPath := filepath.Join(dir, "guard.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatalf("create guard log: %v", err)
	}
	cmd := exec.Command("sh", "-c", runScript)
	cmd.Env = append(os.Environ(), "MIHOMO_HOME="+dir, "READY_FILE="+ready, "STARTED_FILE="+started, "SMARTDNS_DISABLED_PATH="+filepath.Join(dir, "smartdns.disabled"))
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		t.Fatalf("start service run script: %v", err)
	}
	_ = logFile.Close()
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			_, _ = cmd.Process.Wait()
		}
	})

	time.Sleep(120 * time.Millisecond)
	if _, err := os.Stat(started); !os.IsNotExist(err) {
		t.Fatalf("SmartDNS started without a live proxy egress, stat err=%v", err)
	}
	logs, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read guard log: %v", err)
	}
	if got := strings.Count(string(logs), "simulated proxy egress unavailable"); got != 1 {
		t.Fatalf("proxy egress diagnostic count while waiting = %d, want exactly one; logs: %s", got, logs)
	}

	if err := os.WriteFile(ready, []byte("ready"), 0600); err != nil {
		t.Fatalf("publish mock proxy egress readiness: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(started); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("SmartDNS did not start after live proxy egress became available")
}


func TestSmartDNSServiceRunKeepsResolverRunningDuringPersistentUpstreamOutage(t *testing.T) {
	scriptPath := filepath.Join("smartdns", "services", "smartdns", "run")
	script, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("read SmartDNS service run script: %v", err)
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "agent.json"), []byte("{\"central_url\":\"https://master.invalid\",\"token\":\"test-token\"}"), 0600); err != nil {
		t.Fatalf("write Agent binding fixture: %v", err)
	}
	probeCount := filepath.Join(dir, "probe.count")
	failProbes := filepath.Join(dir, "fail-probes")
	started := filepath.Join(dir, "smartdns.started")
	stopped := filepath.Join(dir, "smartdns.stopped")
	mockAgent := filepath.Join(dir, "agent")
	mockSmartDNS := filepath.Join(dir, "smartdns")
	agentScript := "#!/bin/sh\ncase \"$1\" in\n" +
		"  --validate-smartdns-ingress-before-service) exit 0;;\n" +
		"  --validate-smartdns-upstream-before-service) exit 0;;\n" +
		"  --probe-smartdns-upstream-before-service)\n" +
		"    count=$(cat \"$PROBE_COUNT_FILE\" 2>/dev/null || echo 0)\n" +
		"    count=$((count + 1)); printf '%s' \"$count\" > \"$PROBE_COUNT_FILE\"\n" +
		"    if [ -f \"$FAIL_PROBES_FILE\" ] || [ \"$count\" -eq 1 ]; then echo 'simulated proxy probe failure' >&2; exit 2; fi\n" +
		"    exit 0;;\n" +
		"  *) exit 1;;\n" +
		"esac\n"
	if err := os.WriteFile(mockAgent, []byte(agentScript), 0700); err != nil {
		t.Fatalf("write mock Agent guard: %v", err)
	}
	smartDNSScript := "#!/bin/sh\ntrap 'printf stopped > \"$STOPPED_FILE\"; exit 0' TERM INT\nprintf started > \"$STARTED_FILE\"\nwhile :; do sleep 1; done\n"
	if err := os.WriteFile(mockSmartDNS, []byte(smartDNSScript), 0700); err != nil {
		t.Fatalf("write mock SmartDNS: %v", err)
	}

	runScript := string(script)
	runScript = strings.ReplaceAll(runScript, "/usr/sbin/smartdns", mockSmartDNS)
	runScript = strings.ReplaceAll(runScript, "/app/s5m-agent", mockAgent)
	runScript = strings.ReplaceAll(runScript, "sleep 5", "sleep 0.02")
	cmd := exec.Command("sh", "-c", runScript)
	cmd.Env = append(os.Environ(),
		"MIHOMO_HOME="+dir,
		"PROBE_COUNT_FILE="+probeCount,
		"FAIL_PROBES_FILE="+failProbes,
		"STARTED_FILE="+started,
		"STOPPED_FILE="+stopped,
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start service run script: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			_, _ = cmd.Process.Wait()
		}
	})

	waitFor := func(path string) bool {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(path); err == nil {
				return true
			}
			time.Sleep(10 * time.Millisecond)
		}
		return false
	}
	if !waitFor(started) {
		t.Fatal("SmartDNS did not start after a transient initial probe failure recovered")
	}

	countDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(countDeadline) {
		if data, err := os.ReadFile(probeCount); err == nil {
			if count, parseErr := strconv.Atoi(strings.TrimSpace(string(data))); parseErr == nil && count >= 3 {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := os.Stat(stopped); err == nil {
		t.Fatal("SmartDNS stopped after fewer than two consecutive active-probe failures")
	}

	if err := os.WriteFile(failProbes, []byte("fail"), 0600); err != nil {
		t.Fatalf("enable persistent proxy probe failures: %v", err)
	}
	failureDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(failureDeadline) {
		data, err := os.ReadFile(probeCount)
		if err == nil {
			if count, parseErr := strconv.Atoi(strings.TrimSpace(string(data))); parseErr == nil && count >= 6 {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := os.Stat(stopped); err == nil {
		t.Fatal("SmartDNS stopped during an upstream outage; resolver must remain running while Mihomo egress stays fail-closed")
	}
	if data, err := os.ReadFile(probeCount); err != nil {
		t.Fatalf("read probe count after outage: %v", err)
	} else if count, parseErr := strconv.Atoi(strings.TrimSpace(string(data))); parseErr != nil || count < 6 {
		t.Fatalf("upstream probes did not continue during outage: count=%q err=%v", strings.TrimSpace(string(data)), parseErr)
	}
}


func TestSmartDNSServiceRunRevalidatesIngressWhileWaitingForProxyRoute(t *testing.T) {
	scriptPath := filepath.Join("smartdns", "services", "smartdns", "run")
	script, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("read SmartDNS service run script: %v", err)
	}

	dir := t.TempDir()
	binding := filepath.Join(dir, "agent.json")
	ingressReady := filepath.Join(dir, "ingress.ready")
	proxyReady := filepath.Join(dir, "proxy.ready")
	started := filepath.Join(dir, "smartdns.started")
	mockAgent := filepath.Join(dir, "agent")
	mockSmartDNS := filepath.Join(dir, "smartdns")
	logPath := filepath.Join(dir, "guard.log")

	if err := os.WriteFile(binding, []byte("{\"central_url\":\"https://master.invalid\",\"token\":\"test-token\"}"), 0600); err != nil {
		t.Fatalf("write Agent binding fixture: %v", err)
	}
	if err := os.WriteFile(ingressReady, []byte("ready"), 0600); err != nil {
		t.Fatalf("write initial ingress proof: %v", err)
	}
	agentScript := "#!/bin/sh\ncase \"$1\" in\n" +
		"  --validate-smartdns-ingress-before-service) [ -f \"$INGRESS_READY_FILE\" ];;\n" +
		"  --probe-smartdns-upstream-before-service)\n" +
		"    if [ -f \"$PROXY_READY_FILE\" ]; then exit 0; fi\n" +
		"    echo 'simulated proxy egress unavailable' >&2; exit 2;;\n" +
		"  *) exit 1;;\n" +
		"esac\n"
	if err := os.WriteFile(mockAgent, []byte(agentScript), 0700); err != nil {
		t.Fatalf("write mock Agent guard: %v", err)
	}
	smartDNSScript := "#!/bin/sh\nprintf started > \"$STARTED_FILE\"\nexec sleep 30\n"
	if err := os.WriteFile(mockSmartDNS, []byte(smartDNSScript), 0700); err != nil {
		t.Fatalf("write mock SmartDNS: %v", err)
	}
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatalf("create guard log: %v", err)
	}

	runScript := string(script)
	runScript = strings.ReplaceAll(runScript, "/usr/sbin/smartdns", mockSmartDNS)
	runScript = strings.ReplaceAll(runScript, "/app/s5m-agent", mockAgent)
	runScript = strings.ReplaceAll(runScript, "sleep 5", "sleep 0.02")
	cmd := exec.Command("sh", "-c", runScript)
	cmd.Env = append(os.Environ(),
		"MIHOMO_HOME="+dir,
		"INGRESS_READY_FILE="+ingressReady,
		"PROXY_READY_FILE="+proxyReady,
		"STARTED_FILE="+started,
		"SMARTDNS_DISABLED_PATH="+filepath.Join(dir, "smartdns.disabled"),
	)
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		t.Fatalf("start service run script: %v", err)
	}
	_ = logFile.Close()
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			_, _ = cmd.Process.Wait()
		}
	})

	waitForLog := func(needle string) bool {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			data, readErr := os.ReadFile(logPath)
			if readErr == nil && strings.Contains(string(data), needle) {
				return true
			}
			time.Sleep(10 * time.Millisecond)
		}
		return false
	}
	if !waitForLog("SmartDNS has no usable proxy egress route") {
		t.Fatal("service did not enter the expected proxy-route wait state")
	}

	// Authorization expires after the initial ingress check but before the
	// proxy route recovers. The resolver must remain stopped until proof returns.
	if err := os.Remove(ingressReady); err != nil {
		t.Fatalf("revoke ingress proof while waiting for route: %v", err)
	}
	if err := os.WriteFile(proxyReady, []byte("ready"), 0600); err != nil {
		t.Fatalf("publish recovered proxy route: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	if _, err := os.Stat(started); !os.IsNotExist(err) {
		t.Fatalf("SmartDNS started after ingress proof expired, stat err=%v", err)
	}

	if err := os.WriteFile(ingressReady, []byte("ready"), 0600); err != nil {
		t.Fatalf("restore ingress proof: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(started); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("SmartDNS did not start after both ingress proof and proxy route became ready")
}
