package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestExecuteAgentCommandWithJournalReplaysCompletedResult(t *testing.T) {
	t.Setenv("MIHOMO_HOME", t.TempDir())
	cmd := agentCommand{ID: "cmd-1", Type: "update_mihomo"}
	executions := 0
	run := func() (string, error) {
		executions++
		return "disabled", nil
	}
	status, message, err := executeAgentCommandWithJournal(cmd, run)
	if err != nil || status != "success" || message != "disabled" {
		t.Fatalf("first execution: status=%q message=%q err=%v", status, message, err)
	}
	status, message, err = executeAgentCommandWithJournal(cmd, run)
	if err != nil || status != "success" || message != "disabled" {
		t.Fatalf("replay: status=%q message=%q err=%v", status, message, err)
	}
	if executions != 1 {
		t.Fatalf("completed command executed %d times; want exactly once in this process", executions)
	}
	info, err := os.Stat(agentCommandJournalPath())
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("journal permissions = %o, want 600", info.Mode().Perm())
	}
}

func TestExecuteAgentCommandWithJournalRejectsIDPayloadReuse(t *testing.T) {
	t.Setenv("MIHOMO_HOME", t.TempDir())
	first := agentCommand{ID: "cmd-2", Type: "update_mihomo", Version: "v1.2.3"}
	_, _, err := executeAgentCommandWithJournal(first, func() (string, error) {
		return "done", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	reused := agentCommand{ID: "cmd-2", Type: "update_mihomo", Version: "v1.2.4"}
	executions := 0
	status, _, err := executeAgentCommandWithJournal(reused, func() (string, error) {
		executions++
		return "unexpected", nil
	})
	if err == nil || status != "failed" || executions != 0 {
		t.Fatalf("reused ID must be rejected without execution: status=%q executions=%d err=%v", status, executions, err)
	}
}

func TestExecuteAgentCommandWithJournalReconcilesInterruptedCommand(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MIHOMO_HOME", home)
	cmd := agentCommand{ID: "cmd-3", Type: "update_mihomo"}
	payload, err := json.Marshal(cmd)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	entry := agentCommandJournalEntry{ID: cmd.ID, PayloadHash: hex.EncodeToString(sum[:]), State: "running"}
	if err := writeAgentCommandJournal(entry); err != nil {
		t.Fatal(err)
	}
	executions := 0
	status, message, err := executeAgentCommandWithJournal(cmd, func() (string, error) {
		executions++
		return "reconciled", nil
	})
	if err != nil || status != "success" || message != "reconciled" || executions != 1 {
		t.Fatalf("interrupted command reconciliation: status=%q message=%q executions=%d err=%v", status, message, executions, err)
	}
	if _, err := os.Stat(filepath.Join(home, "agent-command-journal.json")); err != nil {
		t.Fatalf("journal not persisted: %v", err)
	}
}

func TestReadAgentCommandJournalRejectsFIFOWithoutBlocking(t *testing.T) {
	t.Setenv("MIHOMO_HOME", t.TempDir())
	if err := syscall.Mkfifo(agentCommandJournalPath(), 0600); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		_, err := readAgentCommandJournal()
		result <- err
	}()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("FIFO journal path was accepted")
		}
	case <-time.After(time.Second):
		t.Fatal("FIFO journal open blocked; expected immediate rejection")
	}
}

func TestReadAgentCommandJournalRejectsSymlink(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MIHOMO_HOME", home)
	target := filepath.Join(home, "target.json")
	entry := agentCommandJournalEntry{ID: "valid", PayloadHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", State: "running"}
	data, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, agentCommandJournalPath()); err != nil {
		t.Fatal(err)
	}
	if _, err := readAgentCommandJournal(); err == nil {
		t.Fatal("journal symlink was followed")
	}
}

func TestReadAgentCommandJournalRejectsOversizedFileBeforeRead(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MIHOMO_HOME", home)
	if err := os.WriteFile(agentCommandJournalPath(), make([]byte, agentCommandJournalMaxBytes+1), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readAgentCommandJournal(); err == nil {
		t.Fatal("oversized journal was accepted")
	}
}

func TestReadAgentCommandJournalRejectsPermissiveMode(t *testing.T) {
	t.Setenv("MIHOMO_HOME", t.TempDir())
	entry := agentCommandJournalEntry{ID: "valid", PayloadHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", State: "running"}
	if err := writeAgentCommandJournal(entry); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(agentCommandJournalPath(), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readAgentCommandJournal(); err == nil {
		t.Fatal("world-readable journal was accepted")
	}
}

func TestExecuteAgentCommandWithJournalRejectsInvalidCommand(t *testing.T) {
	t.Setenv("MIHOMO_HOME", t.TempDir())
	executions := 0
	status, _, err := executeAgentCommandWithJournal(agentCommand{Type: "update_mihomo"}, func() (string, error) {
		executions++
		return "unexpected", nil
	})
	if err == nil || status != "failed" || executions != 0 {
		t.Fatalf("invalid command must not execute: status=%q executions=%d err=%v", status, executions, err)
	}
}


func TestReadAgentCommandJournalRejectsCorruptAndInvalidEntries(t *testing.T) {
	tests := []struct {
		name string
		data string
	}{
		{name: "malformed JSON", data: `{"id":`},
		{name: "invalid hash", data: `{"id":"cmd","payload_hash":"not-a-hash","state":"running"}`},
		{name: "unknown state", data: `{"id":"cmd","payload_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","state":"pending"}`},
		{name: "completed without status", data: `{"id":"cmd","payload_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","state":"completed"}`},
		{name: "oversized message", data: `{"id":"cmd","payload_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","state":"completed","status":"success","message":"` + strings.Repeat("x", 2049) + `"}`},
		{name: "oversized legacy config", data: `{"id":"cmd","payload_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","state":"completed","status":"success","config":"` + strings.Repeat("x", (8<<10)+1) + `"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("MIHOMO_HOME", t.TempDir())
			if err := os.WriteFile(agentCommandJournalPath(), []byte(tt.data), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := readAgentCommandJournal(); err == nil {
				t.Fatalf("invalid journal entry %q was accepted", tt.name)
			}
		})
	}
}

func TestReadAgentCommandJournalRejectsAmbiguousJSON(t *testing.T) {
	validHash := strings.Repeat("a", 64)
	tests := []struct { name, data string }{
		{name: "duplicate top-level member", data: "{\"id\":\"cmd-a\",\"id\":\"cmd-b\",\"payload_hash\":\""+validHash+"\",\"state\":\"running\"}"},
		{name: "case alias for top-level member", data: "{\"ID\":\"cmd-a\",\"payload_hash\":\""+validHash+"\",\"state\":\"running\"}"},
		{name: "Unicode case-fold alias for state", data: "{\"id\":\"cmd-a\",\"payload_hash\":\""+validHash+"\",\"state\":\"running\",\"\\u017Ftate\":\"completed\"}"},
		{name: "duplicate nested history member", data: "{\"id\":\"cmd-a\",\"payload_hash\":\""+validHash+"\",\"state\":\"running\",\"history\":[{\"id\":\"old\",\"id\":\"other\",\"payload_hash\":\""+validHash+"\"}]}"},
		{name: "unknown member", data: "{\"id\":\"cmd-a\",\"payload_hash\":\""+validHash+"\",\"state\":\"running\",\"skip_replay_guard\":true}"},
		{name: "trailing JSON value", data: "{\"id\":\"cmd-a\",\"payload_hash\":\""+validHash+"\",\"state\":\"running\"} {}"},
		{name: "non-hex historical hash", data: "{\"id\":\"cmd-a\",\"payload_hash\":\""+validHash+"\",\"state\":\"completed\",\"status\":\"success\",\"history\":[{\"id\":\"old\",\"payload_hash\":\""+strings.Repeat("z",64)+"\"}]}"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("MIHOMO_HOME", t.TempDir())
			if err := os.WriteFile(agentCommandJournalPath(), []byte(tt.data), 0600); err != nil { t.Fatal(err) }
			if _, err := readAgentCommandJournal(); err == nil { t.Fatal("ambiguous or invalid journal JSON was accepted") }
		})
	}
}

func TestReadAgentCommandJournalAcceptsValidRunningEntry(t *testing.T) {
	t.Setenv("MIHOMO_HOME", t.TempDir())
	entry := agentCommandJournalEntry{
		ID: "cmd-valid",
		PayloadHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		State: "running",
	}
	if err := writeAgentCommandJournal(entry); err != nil {
		t.Fatal(err)
	}
	got, err := readAgentCommandJournal()
	if err != nil {
		t.Fatalf("valid running journal rejected: %v", err)
	}
	if got.ID != entry.ID || got.PayloadHash != entry.PayloadHash || got.State != entry.State {
		t.Fatalf("journal mismatch: got %+v want %+v", got, entry)
	}
}


func TestExecuteAgentCommandWithJournalDoesNotRunWhenJournalIsUnavailable(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MIHOMO_HOME", home)
	// A directory at the journal path makes the no-follow reader reject the
	// journal before the command's side-effect callback can run.
	if err := os.Mkdir(agentCommandJournalPath(), 0700); err != nil {
		t.Fatal(err)
	}
	executions := 0
	status, _, err := executeAgentCommandWithJournal(agentCommand{
		ID: "cmd-journal-unavailable", Type: "update_mihomo",
	}, func() (string, error) {
		executions++
		return "unexpected", nil
	})
	if err == nil || status != "failed" || executions != 0 {
		t.Fatalf("unavailable journal must prevent execution: status=%q executions=%d err=%v", status, executions, err)
	}
}


func TestExecuteAgentCommandWithJournalConcurrentDuplicateDeliveryExecutesOnce(t *testing.T) {
	t.Setenv("MIHOMO_HOME", t.TempDir())
	cmd := agentCommand{ID: "cmd-concurrent-replay", Type: "update_mihomo"}

	const deliveries = 64
	start := make(chan struct{})
	var executions atomic.Int32
	var wg sync.WaitGroup
	errs := make(chan error, deliveries)
	for i := 0; i < deliveries; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			status, message, err := executeAgentCommandWithJournal(cmd, func() (string, error) {
				executions.Add(1)
				time.Sleep(10 * time.Millisecond)
				return "enabled", nil
			})
			if err != nil {
				errs <- err
				return
			}
			if status != "success" || message != "enabled" {
				errs <- fmt.Errorf("unexpected replay result: status=%q message=%q", status, message)
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if got := executions.Load(); got != 1 {
		t.Fatalf("concurrent duplicate deliveries executed side effects %d times; want exactly once", got)
	}
	entry, err := readAgentCommandJournal()
	if err != nil {
		t.Fatalf("read final command journal: %v", err)
	}
	if entry.ID != cmd.ID || entry.State != "completed" || entry.Status != "success" {
		t.Fatalf("final journal does not contain completed ACK result: %+v", entry)
	}
}


func TestExecuteAgentCommandWithJournalBlocksStaleDuplicateAfterNewerCommand(t *testing.T) {
	t.Setenv("MIHOMO_HOME", t.TempDir())
	first := agentCommand{ID: "cmd-old", Type: "update_mihomo"}
	second := agentCommand{ID: "cmd-new", Type: "update_mihomo"}
	var firstRuns, secondRuns int
	runFirst := func() (string, error) { firstRuns++; return "old-result", nil }
	runSecond := func() (string, error) { secondRuns++; return "new-result", nil }
	if _, _, err := executeAgentCommandWithJournal(first, runFirst); err != nil { t.Fatal(err) }
	if _, _, err := executeAgentCommandWithJournal(second, runSecond); err != nil { t.Fatal(err) }
	status, message, err := executeAgentCommandWithJournal(first, runFirst)
	if err != nil || status != "failed" || !strings.Contains(message, "重复投递") {
		t.Fatalf("stale duplicate must be rejected: status=%q message=%q err=%v", status, message, err)
	}
	if firstRuns != 1 || secondRuns != 1 {
		t.Fatalf("side effects repeated: old=%d new=%d", firstRuns, secondRuns)
	}
}

func TestExecuteAgentCommandWithJournalDoesNotOverwriteInterruptedCommand(t *testing.T) {
	t.Setenv("MIHOMO_HOME", t.TempDir())
	first := agentCommand{ID: "cmd-running", Type: "update_mihomo"}
	payload, err := json.Marshal(first)
	if err != nil { t.Fatal(err) }
	sum := sha256.Sum256(payload)
	if err := writeAgentCommandJournal(agentCommandJournalEntry{ID:first.ID, PayloadHash:hex.EncodeToString(sum[:]), State:"running"}); err != nil { t.Fatal(err) }
	executions := 0
	status, _, err := executeAgentCommandWithJournal(agentCommand{ID:"cmd-next", Type:"update_mihomo"}, func() (string,error) { executions++; return "bad",nil })
	if err == nil || status != "failed" || executions != 0 { t.Fatalf("new command overwrote running journal: status=%q executions=%d err=%v",status,executions,err) }
	entry, readErr := readAgentCommandJournal()
	if readErr != nil || entry.ID != first.ID || entry.State != "running" { t.Fatalf("running journal changed: entry=%+v err=%v",entry,readErr) }
}

func TestExecuteAgentCommandWithJournalRejectsHistoricalIDPayloadReuse(t *testing.T) {
	t.Setenv("MIHOMO_HOME", t.TempDir())
	first := agentCommand{ID:"cmd-history", Type:"update_mihomo"}
	second := agentCommand{ID:"cmd-later", Type:"update_mihomo"}
	if _,_,err:=executeAgentCommandWithJournal(first,func()(string,error){return "done",nil}); err!=nil { t.Fatal(err) }
	if _,_,err:=executeAgentCommandWithJournal(second,func()(string,error){return "done",nil}); err!=nil { t.Fatal(err) }
	reused := agentCommand{ID:first.ID,Type:"restart"}
	executions:=0
	status,_,err:=executeAgentCommandWithJournal(reused,func()(string,error){executions++;return "bad",nil})
	if err==nil || status!="failed" || executions!=0 { t.Fatalf("historical ID payload reuse was not rejected: status=%q executions=%d err=%v",status,executions,err) }
}


func TestReadAgentCommandJournalRejectsAmbiguousHistory(t *testing.T) {
	tests := []struct {
		name    string
		history []agentCommandJournalSeen
	}{
		{
			name: "duplicate historical command IDs",
			history: []agentCommandJournalSeen{
				{ID: "cmd-old", PayloadHash: strings.Repeat("a", 64)},
				{ID: "cmd-old", PayloadHash: strings.Repeat("b", 64)},
			},
		},
		{
			name: "current command repeated in history",
			history: []agentCommandJournalSeen{
				{ID: "cmd-current", PayloadHash: strings.Repeat("a", 64)},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("MIHOMO_HOME", t.TempDir())
			entry := agentCommandJournalEntry{
				ID: "cmd-current", PayloadHash: strings.Repeat("c", 64),
				State: "completed", Status: "success", History: tt.history,
			}
			if err := writeAgentCommandJournal(entry); err != nil {
				t.Fatal(err)
			}
			if _, err := readAgentCommandJournal(); err == nil {
				t.Fatal("ambiguous command history was accepted")
			}
		})
	}
}


func TestCommandJournalCrashHelper(t *testing.T) {
	if os.Getenv("S5M_COMMAND_JOURNAL_CRASH_CHILD") != "1" {
		return
	}
	marker := os.Getenv("S5M_COMMAND_JOURNAL_CRASH_MARKER")
	stage := os.Getenv("S5M_COMMAND_JOURNAL_CRASH_STAGE")
	cmd := agentCommand{ID: "cmd-crash-" + stage, Type: "update_mihomo"}
	_, _, err := executeAgentCommandWithJournal(cmd, func() (string, error) {
		if writeErr := os.WriteFile(marker, []byte("enabled"), 0600); writeErr != nil {
			os.Exit(24)
		}
		if stage == "after-side-effect" {
			// Crash after the desired state changed but before the completed
			// result can be durably written to the journal.
			os.Exit(23)
		}
		return "desired state applied", nil
	})
	if err != nil {
		os.Exit(24)
	}
	// Simulate losing the connection/process after the completed result is
	// durable but before the controller receives the ACK.
	os.Exit(23)
}

func TestCommandJournalRecoversAfterProcessDiesBetweenSideEffectAndCompletion(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MIHOMO_HOME", home)
	marker := filepath.Join(home, "desired-state")
	child := exec.Command(os.Args[0], "-test.run=^TestCommandJournalCrashHelper$")
	child.Env = append(os.Environ(),
		"MIHOMO_HOME="+home,
		"S5M_COMMAND_JOURNAL_CRASH_CHILD=1",
		"S5M_COMMAND_JOURNAL_CRASH_STAGE=after-side-effect",
		"S5M_COMMAND_JOURNAL_CRASH_MARKER="+marker,
	)
	err := child.Run()
	exitErr, ok := err.(*exec.ExitError)
	if !ok || exitErr.ExitCode() != 23 {
		t.Fatalf("crash helper error = %v, want exit code 23", err)
	}

	entry, err := readAgentCommandJournal()
	if err != nil {
		t.Fatalf("read journal after child crash: %v", err)
	}
	if entry.ID != "cmd-crash-after-side-effect" || entry.State != "running" {
		t.Fatalf("journal after crash = %+v, want running command record", entry)
	}
	if got, err := os.ReadFile(marker); err != nil || string(got) != "enabled" {
		t.Fatalf("side effect marker = %q, err=%v", got, err)
	}

	cmd := agentCommand{ID: "cmd-crash-after-side-effect", Type: "update_mihomo"}
	executions := 0
	applyDesiredState := func() (string, error) {
		executions++
		if err := os.WriteFile(marker, []byte("enabled"), 0600); err != nil {
			return "", err
		}
		return "desired state reconciled", nil
	}
	status, message, err := executeAgentCommandWithJournal(cmd, applyDesiredState)
	if err != nil || status != "success" || message != "desired state reconciled" {
		t.Fatalf("restart reconciliation: status=%q message=%q err=%v", status, message, err)
	}
	status, message, err = executeAgentCommandWithJournal(cmd, applyDesiredState)
	if err != nil || status != "success" || message != "desired state reconciled" {
		t.Fatalf("completed ACK replay: status=%q message=%q err=%v", status, message, err)
	}
	if executions != 1 {
		t.Fatalf("restart reconciliation executed %d times after completion; want exactly once", executions)
	}
	entry, err = readAgentCommandJournal()
	if err != nil || entry.State != "completed" || entry.Status != "success" {
		t.Fatalf("journal after reconciliation = %+v, err=%v", entry, err)
	}
}


func TestCommandJournalReplaysCompletedResultAfterProcessDiesBeforeACK(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MIHOMO_HOME", home)
	marker := filepath.Join(home, "desired-state")
	child := exec.Command(os.Args[0], "-test.run=^TestCommandJournalCrashHelper$")
	child.Env = append(os.Environ(),
		"MIHOMO_HOME="+home,
		"S5M_COMMAND_JOURNAL_CRASH_CHILD=1",
		"S5M_COMMAND_JOURNAL_CRASH_STAGE=after-completed",
		"S5M_COMMAND_JOURNAL_CRASH_MARKER="+marker,
	)
	err := child.Run()
	exitErr, ok := err.(*exec.ExitError)
	if !ok || exitErr.ExitCode() != 23 {
		t.Fatalf("crash helper error = %v, want exit code 23", err)
	}

	entry, err := readAgentCommandJournal()
	if err != nil || entry.State != "completed" || entry.Status != "success" {
		t.Fatalf("journal after lost ACK = %+v, err=%v", entry, err)
	}
	cmd := agentCommand{ID: "cmd-crash-after-completed", Type: "update_mihomo"}
	executions := 0
	status, message, err := executeAgentCommandWithJournal(cmd, func() (string, error) {
		executions++
		return "must not execute again", nil
	})
	if err != nil || status != "success" || message != "desired state applied" {
		t.Fatalf("completed result replay: status=%q message=%q err=%v", status, message, err)
	}
	if executions != 0 {
		t.Fatalf("completed command executed %d times after lost ACK; want zero", executions)
	}
}
