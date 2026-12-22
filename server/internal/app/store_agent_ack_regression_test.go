package app

import (
	"encoding/json"
	"path/filepath"
	"testing"
)

func TestAckAgentCommandRejectsOldIDWhenReplacementIsPending(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "ack-replacement.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.db.Close()

	const machineCode = "ack_node"
	const oldResult = `{"id":"cmd-old","type":"update_mihomo","status":"success"}`
	const replacement = `{"id":"cmd-new","type":"update_mihomo","version":"v1.2.3"}`
	if err := store.UpdateSettings(map[string]string{
		"agent_command_result_" + machineCode: oldResult,
		"agent_command_" + machineCode:        replacement,
	}); err != nil {
		t.Fatalf("seed command state: %v", err)
	}

	duplicate, matched, err := store.AckAgentCommand(machineCode, "cmd-old", "success", "stale retry", 100)
	if err != nil {
		t.Fatalf("AckAgentCommand: %v", err)
	}
	if duplicate || matched {
		t.Fatalf("stale ACK = duplicate %v, matched %v; want both false while replacement is pending", duplicate, matched)
	}

	settings, err := store.GetSettings()
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if settings["agent_command_"+machineCode] != replacement {
		t.Fatalf("replacement command changed: %q", settings["agent_command_"+machineCode])
	}
	if settings["agent_command_result_"+machineCode] != oldResult {
		t.Fatalf("previous result changed: %q", settings["agent_command_result_"+machineCode])
	}
}

func TestAckAgentCommandTreatsSameCompletedIDAsDuplicateOnlyWithoutPendingCommand(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "ack-duplicate.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.db.Close()

	const machineCode = "ack_node"
	const result = `{"id":"cmd-done","type":"update_mihomo","status":"success"}`
	if err := store.UpdateSettings(map[string]string{
		"agent_token": "global-token",
		"agent_machine_" + machineCode: "dedicated-token",
		"agent_command_result_" + machineCode: result,
	}); err != nil {
		t.Fatalf("seed command result: %v", err)
	}

	duplicate, matched, err := store.AckAgentCommand(machineCode, "cmd-done", "success", "retry", 200)
	if err != nil {
		t.Fatalf("AckAgentCommand duplicate retry: %v", err)
	}
	if !duplicate || !matched {
		t.Fatalf("duplicate retry = duplicate %v, matched %v; want both true", duplicate, matched)
	}

	settings, err := store.GetSettings()
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if settings["agent_command_result_"+machineCode] != result {
		t.Fatalf("duplicate retry should not rewrite original result: %q", settings["agent_command_result_"+machineCode])
	}
}

func TestAckAgentCommandDoesNotAcceptDuplicateWhenPendingRecordIsMalformed(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "ack-malformed-pending.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.db.Close()

	const machineCode = "ack_node"
	const malformed = `{"id":`
	const oldResult = `{"id":"cmd-done","status":"success"}`
	if err := store.UpdateSettings(map[string]string{
		"agent_command_" + machineCode:        malformed,
		"agent_command_result_" + machineCode: oldResult,
	}); err != nil {
		t.Fatalf("seed command state: %v", err)
	}

	duplicate, matched, err := store.AckAgentCommand(machineCode, "cmd-done", "success", "retry", 300)
	if err != nil {
		t.Fatalf("AckAgentCommand: %v", err)
	}
	if duplicate || matched {
		t.Fatalf("ACK with malformed pending record = duplicate %v, matched %v; want both false", duplicate, matched)
	}
}


func TestPendingAgentCommandSurvivesStoreRestartAndACKCommitsResultOnly(t *testing.T) {
	tests := []struct {
		name       string
		status     string
		wantState  string
		wantResult string
	}{
		{name: "successful desired state", status: "success", wantState: "true", wantResult: "success"},
		{name: "failed desired state", status: "failed", wantState: "false", wantResult: "failed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "restart-command.db")
			store, err := OpenStore(path)
			if err != nil {
				t.Fatalf("OpenStore before restart: %v", err)
			}
			const machineCode = "restart_node"
			const commandID = "cmd-restart-agent"
			pending := `{"id":"cmd-restart-agent","type":"update_mihomo","version":"v1.2.3"}`
			if err := store.UpdateSettings(map[string]string{
				"agent_token": "global-token",
				"agent_machine_" + machineCode: "dedicated-token",
				"agent_command_" + machineCode: pending,
			}); err != nil {
				t.Fatalf("persist pending command: %v", err)
			}
			if err := store.db.Close(); err != nil {
				t.Fatalf("close store to simulate master restart: %v", err)
			}

			restarted, err := OpenStore(path)
			if err != nil {
				t.Fatalf("OpenStore after restart: %v", err)
			}
			defer restarted.db.Close()

			duplicate, matched, err := restarted.AckAgentCommandWithConfig(machineCode, commandID, tt.status, "result after restart", "", 1234)
			if err != nil {
				t.Fatalf("ACK after restart: %v", err)
			}
			if duplicate || !matched {
				t.Fatalf("ACK after restart = duplicate %v, matched %v; want false, true", duplicate, matched)
			}

			settings, err := restarted.GetSettings()
			if err != nil {
				t.Fatalf("read settings after restart ACK: %v", err)
			}
			if _, exists := settings["agent_command_"+machineCode]; exists {
				t.Fatal("pending command remained after successful ACK transaction")
			}
			var result map[string]any
			if err := json.Unmarshal([]byte(settings["agent_command_result_"+machineCode]), &result); err != nil {
				t.Fatalf("decode persisted ACK result: %v", err)
			}
			if result["id"] != commandID || result["status"] != tt.wantResult {
				t.Fatalf("persisted ACK result = %#v", result)
			}
		})
	}
}


// Inject a persistence error and verify the pending command and result remain atomic.
func TestAckAgentCommandRollsBackAllWritesWhenResultPersistenceFails(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "ack-atomic-failure.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.db.Close()

	const machineCode = "ack_atomic_failure"
	const commandID = "cmd-atomic-failure"
	const pending = `{"id":"cmd-atomic-failure","type":"update_mihomo","version":"v1.2.3"}`
	if err := store.UpdateSettings(map[string]string{
		"agent_token": "global-token",
		"agent_machine_" + machineCode: "dedicated-token",
		"agent_command_" + machineCode: pending,
	}); err != nil {
		t.Fatalf("seed command state: %v", err)
	}

	_, err = store.db.Exec(`CREATE OR REPLACE FUNCTION test_fail_agent_ack_result() RETURNS trigger
		LANGUAGE plpgsql AS $$
		BEGIN
			IF NEW.key = 'agent_command_result_ack_atomic_failure' THEN
				RAISE EXCEPTION 'injected ACK result persistence failure';
			END IF;
			RETURN NEW;
		END;
		$$`)
	if err != nil {
		t.Fatalf("create failure-injection function: %v", err)
	}
	// Register cleanup immediately so a trigger-creation failure cannot leak
	// the function. Drop the dependent trigger before dropping its function.
	defer func() {
		if _, cleanupErr := store.db.Exec("DROP TRIGGER IF EXISTS test_fail_agent_ack_result_trigger ON settings"); cleanupErr != nil {
			t.Errorf("drop failure-injection trigger: %v", cleanupErr)
		}
		if _, cleanupErr := store.db.Exec("DROP FUNCTION IF EXISTS test_fail_agent_ack_result()"); cleanupErr != nil {
			t.Errorf("drop failure-injection function: %v", cleanupErr)
		}
	}()
	_, err = store.db.Exec(`CREATE TRIGGER test_fail_agent_ack_result_trigger
		BEFORE INSERT OR UPDATE ON settings
		FOR EACH ROW EXECUTE FUNCTION test_fail_agent_ack_result()`)
	if err != nil {
		t.Fatalf("create failure-injection trigger: %v", err)
	}

	duplicate, matched, err := store.AckAgentCommandWithConfig(
		machineCode, commandID, "success", "injected failure", "", 456,
	)
	if err == nil {
		t.Fatal("ACK unexpectedly succeeded despite injected result persistence failure")
	}
	if duplicate || matched {
		t.Fatalf("failed ACK = duplicate %v, matched %v; want both false", duplicate, matched)
	}

	settings, err := store.GetSettings()
	if err != nil {
		t.Fatalf("read settings after injected failure: %v", err)
	}
	if got := settings["agent_command_"+machineCode]; got != pending {
		t.Fatalf("pending command changed after rollback: got %q, want %q", got, pending)
	}
	if _, exists := settings["agent_command_result_"+machineCode]; exists {
		t.Fatal("ACK result was persisted despite transaction failure")
	}
}

func TestLegacySmartDNSCommandACKDoesNotMutateRetiredSettings(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "ack-retired-smartdns.db"))
	if err != nil { t.Fatalf("OpenStore: %v", err) }
	defer store.db.Close()

	const machineCode = "retired_smartdns_node"
	const commandID = "legacy-smartdns-command"
	const pending = `{"id":"legacy-smartdns-command","type":"set_smartdns_enabled","enabled":true}`
	const oldConfig = "bind 127.0.0.1:6053\\n"
	if err := store.UpdateSettings(map[string]string{
		"agent_token": "global-token",
		"agent_machine_" + machineCode: "dedicated-token",
		"agent_command_" + machineCode: pending,
		"smartdns_enabled_" + machineCode: "false",
		"smartdns_config_" + machineCode: oldConfig,
	}); err != nil { t.Fatalf("seed legacy command: %v", err) }

	duplicate, matched, err := store.AckAgentCommandWithConfig(machineCode, commandID, "success", "legacy ACK", "new resolver config", 1234)
	if err != nil { t.Fatalf("ACK legacy command: %v", err) }
	if duplicate || !matched { t.Fatalf("ACK result duplicate=%v matched=%v; want false,true", duplicate, matched) }

	settings, err := store.GetSettings()
	if err != nil { t.Fatalf("GetSettings: %v", err) }
	if settings["smartdns_enabled_"+machineCode] != "false" {
		t.Fatalf("retired desired state changed: %q", settings["smartdns_enabled_"+machineCode])
	}
	if settings["smartdns_config_"+machineCode] != oldConfig {
		t.Fatalf("retired resolver config changed: %q", settings["smartdns_config_"+machineCode])
	}
	if _, ok := settings["agent_command_"+machineCode]; ok { t.Fatal("legacy command remained pending after ACK") }
}
