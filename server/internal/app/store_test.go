package app

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"strings"
	"testing"
)

func TestSaveNodeConfigIfEmptyPreservesExistingYAML(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "node-config-test.db")
	store, err := OpenStore(dbPath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.db.Close()

	_, err = store.db.Exec(`CREATE TABLE IF NOT EXISTS node_configs(
                machine_code TEXT PRIMARY KEY,
                yaml_text TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
        )`)
	if err != nil {
		t.Fatalf("创建测试表: %v", err)
	}

	original := "proxies:\n  - name: custom-node\n    type: socks5\n"
	generated := "proxies:\n  - name: generated-node\n    type: socks5\n"

	if err := store.SaveNodeConfigIfEmpty("machine-test", original); err != nil {
		t.Fatalf("首次初始化: %v", err)
	}

	if err := store.SaveNodeConfigIfEmpty("machine-test", generated); err != nil {
		t.Fatalf("重复初始化: %v", err)
	}

	got, err := store.GetNodeConfig("machine-test")
	if err != nil {
		t.Fatalf("读取配置: %v", err)
	}
	if got == nil || got.YAML != original {
		t.Fatalf("已有配置被覆盖：期望原始 YAML，实际 %#v", got)
	}

	if err := store.SaveNodeConfig("machine-empty", ""); err != nil {
		t.Fatalf("建立空配置: %v", err)
	}
	if err := store.SaveNodeConfigIfEmpty("machine-empty", generated); err != nil {
		t.Fatalf("初始化空配置: %v", err)
	}

	got, err = store.GetNodeConfig("machine-empty")
	if err != nil {
		t.Fatalf("读取初始化配置: %v", err)
	}
	if got == nil || got.YAML != generated {
		t.Fatalf("空配置未被初始化：实际 %#v", got)
	}
}

func TestSaveNodeConfigsRollsBackWholeBatchOnFailure(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "atomic-node-config-test.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.db.Close()

	if err := store.SaveNodeConfigs(map[string]string{
		"node-a": "proxies: [old-a]",
		"node-b": "proxies: [old-b]",
	}); err != nil {
		t.Fatalf("seed node configs: %v", err)
	}
	if _, err := store.db.Exec(`ALTER TABLE node_configs ADD CONSTRAINT test_reject_node_b CHECK (machine_code <> 'node-b' OR yaml_text NOT LIKE 'proxies: [new-b]%')`); err != nil {
		t.Fatalf("create failure trigger: %v", err)
	}

	err = store.SaveNodeConfigs(map[string]string{
		"node-a": "proxies: [new-a]",
		"node-b": "proxies: [new-b]",
	})
	if err == nil {
		t.Fatal("SaveNodeConfigs() expected simulated write failure")
	}

	for machineCode, want := range map[string]string{
		"node-a": "proxies: [old-a]",
		"node-b": "proxies: [old-b]",
	} {
		got, err := store.GetNodeConfig(machineCode)
		if err != nil {
			t.Fatalf("GetNodeConfig(%q): %v", machineCode, err)
		}
		if got == nil || got.YAML != want {
			t.Errorf("node %q YAML = %#v, want %q; batch should roll back completely", machineCode, got, want)
		}
	}
}

func TestSaveNodeConfigsRejectsBlankMachineCode(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "blank-machine-config-test.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.db.Close()

	if err := store.SaveNodeConfigs(map[string]string{"  ": "proxies: []"}); err == nil {
		t.Fatal("SaveNodeConfigs() should reject a blank machine code")
	}
}

func TestDeleteAgentBindingRemovesLiveTemplateBindingAndAgentSettings(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "delete-agent-binding.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.db.Close()

	if err := store.UpdateSettings(map[string]string{
		"agent_machine_node-a":        "dedicated-token",
		"agent_lastseen_node-a":       "123",
		"agent_config_requested_at_node-a": "456",
		"agent_status_node-a":         "online",
		"agent_secret_node-a":         "secret",
		"agent_mihomo_secret_node-a":  "mihomo-secret",
		"agent_command_node-a":        `{"id":"cmd"}`,
		"agent_command_result_node-a": `{"id":"cmd","status":"ok"}`,
		"smartdns_config_node-a": "bind 127.0.0.1:6053",
		"smartdns_enabled_node-a": "false",
		"agent_machine_node-b":        "keep-token",
	}); err != nil {
		t.Fatalf("seed Agent settings: %v", err)
	}
	if _, err := store.db.Exec(`INSERT INTO node_template_bindings(machine_code,template_version,updated_at) VALUES('node-a',3,CURRENT_TIMESTAMP),('node-b',3,CURRENT_TIMESTAMP)`); err != nil {
		t.Fatalf("seed template bindings: %v", err)
	}

	if err := store.DeleteAgentBinding("node-a"); err != nil {
		t.Fatalf("DeleteAgentBinding: %v", err)
	}

	for _, key := range []string{"agent_machine_node-a", "agent_lastseen_node-a", "agent_config_requested_at_node-a", "agent_status_node-a", "agent_secret_node-a", "agent_mihomo_secret_node-a", "agent_command_node-a", "agent_command_result_node-a", "smartdns_config_node-a", "smartdns_enabled_node-a"} {
		value, err := store.GetSetting(key)
		if err == nil && value != "" {
			t.Errorf("setting %q = %q, want deleted or empty after deletion", key, value)
		} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("GetSetting(%q): %v", key, err)
		}
	}
	if value, err := store.GetSetting("agent_machine_node-b"); err != nil || value != "keep-token" {
		t.Errorf("other Agent credential = %q, err=%v; want preserved", value, err)
	}
	var count int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM node_template_bindings WHERE machine_code='node-a'`).Scan(&count); err != nil {
		t.Fatalf("count deleted Agent bindings: %v", err)
	}
	if count != 0 {
		t.Fatalf("deleted Agent still has %d live template bindings", count)
	}
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM node_template_bindings WHERE machine_code='node-b'`).Scan(&count); err != nil {
		t.Fatalf("count other Agent bindings: %v", err)
	}
	if count != 1 {
		t.Fatalf("other Agent binding count = %d, want 1", count)
	}
}

func TestCreateSettingIfAbsentDoesNotOverwritePendingCommand(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "atomic-setting-test.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.db.Close()

	created, err := store.CreateSettingIfAbsent("agent_command_node-a", `{"id":"first","type":"update_mihomo"}`)
	if err != nil || !created {
		t.Fatalf("first CreateSettingIfAbsent() = %v, %v; want true, nil", created, err)
	}
	created, err = store.CreateSettingIfAbsent("agent_command_node-a", `{"id":"second","type":"update_mihomo"}`)
	if err != nil {
		t.Fatalf("second CreateSettingIfAbsent() error = %v", err)
	}
	if created {
		t.Fatal("second CreateSettingIfAbsent() overwrote an existing pending command")
	}
	value, err := store.GetSetting("agent_command_node-a")
	if err != nil {
		t.Fatalf("GetSetting(): %v", err)
	}
	if value != `{"id":"first","type":"update_mihomo"}` {
		t.Fatalf("pending command = %q, want the original command", value)
	}
}

func TestGetSettingsReturnsAllStoredValues(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "get-settings-test.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.db.Close()

	want := map[string]string{
		"agent_token": "token-value",
		"mihomo_api":  "http://127.0.0.1:9090",
	}
	if err := store.UpdateSettings(want); err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}
	got, err := store.GetSettings()
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	for key, value := range want {
		if got[key] != value {
			t.Errorf("GetSettings()[%q] = %q, want %q", key, got[key], value)
		}
	}
}

func TestFreshStoreDoesNotCreateLegacyAgentTasksTable(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "fresh-store.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.db.Close()

	var count int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = 'agent_tasks'`).Scan(&count); err != nil {
		t.Fatalf("check legacy table: %v", err)
	}
	if count != 0 {
		t.Fatal("fresh database unexpectedly created retired agent_tasks table")
	}
}

func TestSaveNodeConfigIfUnchangedRejectsStaleSnapshot(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "node-config-cas.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.db.Close()

	const machine = "node-cas"
	original := "secret: old\ntun:\n  enable: false\ndns:\n  enable: false\n"
	manual := "secret: new\ntun:\n  enable: true\ndns:\n  enable: false\n"
	staleNormalized := "secret: old\nmixed-port: 7890\ntun:\n  enable: false\ndns:\n  enable: false\n"

	if err := store.SaveNodeConfig(machine, original); err != nil {
		t.Fatalf("initial save: %v", err)
	}
	if ok, err := store.SaveNodeConfigIfUnchanged(machine, original, manual); err != nil || !ok {
		t.Fatalf("manual update = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := store.SaveNodeConfigIfUnchanged(machine, original, staleNormalized); err != nil || ok {
		t.Fatalf("stale update = (%v, %v), want (false, nil)", ok, err)
	}
	got, err := store.GetNodeConfig(machine)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	if got == nil || got.YAML != manual {
		t.Fatalf("stale normalization overwrote newer config: %#v", got)
	}
}

func TestSaveNodeConfigIfUnchangedCanInitializeMissingNode(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "node-config-cas-init.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.db.Close()

	want := "secret: init\ntun:\n  enable: false\ndns:\n  enable: false\n"
	if ok, err := store.SaveNodeConfigIfUnchanged("node-new", "", want); err != nil || !ok {
		t.Fatalf("initialize = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := store.SaveNodeConfigIfUnchanged("node-new", "", "secret: stale\n"); err != nil || ok {
		t.Fatalf("duplicate initialization = (%v, %v), want (false, nil)", ok, err)
	}
	got, err := store.GetNodeConfig("node-new")
	if err != nil || got == nil || got.YAML != want {
		t.Fatalf("initialized config = %#v, err=%v", got, err)
	}
}

func TestSaveNodeConfigsIfUnchangedRejectsConcurrentManualEditAndRollsBackBatch(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "node-config-batch-cas.db"))
	if err != nil { t.Fatalf("OpenStore: %v", err) }
	defer store.db.Close()

	originalA := "secret: old-a\n"
	originalB := "secret: old-b\n"
	manualB := "secret: manual-b\n"
	if err := store.SaveNodeConfigs(map[string]string{"node-a": originalA, "node-b": originalB}); err != nil {
		t.Fatalf("seed configs: %v", err)
	}
	// Simulate a manual save after sync read its snapshots but before batch commit.
	if err := store.SaveNodeConfig("node-b", manualB); err != nil { t.Fatalf("manual save: %v", err) }

	err = store.SaveNodeConfigsIfUnchanged(
		map[string]string{"node-a": originalA, "node-b": originalB},
		map[string]string{"node-a": "secret: generated-a\n", "node-b": "secret: generated-b\n"},
	)
	if err == nil || !strings.Contains(err.Error(), "同步期间已被修改") {
		t.Fatalf("stale batch error = %v, want concurrent-edit conflict", err)
	}
	for code, want := range map[string]string{"node-a": originalA, "node-b": manualB} {
		got, err := store.GetNodeConfig(code)
		if err != nil { t.Fatalf("GetNodeConfig(%s): %v", code, err) }
		if got == nil || got.YAML != want {
			t.Errorf("%s YAML = %#v, want unchanged %q", code, got, want)
		}
	}
}

func TestSaveNodeConfigsIfUnchangedInitializesMissingRowsAndRejectsRacingInsert(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "node-config-batch-cas-init.db"))
	if err != nil { t.Fatalf("OpenStore: %v", err) }
	defer store.db.Close()

	if err := store.SaveNodeConfig("node-a", "secret: manual\n"); err != nil { t.Fatalf("racing insert: %v", err) }
	err = store.SaveNodeConfigsIfUnchanged(
		map[string]string{"node-a": "", "node-b": ""},
		map[string]string{"node-a": "secret: stale\n", "node-b": "secret: generated\n"},
	)
	if err == nil { t.Fatal("batch should reject row inserted after empty snapshot") }
	for code, want := range map[string]string{"node-a": "secret: manual\n"} {
		got, err := store.GetNodeConfig(code)
		if err != nil { t.Fatalf("GetNodeConfig(%s): %v", code, err) }
		if got == nil || got.YAML != want { t.Errorf("%s was overwritten: %#v", code, got) }
	}
	if got, err := store.GetNodeConfig("node-b"); err != nil || got != nil {
		t.Errorf("batch should roll back newly initialized node-b; got=%#v err=%v", got, err)
	}
}


func TestInitializeSettingsRepairsBlankAgentTokenWithoutOverwritingExistingToken(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "agent-token-migration.db"))
	if err != nil { t.Fatalf("OpenStore: %v", err) }
	defer store.db.Close()

	if _, err := store.db.Exec(`UPDATE settings SET value='' WHERE key='agent_token'`); err != nil {
		t.Fatalf("blank agent token: %v", err)
	}
	if err := store.initializeSettings(); err != nil { t.Fatalf("initialize blank agent token: %v", err) }
	repaired, err := store.GetSetting("agent_token")
	if err != nil { t.Fatalf("read repaired token: %v", err) }
	if strings.TrimSpace(repaired) == "" { t.Fatal("migration left Agent registration token blank") }

	const operatorToken = "operator-managed-token"
	if _, err := store.db.Exec(`UPDATE settings SET value=? WHERE key='agent_token'`, operatorToken); err != nil {
		t.Fatalf("set operator token: %v", err)
	}
	if err := store.initializeSettings(); err != nil { t.Fatalf("initialize existing operator token: %v", err) }
	got, err := store.GetSetting("agent_token")
	if err != nil { t.Fatalf("read operator token: %v", err) }
	if got != operatorToken { t.Fatalf("migration overwrote operator token: got %q", got) }
}

func TestProxyReadsRejectCorruptExtensionJSON(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "corrupt-proxy-extra.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.db.Close()

	var id int64
	err = store.db.QueryRow(`INSERT INTO proxies(name,mode,type,server,port,config_json,enabled) VALUES('broken','rule','socks5','127.0.0.1',1080,'[]'::jsonb,TRUE) RETURNING id`).Scan(&id)
	if err != nil {
		t.Fatalf("read proxy fixture ID: %v", err)
	}
	if _, err := store.ListProxies(); err == nil || !strings.Contains(err.Error(), "扩展配置") {
		t.Fatalf("ListProxies error = %v, want extension JSON error", err)
	}
	if _, err := store.GetProxy(id); err == nil || !strings.Contains(err.Error(), "扩展配置") {
		t.Fatalf("GetProxy error = %v, want extension JSON error", err)
	}
}

func TestCreateProxyRejectsUnserializableExtensionConfig(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "proxy-json-marshal.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.db.Close()

	proxy := &Proxy{
		Name: "invalid-extra",
		Type: "socks5",
		Server: "127.0.0.1",
		Port: 1080,
		Enabled: true,
		Extra: map[string]any{"unsupported": make(chan int)},
	}
	if err := store.CreateProxy(proxy); err == nil || !strings.Contains(err.Error(), "序列化") {
		t.Fatalf("CreateProxy error = %v, want serialization error", err)
	}
	var count int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM proxies WHERE name='invalid-extra'`).Scan(&count); err != nil {
		t.Fatalf("count proxy rows: %v", err)
	}
	if count != 0 {
		t.Fatalf("invalid proxy rows = %d, want 0", count)
	}
}


func TestStoreMutationsReturnNoRowsForMissingRecords(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "missing-row-mutations.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.db.Close()

	if err := store.DeleteInstance(999); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("DeleteInstance(missing) = %v, want sql.ErrNoRows", err)
	}
	if err := store.UpdatePassword(999, "old-hash", "new-hash"); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("UpdatePassword(missing) = %v, want sql.ErrNoRows", err)
	}
	if err := store.CreateInstance(&Instance{Name: "existing", MachineCode: "node-a", APIURL: "http://127.0.0.1"}); err != nil {
		t.Fatalf("CreateInstance: %v", err)
	}
	if err := store.DeleteInstance(1); err != nil {
		t.Errorf("DeleteInstance(existing) = %v, want nil", err)
	}

}

func TestGlobalConfigVersionSchemaRemoved(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "global-config-schema.db"))
	if err != nil { t.Fatalf("OpenStore: %v", err) }
	defer store.db.Close()
	for _, relation := range []string{"config_versions", "config_versions_version_seq"} {
		var found sql.NullString
		if err := store.db.QueryRow("SELECT to_regclass($1)::text", "public."+relation).Scan(&found); err != nil {
			t.Fatalf("inspect removed relation %s: %v", relation, err)
		}
		if found.Valid { t.Errorf("obsolete global config relation %s still exists", relation) }
	}
}

func TestDeleteAgentBindingRejectsMissingCredential(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "missing-agent-binding.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.db.Close()

	if err := store.DeleteAgentBinding("unknown-node"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("DeleteAgentBinding(missing) = %v, want sql.ErrNoRows", err)
	}
	if _, err := store.db.Exec(`INSERT INTO settings(key,value) VALUES(?,?)`, "agent_status_unknown-node", "{}"); err != nil {
		t.Fatalf("seed orphan status: %v", err)
	}
	if err := store.DeleteAgentBinding("unknown-node"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("DeleteAgentBinding(orphan status only) = %v, want sql.ErrNoRows", err)
	}
	var status string
	if err := store.db.QueryRow(`SELECT value FROM settings WHERE key=?`, "agent_status_unknown-node").Scan(&status); err != nil {
		t.Fatalf("missing-binding cleanup should roll back: %v", err)
	}
	if status != "{}" {
		t.Fatalf("orphan status = %q, want unchanged because transaction rolled back", status)
	}

	if _, err := store.db.Exec(`INSERT INTO settings(key,value) VALUES(?,?)`, "agent_machine_known-node", "node-token"); err != nil {
		t.Fatalf("seed credential: %v", err)
	}
	if _, err := store.db.Exec(`INSERT INTO settings(key,value) VALUES(?,?)`, "agent_status_known-node", "{}"); err != nil {
		t.Fatalf("seed status: %v", err)
	}
	if err := store.DeleteAgentBinding("known-node"); err != nil {
		t.Fatalf("DeleteAgentBinding(existing) = %v, want nil", err)
	}
	if _, err := store.GetSetting("agent_machine_known-node"); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("credential after revoke error = %v, want sql.ErrNoRows", err)
	}
	if _, err := store.GetSetting("agent_status_known-node"); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("status after revoke error = %v, want sql.ErrNoRows", err)
	}
}


func TestQueueAuthorizedAgentCommandSerializesConcurrentSameNodeCommands(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "same-node-command-race.db"))
	if err != nil { t.Fatalf("OpenStore: %v", err) }
	defer store.db.Close()
	if err := store.UpdateSettings(map[string]string{
		"agent_token": "global-token",
		"agent_machine_node-race": "dedicated-token",
	}); err != nil { t.Fatalf("seed Agent binding: %v", err) }

	const contenders = 64
	start := make(chan struct{})
	var wg sync.WaitGroup
	var accepted atomic.Int32
	var rejected atomic.Int32
	errs := make(chan error, contenders)
	for i := 0; i < contenders; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			command := fmt.Sprintf(`{"id":"same-node-%d","type":"restart"}`, i)
			err := store.QueueAuthorizedAgentCommand("node-race", command)
			switch {
			case err == nil:
				accepted.Add(1)
			case errors.Is(err, ErrAgentCommandPending):
				rejected.Add(1)
			default:
				errs <- fmt.Errorf("queue contender %d: %w", i, err)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs { t.Error(err) }
	if accepted.Load() != 1 || rejected.Load() != contenders-1 {
		t.Fatalf("same-node queue accepted=%d rejected=%d; want 1 and %d", accepted.Load(), rejected.Load(), contenders-1)
	}
	settings, err := store.GetSettings()
	if err != nil { t.Fatal(err) }
	if strings.TrimSpace(settings["agent_command_node-race"]) == "" {
		t.Fatal("the single accepted command was not persisted")
	}
}

func TestQueueAuthorizedAgentCommandScalesAcross500Nodes(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "500-node-command-queue.db"))
	if err != nil { t.Fatalf("OpenStore: %v", err) }
	defer store.db.Close()
	seed := map[string]string{"agent_token": "global-token"}
	const nodes = 500
	for i := 0; i < nodes; i++ {
		seed[fmt.Sprintf("agent_machine_node-%03d", i)] = fmt.Sprintf("dedicated-token-%03d", i)
	}
	if err := store.UpdateSettings(seed); err != nil { t.Fatalf("seed 500 Agent bindings: %v", err) }

	var wg sync.WaitGroup
	var accepted atomic.Int32
	errs := make(chan error, nodes)
	for i := 0; i < nodes; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			code := fmt.Sprintf("node-%03d", i)
			command := fmt.Sprintf(`{"id":"cmd-%03d","type":"restart"}`, i)
			if err := store.QueueAuthorizedAgentCommand(code, command); err != nil {
				errs <- fmt.Errorf("queue %s: %w", code, err)
				return
			}
			accepted.Add(1)
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs { t.Error(err) }
	if accepted.Load() != nodes {
		t.Fatalf("queued commands for %d nodes; want %d", accepted.Load(), nodes)
	}
	settings, err := store.GetSettings()
	if err != nil { t.Fatal(err) }
	for i := 0; i < nodes; i++ {
		code := fmt.Sprintf("node-%03d", i)
		if got := settings["agent_command_"+code]; got == "" {
			t.Errorf("node %s has no persisted pending command", code)
		}
	}
}

func TestQueueAuthorizedAgentCommandCannotSurviveConcurrentBindingRevocation(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "revoke-command-race.db"))
	if err != nil { t.Fatalf("OpenStore: %v", err) }
	defer store.db.Close()
	if err := store.UpdateSettings(map[string]string{
		"agent_token": "global-token",
		"agent_machine_node-revoke-race": "dedicated-token",
	}); err != nil { t.Fatalf("seed Agent binding: %v", err) }

	start := make(chan struct{})
	var wg sync.WaitGroup
	var queueErr, revokeErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		queueErr = store.QueueAuthorizedAgentCommand("node-revoke-race", `{"id":"race-command","type":"restart"}`)
	}()
	go func() {
		defer wg.Done()
		<-start
		revokeErr = store.DeleteAgentBinding("node-revoke-race")
	}()
	close(start)
	wg.Wait()
	if revokeErr != nil { t.Fatalf("revoke Agent binding: %v", revokeErr) }
	if queueErr != nil && !strings.Contains(queueErr.Error(), "no longer authorized") {
		t.Fatalf("unexpected queue error during revoke: %v", queueErr)
	}
	settings, err := store.GetSettings()
	if err != nil { t.Fatal(err) }
	if settings["agent_machine_node-revoke-race"] != "" {
		t.Fatal("Agent credential survived revocation")
	}
	if settings["agent_command_node-revoke-race"] != "" {
		t.Fatal("pending command survived concurrent Agent revocation")
	}
}

func TestPostgresMigrationRunnerIsIdempotent(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "migration.schema"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.db.Close()

	if err := store.migrate(); err != nil {
		t.Fatalf("second migration pass: %v", err)
	}
	var applied int
	if err := store.db.QueryRow("SELECT COUNT(*) FROM schema_migrations").Scan(&applied); err != nil {
		t.Fatalf("count applied migrations: %v", err)
	}
	if applied != 6 {
		t.Fatalf("applied migration count=%d, want 6", applied)
	}
}

func TestLegacyGlobalProxyMigrationPreservesRowsAndStagesUnbound(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "legacy-global-proxy-migration"))
	if err != nil { t.Fatalf("OpenStore: %v", err) }
	defer store.db.Close()

	var id int64
	err = store.db.QueryRow(`INSERT INTO proxies(name,mode,type,server,port,source_cidr,machine_code,config_json,enabled)
		VALUES('legacy-global-proxy','rule','socks5','192.0.2.80',1080,'192.168.80.0/24','__GLOBAL__','{"uuid":"keep-this-uuid","tls":true}'::jsonb,TRUE) RETURNING id`).Scan(&id)
	if err != nil { t.Fatalf("seed legacy proxy: %v",err) }
	if _, err := store.db.Exec(`INSERT INTO machine_proxy_settings(machine_code,routing_mode,updated_at)
		VALUES('__GLOBAL__','global',NOW()),('node-keep','rule',NOW())`); err != nil {
		t.Fatalf("seed legacy and valid machine proxy settings: %v", err)
	}
	if _, err := store.db.Exec("DELETE FROM schema_migrations WHERE version IN (5,6)"); err != nil {
		t.Fatalf("mark ownership migration pending: %v",err)
	}
	if err := store.migrate(); err != nil { t.Fatalf("apply ownership migration: %v",err) }
	if err := store.migrate(); err != nil { t.Fatalf("repeat migration pass: %v",err) }

	var gotID int64
	var name, mode, typ, server, cidr, machineCode, uuid string
	var port int
	var enabled bool
	err = store.db.QueryRow(`SELECT id,name,mode,type,server,port,source_cidr,machine_code,config_json->>'uuid',enabled
		FROM proxies WHERE id=?`,id).Scan(&gotID,&name,&mode,&typ,&server,&port,&cidr,&machineCode,&uuid,&enabled)
	if err != nil { t.Fatalf("read migrated proxy: %v",err) }
	if gotID!=id || name!="legacy-global-proxy" || mode!="rule" || typ!="socks5" ||
		server!="192.0.2.80" || port!=1080 || cidr!="192.168.80.0/24" ||
		machineCode!="" || uuid!="keep-this-uuid" || !enabled {
		t.Fatalf("migration did not preserve proxy fields or stage ownership: id=%d name=%q mode=%q type=%q server=%q port=%d cidr=%q machine_code=%q uuid=%q enabled=%v",
			gotID,name,mode,typ,server,port,cidr,machineCode,uuid,enabled)
	}
	var legacyCount int
	if err := store.db.QueryRow("SELECT COUNT(*) FROM proxies WHERE machine_code='__GLOBAL__'").Scan(&legacyCount); err != nil {
		t.Fatal(err)
	}
	if legacyCount!=0 { t.Fatalf("legacy global proxy rows remaining=%d",legacyCount) }
	var rowCount int
	if err := store.db.QueryRow("SELECT COUNT(*) FROM proxies WHERE name='legacy-global-proxy'").Scan(&rowCount); err != nil { t.Fatal(err) }
	if rowCount!=1 { t.Fatalf("migration duplicated proxy row: count=%d",rowCount) }
	var globalSettings, validSettings int
	if err := store.db.QueryRow("SELECT COUNT(*) FROM machine_proxy_settings WHERE machine_code='__GLOBAL__'").Scan(&globalSettings); err != nil {
		t.Fatalf("count retired global machine settings: %v", err)
	}
	if err := store.db.QueryRow("SELECT COUNT(*) FROM machine_proxy_settings WHERE machine_code='node-keep' AND routing_mode='rule'").Scan(&validSettings); err != nil {
		t.Fatalf("count preserved device settings: %v", err)
	}
	if globalSettings != 0 || validSettings != 1 {
		t.Fatalf("machine proxy settings after migration: global=%d valid=%d; want 0 and 1", globalSettings, validSettings)
	}
}

func TestOpenStoreRejectsFilesystemDatabasePath(t *testing.T) {
	t.Setenv("S5M_TEST_DATABASE_URL", "")
	_, err := OpenStore(filepath.Join(t.TempDir(), "legacy-path"))
	if err == nil {
		t.Fatal("OpenStore accepted a filesystem database path; PostgreSQL URL is required")
	}
	if !strings.Contains(err.Error(), "PostgreSQL URL") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestOpenStoreUsesIndependentPostgresTestDatabases(t *testing.T) {
	firstPath := filepath.Join(t.TempDir(), "first-fixture")
	secondPath := filepath.Join(t.TempDir(), "second-fixture")
	first, err := OpenStore(firstPath)
	if err != nil { t.Fatalf("open first test store: %v", err) }
	defer first.db.Close()
	second, err := OpenStore(secondPath)
	if err != nil { t.Fatalf("open second test store: %v", err) }
	defer second.db.Close()

	var firstName, secondName string
	if err := first.db.QueryRow("SELECT current_database()").Scan(&firstName); err != nil { t.Fatal(err) }
	if err := second.db.QueryRow("SELECT current_database()").Scan(&secondName); err != nil { t.Fatal(err) }
	if firstName == secondName {
		t.Fatalf("test fixtures share PostgreSQL database %q; want isolation", firstName)
	}
}


func TestValidateProductIdentityRejectsForeignDatabase(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "product-identity-test"))
	if err != nil { t.Fatalf("OpenStore: %v", err) }
	defer store.db.Close()

	if _, err := store.db.Exec("ALTER TABLE s5m_product_identity DROP CONSTRAINT s5m_product_identity_product_id_check"); err != nil {
		t.Fatalf("drop identity check for negative test: %v", err)
	}
	if _, err := store.db.Exec("UPDATE s5m_product_identity SET product_id=? WHERE singleton=TRUE", "foreign-s5m-product"); err != nil {
		t.Fatalf("write foreign identity fixture: %v", err)
	}
	if err := store.validateProductIdentity(); err == nil {
		t.Fatal("validateProductIdentity accepted a foreign product database")
	}
}

func TestMigrateRejectsChangedAppliedMigrationChecksum(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "migration-checksum-test"))
	if err != nil { t.Fatalf("OpenStore: %v", err) }
	defer store.db.Close()

	if _, err := store.db.Exec("UPDATE schema_migrations SET checksum=? WHERE version=1", "tampered"); err != nil {
		t.Fatalf("tamper migration checksum fixture: %v", err)
	}
	if err := store.migrate(); err == nil || !strings.Contains(err.Error(), "内容校验失败") {
		t.Fatalf("migrate() error = %v, want migration checksum mismatch", err)
	}
}
