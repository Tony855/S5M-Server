package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"s5m-server/migrations"
)

const databaseProductIdentity = "s5m_agent_smartdns"

var ErrAgentCommandPending = errors.New("pending command already exists")

type Store struct{ db *postgresDB }


type User struct {
	ID           int64  `json:"id"`
	Username     string `json:"username"`
	PasswordHash string `json:"-"`
	Role         string `json:"role"`
	Enabled      bool   `json:"enabled"`
	AuthVersion  int64  `json:"-"`
	MustChangePassword bool `json:"must_change_password"`
}

type Instance struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	MachineCode string `json:"machine_code"`
	APIURL      string `json:"api_url"`
}

type Proxy struct {
	ID          int64          `json:"id"`
	Name        string         `json:"name"`
	Mode        string         `json:"-"`
	Type        string         `json:"type"`
	Server      string         `json:"server"`
	Port        int            `json:"port"`
	SourceCIDR  string         `json:"source_cidr"`
	MachineCode string         `json:"machine_code"`
	Extra       map[string]any `json:"extra"`
	Enabled     bool           `json:"enabled"`
}

func OpenStore(databaseURL string) (*Store, error) {
	if strings.TrimSpace(databaseURL) == "" {
		return nil, fmt.Errorf("S5M_DATABASE_URL 未配置；PostgreSQL 是唯一支持的数据库")
	}
	if !strings.HasPrefix(databaseURL, "postgres://") && !strings.HasPrefix(databaseURL, "postgresql://") {
		testURL := strings.TrimSpace(os.Getenv("S5M_TEST_DATABASE_URL"))
		if testURL == "" {
			return nil, fmt.Errorf("S5M_DATABASE_URL 必须是 PostgreSQL URL")
		}
		// Each filesystem-style test fixture gets a separate ephemeral PostgreSQL
		// database. Do not emulate SQLite files or share one schema: tests that
		// intentionally drop a table must never affect another test's database.
		hash := sha256.Sum256([]byte(databaseURL))
		testDatabase := "s5m_test_" + hex.EncodeToString(hash[:8])
		admin, err := sql.Open("pgx", testURL)
		if err != nil { return nil, fmt.Errorf("打开 PostgreSQL 测试数据库失败: %w", err) }
		defer admin.Close()
		if err := admin.Ping(); err != nil { return nil, fmt.Errorf("连接 PostgreSQL 测试数据库失败: %w", err) }
		var exists bool
		if err := admin.QueryRow("SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname=$1)", testDatabase).Scan(&exists); err != nil {
			return nil, fmt.Errorf("检查隔离 PostgreSQL 测试数据库失败: %w", err)
		}
		// Create isolated test databases with the maintenance/test-bootstrap
		// connection, but run the application and schema migrations as the
		// least-privilege application role. CI sets this explicitly so a
		// PostgreSQL superuser cannot hide missing runtime grants.
		appTestURL := strings.TrimSpace(os.Getenv("S5M_TEST_APP_DATABASE_URL"))
		if appTestURL == "" {
			// Keep local development convenient; CI must always provide the
			// dedicated non-superuser test URL.
			appTestURL = testURL
		}
		adminURL, err := url.Parse(testURL)
		if err != nil { return nil, fmt.Errorf("S5M_TEST_DATABASE_URL 无效: %w", err) }
		appURL, err := url.Parse(appTestURL)
		if err != nil || appURL.User == nil || appURL.User.Username() == "" || appURL.Host != adminURL.Host {
			return nil, fmt.Errorf("S5M_TEST_APP_DATABASE_URL 必须使用同一 PostgreSQL 实例上的有效应用账号 URL")
		}
		appUser := appURL.User.Username()
		if !exists {
			quoteIdentifier := func(value string) string {
				return "\"" + strings.ReplaceAll(value, "\"", "\"\"") + "\""
			}
			statement := "CREATE DATABASE " + quoteIdentifier(testDatabase) + " OWNER " + quoteIdentifier(appUser)
			if _, err := admin.Exec(statement); err != nil {
				return nil, fmt.Errorf("创建应用账号所有的隔离 PostgreSQL 测试数据库失败: %w", err)
			}
		}
		appURL.Path = "/" + testDatabase
		q := appURL.Query()
		q.Del("search_path")
		appURL.RawQuery = q.Encode()
		databaseURL = appURL.String()
	}
	rawDB, err := sql.Open("pgx", databaseURL)
	if err != nil {
		return nil, fmt.Errorf("打开 PostgreSQL 数据库失败: %w", err)
	}
	db := &postgresDB{db: rawDB}
	db.SetMaxOpenConns(25)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(30 * time.Minute)
	db.SetConnMaxIdleTime(5 * time.Minute)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("连接 PostgreSQL 数据库失败: %w", err)
	}
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("执行 PostgreSQL 数据库迁移失败: %w", err)
	}
	if err := s.validateProductIdentity(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("PostgreSQL 数据库产品身份验证失败: %w", err)
	}
	if err := s.initializeSettings(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("初始化数据库设置失败: %w", err)
	}
	return s, nil
}


func (s *Store) validateProductIdentity() error {
	var identity string
	if err := s.db.QueryRow("SELECT product_id FROM s5m_product_identity WHERE singleton=TRUE").Scan(&identity); err != nil {
		return fmt.Errorf("读取数据库产品身份失败: %w", err)
	}
	if identity != databaseProductIdentity {
		return fmt.Errorf("数据库产品身份不匹配：期望 %s，实际 %s", databaseProductIdentity, identity)
	}
	return nil
}

func (s *Store) migrate() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("获取 PostgreSQL 迁移连接失败: %w", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock(741236987)"); err != nil {
		return fmt.Errorf("获取 PostgreSQL Schema 迁移锁失败: %w", err)
	}
	defer func() {
		unlockCtx, unlockCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer unlockCancel()
		_, _ = conn.ExecContext(unlockCtx, "SELECT pg_advisory_unlock(741236987)")
	}()

	if _, err := conn.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version BIGINT PRIMARY KEY,
			checksum TEXT NOT NULL,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
		)
	`); err != nil {
		return fmt.Errorf("创建 PostgreSQL 迁移版本表失败: %w", err)
	}

	files, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil {
		return fmt.Errorf("读取 PostgreSQL 迁移列表失败: %w", err)
	}
	sort.Strings(files)
	seenVersions := make(map[int64]string, len(files))
	for _, file := range files {
		prefix := strings.SplitN(file, "_", 2)[0]
		version, err := strconv.ParseInt(prefix, 10, 64)
		if err != nil || version < 1 {
			return fmt.Errorf("无效的 PostgreSQL 迁移文件名: %s", file)
		}
		if previous, exists := seenVersions[version]; exists {
			return fmt.Errorf("重复的 PostgreSQL 迁移版本 %d: %s 与 %s", version, previous, file)
		}
		seenVersions[version] = file
	}
	appliedRows, err := conn.QueryContext(ctx, "SELECT version FROM schema_migrations ORDER BY version")
	if err != nil { return fmt.Errorf("读取 PostgreSQL 已应用迁移历史失败: %w", err) }
	var appliedVersions []int64
	for appliedRows.Next() {
		var version int64
		if err := appliedRows.Scan(&version); err != nil {
			_ = appliedRows.Close()
			return fmt.Errorf("读取 PostgreSQL 已应用迁移版本失败: %w", err)
		}
		appliedVersions = append(appliedVersions, version)
	}
	if err := appliedRows.Err(); err != nil {
		_ = appliedRows.Close()
		return fmt.Errorf("遍历 PostgreSQL 已应用迁移历史失败: %w", err)
	}
	if err := appliedRows.Close(); err != nil { return fmt.Errorf("关闭 PostgreSQL 迁移历史结果失败: %w", err) }
	for _, version := range appliedVersions {
		if _, exists := seenVersions[version]; !exists {
			return fmt.Errorf("PostgreSQL 迁移历史包含仓库中已不存在的版本 %d", version)
		}
	}
	// Schema changes are maintenance writes too. If the durable business
	// barrier is not open, refuse to apply any newly introduced migration rather
	// than letting an app restart mutate the source during a cutover window.
	barrierExists := false
	if err := conn.QueryRowContext(ctx, "SELECT to_regclass('migration_write_barrier') IS NOT NULL").Scan(&barrierExists); err != nil {
		return fmt.Errorf("检查 PostgreSQL 迁移写屏障是否存在失败: %w", err)
	}
	barrierState := ""
	if barrierExists {
		if err := conn.QueryRowContext(ctx, "SELECT state FROM migration_write_barrier WHERE singleton=TRUE").Scan(&barrierState); err != nil {
			return fmt.Errorf("读取 PostgreSQL 迁移写屏障状态失败，拒绝执行 Schema 迁移: %w", err)
		}
		if barrierState != migrationWriteBarrierOpen && barrierState != migrationWriteBarrierFrozen && barrierState != migrationWriteBarrierMaintenance {
			return fmt.Errorf("PostgreSQL 迁移写屏障状态无效，拒绝执行 Schema 迁移")
		}
	}
	for _, file := range files {
		prefix := strings.SplitN(file, "_", 2)[0]
		version, _ := strconv.ParseInt(prefix, 10, 64)
		migrationSQL, err := fs.ReadFile(migrations.FS, file)
		if err != nil {
			return fmt.Errorf("读取 PostgreSQL 迁移 %s 失败: %w", file, err)
		}
		digest := sha256.Sum256(migrationSQL)
		checksum := hex.EncodeToString(digest[:])
		var appliedChecksum string
		err = conn.QueryRowContext(ctx, "SELECT checksum FROM schema_migrations WHERE version=$1", version).Scan(&appliedChecksum)
		if err == nil {
			if appliedChecksum != checksum {
				return fmt.Errorf("PostgreSQL 迁移 %d 内容校验失败：已应用迁移文件不可修改", version)
			}
			continue
		}
		if err != sql.ErrNoRows {
			return fmt.Errorf("检查 PostgreSQL 迁移版本 %d 失败: %w", version, err)
		}
		if barrierExists && barrierState != migrationWriteBarrierOpen {
			return fmt.Errorf("PostgreSQL 迁移写屏障未开放，拒绝应用待执行 Schema 迁移 %d", version)
		}
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("启动 PostgreSQL 迁移 %s 事务失败: %w", file, err)
		}
		for _, statement := range splitPostgresStatements(string(migrationSQL)) {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("执行 PostgreSQL 迁移 %s 失败: %w", file, err)
			}
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO schema_migrations(version,checksum) VALUES($1,$2)", version, checksum); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("记录 PostgreSQL 迁移 %s 失败: %w", file, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("提交 PostgreSQL 迁移 %s 失败: %w", file, err)
		}
	}
	return nil
}
func (s *Store) initializeSettings() error {
	// Startup repair is maintenance-only. When migration writes are frozen,
	// do not mutate security settings or make a frozen database fail to reopen.
	barrier, err := s.db.ReadMigrationWriteBarrier(context.Background())
	if err != nil {
		return fmt.Errorf("读取迁移写屏障状态失败，拒绝初始化设置: %w", err)
	}
	if barrier.State != migrationWriteBarrierOpen {
		return nil
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Errorf("生成 Agent 注册密钥失败: %w", err)
	}
	token := fmt.Sprintf("s5m-%x", buf)
	if _, err := s.db.ExecBusiness(context.Background(), `INSERT INTO settings(key,value) VALUES('agent_token',?)
		ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value
		WHERE BTRIM(settings.value) = ''`, token); err != nil {
		return fmt.Errorf("保存 Agent 注册密钥失败: %w", err)
	}
	var savedToken string
	if err := s.db.QueryRow(`SELECT value FROM settings WHERE key='agent_token'`).Scan(&savedToken); err != nil {
		return fmt.Errorf("验证 Agent 注册密钥失败: %w", err)
	}
	if strings.TrimSpace(savedToken) == "" {
		return fmt.Errorf("Agent 注册密钥初始化后仍为空")
	}
	return nil
}

func (s *Store) GetSetting(key string) (string, error) {
	var value string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&value)
	return value, err
}

func (s *Store) GetSettings() (map[string]string, error) {
	rows, err := s.db.Query(`SELECT key, value FROM settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	res := make(map[string]string)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, fmt.Errorf("读取设置行失败: %w", err)
		}
		res[k] = v
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历设置记录失败: %w", err)
	}
	return res, nil
}

// CreateSettingIfAbsent 原子创建配置项；若 key 已存在，不覆盖已有值。
func (s *Store) CreateSettingIfAbsent(key, value string) (bool, error) {
	result, err := s.db.ExecBusiness(context.Background(), 
		`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO NOTHING`,
		key, value,
	)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// queueAuthorizedAgentCommand serializes authorization checks and command insertion
// with binding revocation, so a command cannot be queued for a just-revoked Agent.
func (s *Store) queueAuthorizedAgentCommand(machineCode, commandJSON string) error {
	tx, _, err := s.db.BeginBusinessWrite(context.Background(), nil)
	if err != nil { return err }
	defer tx.Rollback()
	var token, globalToken string
	err = tx.QueryRow(`SELECT value FROM settings WHERE key=? FOR UPDATE`, "agent_machine_"+machineCode).Scan(&token)
	if err == sql.ErrNoRows {
		return fmt.Errorf("Agent binding is no longer authorized")
	}
	if err != nil {
		return fmt.Errorf("读取 Agent 绑定授权失败: %w", err)
	}
	err = tx.QueryRow(`SELECT value FROM settings WHERE key='agent_token' FOR SHARE`).Scan(&globalToken)
	if err != nil && err != sql.ErrNoRows {
		return fmt.Errorf("读取全局 Agent 授权配置失败: %w", err)
	}
	if token == "" || token == globalToken {
		return fmt.Errorf("Agent binding is no longer authorized")
	}
	result, err := tx.Exec(`INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO NOTHING`, "agent_command_"+machineCode, commandJSON)
	if err != nil { return err }
	created, err := result.RowsAffected()
	if err != nil { return err }
	if created != 1 { return ErrAgentCommandPending }
	return tx.Commit()
}

// QueueAuthorizedAgentCommand atomically verifies the Agent binding and inserts
// any supported Agent command. It shares the same revocation-safe transaction as
// SmartDNS commands so all command types enforce the same authorization boundary.
func (s *Store) QueueAuthorizedAgentCommand(machineCode, commandJSON string) error {
	return s.queueAuthorizedAgentCommand(machineCode, commandJSON)
}

// QueueAgentSmartDNSCommand queues a config candidate without changing the
// last-known-good controller copy; ACK success performs that update.
func (s *Store) QueueAgentSmartDNSCommand(machineCode, commandJSON string) error {
	return s.queueAuthorizedAgentCommand(machineCode, commandJSON)
}

// QueueAgentSmartDNSReadCommand atomically verifies the binding and queues a read.
func (s *Store) QueueAgentSmartDNSReadCommand(machineCode, commandJSON string) error {
	return s.queueAuthorizedAgentCommand(machineCode, commandJSON)
}

// InvalidateRestoredSecurityState prevents an older database backup from
// reviving pre-restore browser sessions or replaying commands that were pending
// when that backup was taken. It is safe to call only on the isolated candidate
// database before that database replaces the live store.
func (s *Store) InvalidateRestoredSecurityState() error {
	tx, _, err := s.db.BeginMigrationMaintenanceWrite(context.Background(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`UPDATE users SET auth_version=auth_version+1`); err != nil {
		return fmt.Errorf("撤销恢复数据库中的旧登录凭证失败: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM settings WHERE substr(key,1,14)='agent_command_'`); err != nil {
		return fmt.Errorf("清理恢复数据库中的待执行 Agent 命令失败: %w", err)
	}
	return tx.Commit()
}

func (s *Store) UpdateSettings(updates map[string]string) error {
	tx, _, err := s.db.BeginBusinessWrite(context.Background(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	keys := make([]string, 0, len(updates))
	for key := range updates {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		rank := func(key string) int {
			switch {
			case strings.HasPrefix(key, "agent_machine_"):
				return 0
			case key == "agent_token":
				return 1
			case strings.HasPrefix(key, "agent_command_"):
				return 2
			default:
				return 3
			}
		}
		left, right := rank(keys[i]), rank(keys[j])
		if left != right {
			return left < right
		}
		return keys[i] < keys[j]
	})
	for _, k := range keys {
		v := updates[k]
		if _, err := tx.Exec(
			`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
			k, v,
		); err != nil {
			return fmt.Errorf("update setting %q: %w", k, err)
		}
	}

	return tx.Commit()
}

// AckAgentCommand atomically commits a command result and removes only the matching
// pending command. A retry is accepted only when the persisted result has the same ID.
// matched=false means the command was replaced or no longer exists.
func (s *Store) AckAgentCommand(machineCode, commandID, status, message string, updatedAt int64) (bool, bool, error) {
	return s.AckAgentCommandWithConfig(machineCode, commandID, status, message, "", updatedAt)
}

func pendingString(values map[string]any, key string) string {
	value, _ := values[key].(string)
	return value
}

func (s *Store) AckAgentCommandWithConfig(machineCode, commandID, status, message, config string, updatedAt int64) (duplicate bool, matched bool, err error) {
	tx, _, err := s.db.BeginBusinessWrite(context.Background(), nil)
	if err != nil {
		return false, false, err
	}
	defer tx.Rollback()

	var bindingToken, globalToken string
	if err := tx.QueryRow(`SELECT value FROM settings WHERE key=? FOR UPDATE`, "agent_machine_"+machineCode).Scan(&bindingToken); err != nil {
		if err == sql.ErrNoRows {
			return false, false, nil
		}
		return false, false, fmt.Errorf("锁定 Agent 绑定授权失败: %w", err)
	}
	if err := tx.QueryRow(`SELECT value FROM settings WHERE key='agent_token' FOR SHARE`).Scan(&globalToken); err != nil && err != sql.ErrNoRows {
		return false, false, fmt.Errorf("锁定全局 Agent 授权配置失败: %w", err)
	}
	if strings.TrimSpace(bindingToken) == "" || bindingToken == globalToken {
		return false, false, nil
	}

	pendingKey := "agent_command_" + machineCode
	resultKey := "agent_command_result_" + machineCode
	var raw string
	err = tx.QueryRow(`SELECT value FROM settings WHERE key=? FOR UPDATE`, pendingKey).Scan(&raw)
	pendingExists := err == nil
	if err == sql.ErrNoRows {
		raw = ""
	} else if err != nil {
		return false, false, err
	}
	var pending map[string]any
	if raw != "" && json.Unmarshal([]byte(raw), &pending) == nil && pendingString(pending, "id") == commandID {
		pendingType := pendingString(pending, "type")
		if pendingType == "read_smartdns_config" && status == "success" {
			if validationErr := validateAgentSmartDNSConfigSnapshot(config); validationErr != nil {
				// Complete the command as failed, but never overwrite the last-known-good snapshot.
				status = "failed"
				message = "Agent returned an invalid SmartDNS configuration snapshot: " + validationErr.Error()
				config = ""
			}
		}
		resultFields := map[string]any{
			"id": commandID, "type": pendingType, "status": status,
			"message": message, "updated_at": updatedAt,
		}
		if pendingType == "set_smartdns_enabled" && status == "success" {
			enabled, ok := pending["enabled"].(bool)
			if !ok { return false, false, fmt.Errorf("invalid SmartDNS enabled command state") }
			resultFields["enabled"] = enabled
			value := "false"
			if enabled { value = "true" }
			if _, err := tx.Exec(`INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, "smartdns_enabled_"+machineCode, value); err != nil {
				return false, false, err
			}
		}
		result, marshalErr := json.Marshal(resultFields)
		if marshalErr != nil { return false, false, marshalErr }

		if (pendingType == "read_smartdns_config" || pendingType == "configure_smartdns") && status == "success" {
			// Read commands return the on-disk config; configure commands carry
			// the exact candidate in the pending record. Persist only after success.
			savedConfig := config
			if pendingType == "configure_smartdns" {
				savedConfig = pendingString(pending, "config")
			}
			if len(savedConfig) == 0 || len(savedConfig) > 8<<10 {
				return false, false, fmt.Errorf("invalid SmartDNS config payload")
			}
			if _, err := tx.Exec(`INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, "smartdns_config_"+machineCode, savedConfig); err != nil {
				return false, false, err
			}
		}
		if _, err := tx.Exec(`INSERT INTO settings(key,value) VALUES(?,?)
			ON CONFLICT(key) DO UPDATE SET value=excluded.value`, resultKey, string(result)); err != nil {
			return false, false, err
		}
		if _, err := tx.Exec(`DELETE FROM settings WHERE key=? AND value=?`, pendingKey, raw); err != nil {
			return false, false, err
		}
		if err := tx.Commit(); err != nil {
			return false, false, err
		}
		return false, true, nil
	}

	// A different or malformed pending command takes precedence over an old
	// result: an ACK for that old ID must not be accepted as a duplicate while
	// a replacement command is waiting for acknowledgement.
	if pendingExists {
		return false, false, nil
	}

	var previous string
	err = tx.QueryRow(`SELECT value FROM settings WHERE key=? FOR UPDATE`, resultKey).Scan(&previous)
	if err != nil && err != sql.ErrNoRows {
		return false, false, err
	}
	var previousResult map[string]any
	if err == nil && json.Unmarshal([]byte(previous), &previousResult) == nil && previousResult["id"] == commandID {
		return true, true, nil
	}
	return false, false, nil
}

func (s *Store) CountUsers() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

// CountEnabledAdmins verifies that a restored database retains at least one
// account that can pass the application's current admin authorization gate.
func (s *Store) CountEnabledAdmins() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM users
		WHERE role='admin' AND enabled=TRUE
			AND trim(username) <> '' AND trim(password_hash) <> ''`).Scan(&n)
	return n, err
}

func (s *Store) CreateUser(username, hash, role string) error {
	return s.CreateUserWithPasswordChange(username, hash, role, false)
}

func (s *Store) CreateUserWithPasswordChange(username, hash, role string, mustChange bool) error {
	_, err := s.db.ExecBusiness(context.Background(), `INSERT INTO users(username,password_hash,role,must_change_password) VALUES(?,?,?,?)`, username, hash, role, mustChange)
	return err
}

func (s *Store) UserByUsername(name string) (*User, error) {
	u := &User{}
	var en bool
	err := s.db.QueryRow(`SELECT id,username,password_hash,role,enabled,auth_version,must_change_password FROM users WHERE username=?`, name).Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &en, &u.AuthVersion, &u.MustChangePassword)
	if err != nil {
		return nil, err
	}
	u.Enabled = en
	return u, nil
}

// UpdatePassword atomically replaces the password only if the previously
// verified hash is still current, and increments auth_version to revoke every
// JWT issued before this change.
func (s *Store) UpdatePassword(id int64, expectedHash, hash string) error {
	result, err := s.db.ExecBusiness(context.Background(), `UPDATE users SET password_hash=?, auth_version=auth_version+1, must_change_password=FALSE WHERE id=? AND password_hash=?`, hash, id, expectedHash)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) ListInstances() ([]Instance, error) {
	rows, err := s.db.Query(`SELECT id,name,machine_code,api_url FROM instances ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Instance
	for rows.Next() {
		var i Instance
		if err := rows.Scan(&i.ID, &i.Name, &i.MachineCode, &i.APIURL); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历实例记录失败: %w", err)
	}
	return out, nil
}

func (s *Store) CreateInstance(i *Instance) error {
	tx, _, err := s.db.BeginBusinessWrite(context.Background(), nil)
	if err != nil { return err }
	defer tx.Rollback()
	if err := tx.QueryRowReturning(`INSERT INTO instances(name,machine_code,api_url) VALUES(?,?,?) RETURNING id`, i.Name, i.MachineCode, i.APIURL).Scan(&i.ID); err != nil { return err }
	return tx.Commit()
}

func (s *Store) DeleteInstance(id int64) error {
	result, err := s.db.ExecBusiness(context.Background(), `DELETE FROM instances WHERE id=?`, id)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// GetMachineProxyMode returns the persisted routing policy for one machine.
func (s *Store) ListMachineProxyModes() (map[string]string, error) {
	rows, err := s.db.Query(`SELECT machine_code,routing_mode FROM machine_proxy_settings ORDER BY machine_code`)
	if err != nil { return nil, err }
	defer rows.Close()
	out := make(map[string]string)
	for rows.Next() { var code, mode string; if err := rows.Scan(&code, &mode); err != nil { return nil, err }; out[code] = mode }
	if err := rows.Err(); err != nil { return nil, err }
	return out, nil
}

func (s *Store) GetMachineProxyMode(machineCode string) (string, error) {
	var mode string
	err := s.db.QueryRow(`SELECT routing_mode FROM machine_proxy_settings WHERE machine_code=?`, strings.TrimSpace(machineCode)).Scan(&mode)
	if err == sql.ErrNoRows { return "rule", nil }
	if err != nil { return "", err }
	return mode, nil
}

// SetMachineProxyMode atomically changes only the selected machine's routing policy.
func (s *Store) SetMachineProxyMode(machineCode, mode string) error {
	machineCode = strings.TrimSpace(machineCode)
	mode = strings.ToLower(strings.TrimSpace(mode))
	if machineCode == "" || machineCode == "__GLOBAL__" { return fmt.Errorf("机器码无效") }
	switch mode { case "global", "split", "rule", "return", "game": default: return fmt.Errorf("代理模式无效") }
	_, err := s.db.ExecBusiness(context.Background(), `INSERT INTO machine_proxy_settings(machine_code,routing_mode,updated_at) VALUES(?,?,?)
		ON CONFLICT(machine_code) DO UPDATE SET routing_mode=excluded.routing_mode,updated_at=excluded.updated_at`, machineCode, mode, time.Now().Format(time.RFC3339))
	return err
}

func (s *Store) ListProxies() ([]Proxy, error) {
	rows, err := s.db.Query(`SELECT id,name,mode,type,server,port,source_cidr,machine_code,config_json,enabled FROM proxies ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Proxy
	for rows.Next() {
		var p Proxy
		var extra string
		var en bool
		if err := rows.Scan(&p.ID, &p.Name, &p.Mode, &p.Type, &p.Server, &p.Port, &p.SourceCIDR, &p.MachineCode, &extra, &en); err != nil {
			return nil, err
		}
		p.Enabled = en
		p.Extra = map[string]any{}
		if err := json.Unmarshal([]byte(extra), &p.Extra); err != nil {
			return nil, fmt.Errorf("解析代理 %d 的扩展配置失败: %w", p.ID, err)
		}
		if p.Extra == nil {
			p.Extra = map[string]any{}
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历代理记录失败: %w", err)
	}
	return out, nil
}

func (s *Store) GetProxy(id int64) (*Proxy, error) {
	var p Proxy
	var extra string
	var en bool
	err := s.db.QueryRow(`SELECT id,name,mode,type,server,port,source_cidr,machine_code,config_json,enabled FROM proxies WHERE id=?`, id).
		Scan(&p.ID, &p.Name, &p.Mode, &p.Type, &p.Server, &p.Port, &p.SourceCIDR, &p.MachineCode, &extra, &en)
	if err != nil {
		return nil, err
	}
	p.Enabled = en
	p.Extra = map[string]any{}
	if err := json.Unmarshal([]byte(extra), &p.Extra); err != nil {
		return nil, fmt.Errorf("解析代理 %d 的扩展配置失败: %w", p.ID, err)
	}
	if p.Extra == nil {
		p.Extra = map[string]any{}
	}
	return &p, nil
}

func (s *Store) CreateProxy(p *Proxy) error {
	// Proxy rows retain a neutral mode; routing policy is stored per machine.
	p.Mode = "rule"
	extra, err := json.Marshal(p.Extra)
	if err != nil { return fmt.Errorf("序列化代理扩展配置失败: %w", err) }
	tx, _, err := s.db.BeginBusinessWrite(context.Background(), nil)
	if err != nil { return err }
	defer tx.Rollback()
	if err := tx.QueryRowReturning(`INSERT INTO proxies(name,mode,type,server,port,source_cidr,machine_code,config_json,enabled) VALUES(?,?,?,?,?,?,?,?,?) RETURNING id`, p.Name, p.Mode, p.Type, p.Server, p.Port, p.SourceCIDR, p.MachineCode, string(extra), p.Enabled).Scan(&p.ID); err != nil { return err }
	return tx.Commit()
}

func (s *Store) UpdateProxy(p *Proxy) error {
	extra, err := json.Marshal(p.Extra)
	if err != nil {
		return fmt.Errorf("序列化代理配置失败: %w", err)
	}
	result, err := s.db.ExecBusiness(context.Background(), `UPDATE proxies SET name=?,type=?,server=?,port=?,source_cidr=?,machine_code=?,config_json=?,enabled=? WHERE id=?`, p.Name, p.Type, p.Server, p.Port, p.SourceCIDR, p.MachineCode, string(extra), p.Enabled, p.ID)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) DeleteProxy(id int64) error {
	result, err := s.db.ExecBusiness(context.Background(), `DELETE FROM proxies WHERE id=?`, id)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) DeleteProxies(ids []int64) error {
	if len(ids) == 0 {
		return fmt.Errorf("未选择代理")
	}
	// Reject invalid and duplicate IDs before opening the transaction. A
	// duplicate could otherwise make the response count differ from rows deleted.
	seen := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		if id <= 0 {
			return fmt.Errorf("代理 ID 无效")
		}
		if _, exists := seen[id]; exists {
			return fmt.Errorf("代理 ID %d 重复", id)
		}
		seen[id] = struct{}{}
	}

	tx, _, err := s.db.BeginBusinessWrite(context.Background(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, id := range ids {
		result, err := tx.Exec(`DELETE FROM proxies WHERE id=?`, id)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected != 1 {
			return fmt.Errorf("代理 ID %d 不存在，已取消整批删除", id)
		}
	}
	return tx.Commit()
}

func (s *Store) BindProxiesToMachine(ids []int64, machineCode string) error {
	if len(ids) == 0 {
		return fmt.Errorf("未选择代理")
	}
	machineCode = strings.TrimSpace(machineCode)
	if machineCode == "" || machineCode == "__GLOBAL__" || len(machineCode) > 64 {
		return fmt.Errorf("节点实例机器码无效")
	}
	for _, ch := range machineCode {
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-') {
			return fmt.Errorf("节点实例机器码无效")
		}
	}
	// Validate the complete request before mutation. Duplicate IDs must not
	// inflate the API's updated count or silently repeat the same association.
	seen := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		if id <= 0 {
			return fmt.Errorf("代理 ID 无效")
		}
		if _, exists := seen[id]; exists {
			return fmt.Errorf("代理 ID %d 重复", id)
		}
		seen[id] = struct{}{}
	}

	tx, _, err := s.db.BeginBusinessWrite(context.Background(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, id := range ids {
		result, err := tx.Exec(`UPDATE proxies SET machine_code=? WHERE id=?`, machineCode, id)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected != 1 {
			return fmt.Errorf("代理 ID %d 不存在，已取消整批关联", id)
		}
	}
	return tx.Commit()
}

func (s *Store) DeleteSettings(keys []string) error {
	tx, _, err := s.db.BeginBusinessWrite(context.Background(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, k := range keys {
		if _, err := tx.Exec("DELETE FROM settings WHERE key=?", k); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DeleteAgentBinding atomically revokes a machine credential and clears live node status.
// The node's YAML is retained for audit/re-registration.
func (s *Store) DeleteAgentBinding(machineCode string) error {
	tx, _, err := s.db.BeginBusinessWrite(context.Background(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// The credential row is the authoritative binding. Do not report a
	// successful revocation for an unknown machine code.
	credentialResult, err := tx.Exec(`DELETE FROM settings WHERE key=?`, "agent_machine_"+machineCode)
	if err != nil {
		return err
	}
	credentialRows, err := credentialResult.RowsAffected()
	if err != nil {
		return err
	}
	if credentialRows == 0 {
		return sql.ErrNoRows
	}
	for _, key := range []string{"agent_lastseen_" + machineCode, "agent_config_requested_at_" + machineCode, "agent_status_" + machineCode, "agent_command_" + machineCode, "agent_command_result_" + machineCode, "smartdns_config_" + machineCode, "smartdns_enabled_" + machineCode, "smartdns_routing_config_" + machineCode, "agent_secret_" + machineCode, "agent_mihomo_secret_" + machineCode} {
		if _, err := tx.Exec(`DELETE FROM settings WHERE key=?`, key); err != nil {
			return err
		}
	}
	// Remove the live template binding in the same transaction as revoking the
	// machine credential. Keep node_configs and node_template_history for audit
	// and possible re-registration; only the active binding must disappear.
	if _, err := tx.Exec(`DELETE FROM node_template_bindings WHERE machine_code=?`, machineCode); err != nil {
		return err
	}
	return tx.Commit()
}

type NodeConfig struct {
	MachineCode string `json:"machine_code"`
	YAML        string `json:"config_yaml"`
	UpdatedAt   string `json:"updated_at"`
	NeedsReview bool   `json:"needs_review,omitempty"`
	ReviewReason string `json:"review_reason,omitempty"`
}

const agentPolicyReviewSettingPrefix = "agent_policy_review_"

// AgentPolicyReview returns a non-empty reason while the approved YAML is stale.
func (s *Store) AgentPolicyReview(machineCode string) (string, error) {
	machineCode = strings.TrimSpace(machineCode)
	if machineCode == "" { return "", fmt.Errorf("Agent machine_code 不能为空") }
	value, err := s.GetSetting(agentPolicyReviewSettingPrefix + machineCode)
	if err == sql.ErrNoRows { return "", nil }
	if err != nil { return "", fmt.Errorf("读取 Agent 策略复核状态失败: %w", err) }
	return strings.TrimSpace(value), nil
}

// SetAgentPolicyReview marks a node policy as requiring explicit administrator review.
func (s *Store) SetAgentPolicyReview(machineCode, reason string) error {
	machineCode = strings.TrimSpace(machineCode)
	if machineCode == "" || len(machineCode) > 64 { return fmt.Errorf("Agent machine_code 无效") }
	if len(reason) > 512 { return fmt.Errorf("Agent 策略复核原因过长") }
	return s.UpdateSettings(map[string]string{agentPolicyReviewSettingPrefix + machineCode: strings.TrimSpace(reason)})
}

func (s *Store) GetNodeConfig(machineCode string) (*NodeConfig, error) {
	c := &NodeConfig{}
	err := s.db.QueryRow(
		`SELECT machine_code, yaml_text, updated_at
         FROM node_configs WHERE machine_code=?`,
		machineCode,
	).Scan(&c.MachineCode, &c.YAML, &c.UpdatedAt)

	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (s *Store) SaveNodeConfig(machineCode, yamlText string) error {
	_, err := s.db.ExecBusiness(context.Background(), `INSERT INTO node_configs(machine_code,yaml_text,updated_at) VALUES(?,?,?) ON CONFLICT(machine_code) DO UPDATE SET yaml_text=excluded.yaml_text, updated_at=excluded.updated_at`, machineCode, yamlText, time.Now().Format(time.RFC3339))
	return err
}

// SaveNodeConfigIfUnchanged performs an optimistic write. It updates an existing
// row only when the YAML still matches the caller's snapshot; an absent row may
// be initialized only when expectedYAML is empty. This prevents background
// normalization from overwriting a newer manual edit.
func (s *Store) SaveNodeConfigIfUnchanged(machineCode, expectedYAML, yamlText string) (bool, error) {
	result, err := s.db.ExecBusiness(context.Background(), `INSERT INTO node_configs(machine_code,yaml_text,updated_at) VALUES(?,?,?)
		ON CONFLICT(machine_code) DO UPDATE SET yaml_text=excluded.yaml_text, updated_at=excluded.updated_at
		WHERE node_configs.yaml_text=?`,
		machineCode, yamlText, time.Now().Format(time.RFC3339), expectedYAML)
	if err != nil {
		return false, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected == 1, nil
}

// SaveNodeConfigIfEmpty 只初始化不存在或内容为空的节点配置。
// 已存在的非空 YAML 不会被自动同步覆盖。
// SaveNodeConfigs atomically replaces a batch of node configurations.
// If any write fails, the transaction rolls back so nodes cannot be left on a
// partially synchronized generation.
func (s *Store) SaveNodeConfigs(configs map[string]string) error {
	if len(configs) == 0 {
		return nil
	}
	keys := make([]string, 0, len(configs))
	for machineCode := range configs {
		if strings.TrimSpace(machineCode) == "" {
			return fmt.Errorf("机器码不能为空")
		}
		keys = append(keys, machineCode)
	}
	sort.Strings(keys)

	tx, _, err := s.db.BeginBusinessWrite(context.Background(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stmt, err := tx.Prepare(`INSERT INTO node_configs(machine_code,yaml_text,updated_at) VALUES(?,?,?) ON CONFLICT(machine_code) DO UPDATE SET yaml_text=excluded.yaml_text, updated_at=excluded.updated_at`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	now := time.Now().Format(time.RFC3339)
	for _, machineCode := range keys {
		if _, err := stmt.Exec(machineCode, configs[machineCode], now); err != nil {
			return fmt.Errorf("保存机器 %s 的配置失败: %w", machineCode, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return nil
}

// SaveNodeConfigsIfUnchanged atomically refreshes a batch only when every row
// still matches the snapshot used to generate it. Any concurrent manual edit
// aborts the entire batch instead of being overwritten by stale generated YAML.
func (s *Store) SaveNodeConfigsIfUnchanged(expected, configs map[string]string) error {
	if len(configs) != len(expected) {
		return fmt.Errorf("节点配置快照与候选数量不一致")
	}
	if len(configs) == 0 {
		return nil
	}
	keys := make([]string, 0, len(configs))
	for machineCode := range configs {
		if strings.TrimSpace(machineCode) == "" {
			return fmt.Errorf("机器码不能为空")
		}
		if _, ok := expected[machineCode]; !ok {
			return fmt.Errorf("机器 %s 缺少配置快照", machineCode)
		}
		keys = append(keys, machineCode)
	}
	sort.Strings(keys)
	tx, _, err := s.db.BeginBusinessWrite(context.Background(), nil)
	if err != nil { return err }
	defer tx.Rollback()
	stmt, err := tx.Prepare(`INSERT INTO node_configs(machine_code,yaml_text,updated_at) VALUES(?,?,?)
		ON CONFLICT(machine_code) DO UPDATE SET yaml_text=excluded.yaml_text,updated_at=excluded.updated_at
		WHERE node_configs.yaml_text=?`)
	if err != nil { return err }
	defer stmt.Close()
	now := time.Now().Format(time.RFC3339)
	for _, machineCode := range keys {
		result, err := stmt.Exec(machineCode, configs[machineCode], now, expected[machineCode])
		if err != nil { return fmt.Errorf("刷新机器 %s 的配置失败: %w", machineCode, err) }
		affected, err := result.RowsAffected()
		if err != nil { return err }
		if affected != 1 {
			return fmt.Errorf("机器 %s 的配置在同步期间已被修改；已取消本次批量同步，请重试", machineCode)
		}
	}
	return tx.Commit()
}

func (s *Store) SaveNodeConfigIfEmpty(machineCode, yamlText string) error {
	_, err := s.db.ExecBusiness(context.Background(), `INSERT INTO node_configs(machine_code,yaml_text,updated_at)
                VALUES(?,?,?)
                ON CONFLICT(machine_code) DO UPDATE SET
                        yaml_text=excluded.yaml_text,
                        updated_at=excluded.updated_at
                WHERE trim(node_configs.yaml_text) = ''`,
		machineCode, yamlText, time.Now().Format(time.RFC3339))
	return err
}
