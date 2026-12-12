package app

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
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
