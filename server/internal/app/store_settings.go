package app

import (
	"context"
	"crypto/rand"
	"fmt"
	"sort"
	"strings"
)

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

