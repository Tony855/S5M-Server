package app

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"time"
)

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

 
// SaveNodeConfigApproval atomically persists an administrator-approved node
// configuration together with its review state and exact-byte binding metadata.
// A failure in any statement leaves all three records unchanged.
func (s *Store) SaveNodeConfigApproval(ctx context.Context, machineCode, yamlText string) error {
	machineCode = strings.TrimSpace(machineCode)
	if machineCode == "" || len(machineCode) > 64 {
		return fmt.Errorf("Agent machine_code 无效")
	}
	if strings.TrimSpace(yamlText) == "" {
		return fmt.Errorf("节点配置 YAML 不能为空")
	}
	tx, _, err := s.db.BeginBusinessWrite(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	now := time.Now().UTC().Format(time.RFC3339)
	if _, err := tx.Exec(`INSERT INTO node_configs(machine_code,yaml_text,updated_at)
		VALUES(?,?,?)
		ON CONFLICT(machine_code) DO UPDATE SET yaml_text=excluded.yaml_text, updated_at=excluded.updated_at`,
		machineCode, yamlText, now); err != nil {
		return fmt.Errorf("保存节点 YAML 失败: %w", err)
	}
	if _, err := tx.Exec(`INSERT INTO settings(key,value) VALUES(?, '')
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
		agentPolicyReviewSettingPrefix+machineCode); err != nil {
		return fmt.Errorf("清除节点策略复核标记失败: %w", err)
	}
	if _, err := tx.Exec(`INSERT INTO node_template_bindings(machine_code,template_version,config_sha256,source,updated_at)
		VALUES(?,0,?,'independent',?)
		ON CONFLICT(machine_code) DO UPDATE SET template_version=0,
		config_sha256=excluded.config_sha256, source='independent', updated_at=excluded.updated_at`,
		machineCode, hashConfig(yamlText), now); err != nil {
		return fmt.Errorf("更新节点配置绑定元数据失败: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("提交节点配置事务失败: %w", err)
	}
	return nil
}
