package app

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

const databaseProductIdentity = "s5m_agent_smartdns"

const agentPolicyReviewSettingPrefix = "agent_policy_review_"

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
	for _, key := range []string{"agent_lastseen_" + machineCode, "agent_config_requested_at_" + machineCode, "agent_status_" + machineCode, "agent_command_" + machineCode, "agent_command_result_" + machineCode, "smartdns_config_" + machineCode, "smartdns_enabled_" + machineCode, "smartdns_routing_config_" + machineCode, "agent_secret_" + machineCode, "agent_mihomo_secret_" + machineCode, "agent_note_" + machineCode, subscriptionTokenHashPrefix + machineCode} {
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

func (s *Store) AgentPolicyReview(machineCode string) (string, error) {
	machineCode = strings.TrimSpace(machineCode)
	if machineCode == "" { return "", fmt.Errorf("Agent machine_code 不能为空") }
	value, err := s.GetSetting(agentPolicyReviewSettingPrefix + machineCode)
	if err == sql.ErrNoRows { return "", nil }
	if err != nil { return "", fmt.Errorf("读取 Agent 策略复核状态失败: %w", err) }
	return strings.TrimSpace(value), nil
}

func (s *Store) SetAgentPolicyReview(machineCode, reason string) error {
	machineCode = strings.TrimSpace(machineCode)
	if machineCode == "" || len(machineCode) > 64 { return fmt.Errorf("Agent machine_code 无效") }
	if len(reason) > 512 { return fmt.Errorf("Agent 策略复核原因过长") }
	return s.UpdateSettings(map[string]string{agentPolicyReviewSettingPrefix + machineCode: strings.TrimSpace(reason)})
}
