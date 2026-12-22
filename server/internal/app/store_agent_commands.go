package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
)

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
// an authorized Agent command under the same revocation-safe transaction.
func (s *Store) QueueAuthorizedAgentCommand(machineCode, commandJSON string) error {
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
		resultFields := map[string]any{
			"id": commandID, "type": pendingType, "status": status,
			"message": message, "updated_at": updatedAt,
		}
		result, marshalErr := json.Marshal(resultFields)
		if marshalErr != nil { return false, false, marshalErr }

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
