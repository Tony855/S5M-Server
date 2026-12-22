package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

func (a *App) queueAgentMihomoUpdate(machineCode, version, sha256sum string) error {
	machineCode = strings.TrimSpace(machineCode)
	version = strings.TrimSpace(version)
	sha256sum = strings.ToLower(strings.TrimSpace(sha256sum))
	if !regexp.MustCompile("^[A-Za-z0-9_-]{1,64}$").MatchString(machineCode) ||
		!regexp.MustCompile("^v[0-9]+\\.[0-9]+\\.[0-9]+$").MatchString(version) ||
		!regexp.MustCompile("^[a-f0-9]{64}$").MatchString(sha256sum) {
		return fmt.Errorf("机器码、版本号或 SHA-256 格式无效")
	}
	commandID, err := newAgentCommandID()
	if err != nil {
		return err
	}
	command := map[string]string{"id": commandID, "type": "update_mihomo", "version": version, "sha256": sha256sum}
	payload, err := json.Marshal(command)
	if err != nil {
		return fmt.Errorf("生成内核更新命令失败")
	}
	if err := a.store.QueueAuthorizedAgentCommand(machineCode, string(payload)); err != nil {
		if errors.Is(err, ErrAgentCommandPending) {
			return fmt.Errorf("该 Agent 已有待执行命令，请等待完成后重试")
		}
		return fmt.Errorf("Agent 未授权或保存内核更新命令失败: %w", err)
	}
	now := time.Now()
	a.publishBrowserEvent(map[string]any{"type": "agent.command.queued", "machine_code": machineCode, "command_id": command["id"], "command_type": command["type"], "version": version, "at": now.Unix(), "at_ms": now.UnixMilli()})
	return nil
}

// Legacy SmartDNS command entry points are retained only as fail-closed
// compatibility shims for older browser event clients. No SmartDNS command is queued.
func (a *App) requireAgentSmartDNSControlCapability(machineCode string) error {
	return fmt.Errorf("SmartDNS 功能已移除；请使用 Mihomo 原生 DNS 配置")
}
func (a *App) queueAgentSmartDNSRead(machineCode string) error {
	return fmt.Errorf("SmartDNS 配置读取功能已移除")
}
func (a *App) queueAgentSmartDNSEnabled(machineCode string, enabled bool) error {
	return fmt.Errorf("SmartDNS 启停功能已移除")
}
func (a *App) queueAgentSmartDNSConfig(machineCode, config string) error {
	return fmt.Errorf("SmartDNS 配置下发功能已移除")
}
