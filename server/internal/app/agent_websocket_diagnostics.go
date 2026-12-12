package app

import (
 "regexp"
 "strings"
 "time"
)

func sanitizeAgentWebSocketText(value string) string {
	detail := strings.TrimSpace(value)
	// Handle both plain key=value diagnostics and JSON-like quoted fields.
	detail = regexp.MustCompile(`(?i)(["']?(?:secret|token|password|api[_-]?key)["']?\s*[:=]\s*)("[^"\\]*(?:\\.[^"\\]*)*"|'[^'\\]*(?:\\.[^'\\]*)*'|[^"'[:space:],;}{]+)`).ReplaceAllString(detail, "$1\"[已隐藏]\"")
	// Authorization headers commonly carry credentials without a token key.
	detail = regexp.MustCompile(`(?i)(authorization\s*[:=]\s*bearer\s+)[A-Za-z0-9._~+/=-]+`).ReplaceAllString(detail, "$1[已隐藏]")
	detail = regexp.MustCompile(`([A-Za-z]:)?[/\\\\][^[:space:]\\"']+`).ReplaceAllString(detail, "[路径已隐藏]")
	detail = strings.Join(strings.Fields(detail), " ")
	if len(detail) > 600 {
		detail = detail[:600] + "…"
	}
	return detail
}

func sanitizeAgentStatusDiagnostics(status map[string]any) {
	for _, key := range []string{"last_error", "traffic_error", "connections_error"} {
		if value, ok := status[key].(string); ok {
			status[key] = sanitizeAgentWebSocketText(value)
		}
	}
}

func safeAgentWebSocketError(operation string, err error) string {
	detail := "未知错误"
	if err != nil && strings.TrimSpace(err.Error()) != "" {
		detail = sanitizeAgentWebSocketText(err.Error())
	}
	return operation + "失败: " + detail
}

func shouldLogAgentTelemetry(now, last time.Time, interval time.Duration) bool {
	return interval > 0 && (last.IsZero() || now.Sub(last) >= interval)
}
