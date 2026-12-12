package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"
)

func (c *browserEventClient) writeJSON(v any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return fmt.Errorf("设置 WebSocket 写入超时失败: %w", err)
	}
	return c.conn.WriteJSON(v)
}

// runBrowserHTTPHandler reuses an existing read handler for a narrowly whitelisted
// WebSocket RPC. Authorization is checked by handleBrowserEventsWebSocket first.
func (a *App) runBrowserHTTPHandler(client *browserEventClient, requestID string, handler http.HandlerFunc, req *http.Request) {
	rec := httptest.NewRecorder()
	started := time.Now()
	handler(rec, req)
	if rec.Code < 200 || rec.Code >= 300 {
		fmt.Printf("browser_ws: rpc failed user=%q request_id=%q status=%d duration_ms=%d path=%q\n", client.username, requestID, rec.Code, time.Since(started).Milliseconds(), req.URL.Path)
	}
	var payload any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		payload = map[string]any{"error": "服务器返回了无效 JSON"}
	}
	reply := map[string]any{"type": "request.result", "request_id": requestID, "ok": rec.Code >= 200 && rec.Code < 300}
	if rec.Code >= 200 && rec.Code < 300 {
		reply["data"] = payload
	} else if object, ok := payload.(map[string]any); ok {
		if errText, ok := object["error"].(string); ok {
			reply["error"] = errText
		} else {
			reply["error"] = "读取数据失败"
		}
	} else {
		reply["error"] = "读取数据失败"
	}
	if err := client.writeJSON(reply); err != nil {
		fmt.Printf("browser_ws: rpc response write failed user=%q request_id=%q path=%q: %v\n", client.username, requestID, req.URL.Path, err)
	}
}
