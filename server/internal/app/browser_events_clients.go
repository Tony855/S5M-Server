package app

import (
	"fmt"
	"time"

	"github.com/gorilla/websocket"
)

func (a *App) revokeBrowserEventSessions(username string) {
	a.browserWSMu.Lock()
	clients := make([]*browserEventClient, 0, len(a.browserWSClients))
	for client := range a.browserWSClients {
		if client.username == username {
			clients = append(clients, client)
		}
	}
	a.browserWSMu.Unlock()

	for _, client := range clients {
		client.mu.Lock()
		_ = client.conn.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "session revoked"),
			time.Now().Add(time.Second),
		)
		_ = client.conn.Close()
		client.mu.Unlock()
	}
}

func (a *App) publishBrowserEvent(event map[string]any) {
	a.browserWSMu.Lock()
	clients := make([]*browserEventClient, 0, len(a.browserWSClients))
	for client := range a.browserWSClients {
		clients = append(clients, client)
	}
	a.browserWSMu.Unlock()
	for _, client := range clients {
		if err := client.writeJSON(event); err != nil {
			fmt.Printf("browser_ws: event write failed user=%q event_type=%v: %v\n", client.username, event["type"], err)
			a.browserWSMu.Lock()
			delete(a.browserWSClients, client)
			a.browserWSMu.Unlock()
			_ = client.conn.Close()
		}
	}
}

func closeAgentWebSocket(conn *websocket.Conn, reason string) {
	if conn == nil {
		return
	}
	_ = conn.WriteControl(
		websocket.CloseMessage,
		websocket.FormatCloseMessage(websocket.CloseNormalClosure, reason),
		time.Now().Add(time.Second),
	)
	_ = conn.Close()
}
