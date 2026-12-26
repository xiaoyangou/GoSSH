package service

import (
	"context"
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

func (a *App) websocket(w http.ResponseWriter, r *http.Request) {
	select {
	case a.websocketSlots <- struct{}{}:
		defer func() { <-a.websocketSlots }()
	default:
		http.Error(w, "websocket subscriber budget exhausted", 429)
		return
	}
	p, info, e := a.checkSession(r.Context(), r.PathValue("id"))
	if e != nil {
		reply(w, nil, e)
		return
	}
	up := websocket.Upgrader{ReadBufferSize: 4096, WriteBufferSize: 4096, EnableCompression: false, CheckOrigin: func(r *http.Request) bool {
		return strings.TrimRight(r.Header.Get("Origin"), "/") == strings.TrimRight(a.Config.PublicURL, "/")
	}}
	ws, e := up.Upgrade(w, r, nil)
	if e != nil {
		return
	}
	defer ws.Close()
	ws.SetReadLimit(128 << 10)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	id := info.ID
	owner := p.ID + ":ws:" + newID()
	out := make(chan any, 8)
	enqueue := func(v any) bool {
		select {
		case out <- v:
			return true
		case <-ctx.Done():
			return false
		case <-time.After(5 * time.Second):
			cancel()
			return false
		}
	}
	cursor, _ := strconv.ParseInt(r.URL.Query().Get("cursor"), 10, 64)
	if cursor < 0 {
		cursor = 0
	}
	_ = enqueue(map[string]any{"type": "status", "session": info, "writer_id": owner, "state": info.State, "writable": info.Owner == owner && time.Now().Before(info.LeaseUntil)})
	go func() {
		defer cancel()
		for {
			var msg struct {
				Type       string `json:"type"`
				Data       string `json:"data"`
				DataBase64 string `json:"data_base64"`
				Action     string `json:"action"`
				Cols       int    `json:"cols"`
				Rows       int    `json:"rows"`
			}
			if e := ws.ReadJSON(&msg); e != nil {
				return
			}
			if !a.Auth.OwnerAllowed(p.ID, "shell", info.HostID) {
				return
			}
			var err error
			switch msg.Type {
			case "input":
				data := msg.Data
				if msg.DataBase64 != "" {
					decoded, de := base64.StdEncoding.DecodeString(msg.DataBase64)
					if de != nil {
						err = de
						break
					}
					data = string(decoded)
				}
				err = a.SSH.WriteShell(id, owner, data)
			case "resize":
				_, err = a.SSH.ControlShell(ctx, id, owner, "resize", msg.Cols, msg.Rows)
			case "control":
				action := msg.Action
				if action == "reconnect" {
					action = "recover"
				}
				if action == "snapshot" {
					action = "redraw"
				}
				if action == "takeover" && !p.Admin {
					action = "acquire"
				}
				s, e := a.SSH.ControlShell(ctx, id, owner, action, msg.Cols, msg.Rows)
				err = e
				_ = enqueue(map[string]any{"type": "status", "session": s, "state": s.State, "writer_id": owner, "writable": s.Owner == owner && time.Now().Before(s.LeaseUntil)})
			case "ping":
				_ = enqueue(map[string]any{"type": "pong"})
			default:
				continue
			}
			if err != nil {
				_ = enqueue(map[string]any{"type": "error", "error": errorInfo(err)})
			}
		}
	}()
	go func() {
		defer cancel()
		if info.Tmux {
			cursor = info.Cursor
			_ = enqueue(map[string]any{"type": "snapshot", "data": "\x1b[2J\x1b[H", "cursor": cursor})
			_ = a.SSH.RedrawShell(ctx, id)
		}
		for {
			if !a.Auth.OwnerAllowed(p.ID, "shell", info.HostID) {
				return
			}
			res, e := a.SSH.ReadShell(ctx, id, cursor, 32<<10, 15*time.Second)
			if e != nil {
				_ = enqueue(map[string]any{"type": "error", "error": errorInfo(e)})
				return
			}
			if len(res.Data) > 0 || res.Gap {
				if !enqueue(map[string]any{"type": "output", "data_base64": base64.StdEncoding.EncodeToString(res.Data), "cursor": res.NextCursor, "truncated": res.Truncated, "gap": res.Gap, "start_cursor": res.StartCursor}) {
					return
				}
				cursor = res.NextCursor
			}
			s, e := a.SSH.Shell(id)
			if e != nil {
				return
			}
			if !enqueue(map[string]any{"type": "status", "session": s, "state": s.State, "writer_id": owner, "writable": s.Owner == owner && time.Now().Before(s.LeaseUntil)}) {
				return
			}
			if s.State == "closed" || s.State == "exited" || s.State == "lost" || s.State == "failed" {
				return
			}
			// A detached/reconnecting tmux stream has no writer. ReadShell
			// returns immediately in that state. Avoid a status-only busy loop.
			if s.State != "connected" && !res.Truncated {
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Second):
				}
			}
		}
	}()
	defer func() {
		// Passive viewers and writers displaced by a takeover have no lease
		// to release. ControlShell still checks ownership under the lock.
		if s, err := a.SSH.Shell(id); err == nil && s.Owner == owner && time.Now().Before(s.LeaseUntil) {
			_, _ = a.SSH.ControlShell(context.Background(), id, owner, "release", 0, 0)
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case msg := <-out:
			_ = ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if e = ws.WriteJSON(msg); e != nil {
				return
			}
		}
	}
}
