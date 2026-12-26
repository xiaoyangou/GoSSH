package service

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"cloudssh/internal/auth"
	"cloudssh/internal/webassets"
)

func reply(w http.ResponseWriter, v any, e error) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if e != nil {
		err := errorInfo(e)
		status := 400
		switch err.Code {
		case "FORBIDDEN":
			status = 403
		case "UNAUTHENTICATED":
			status = 401
		case "NOT_FOUND":
			status = 404
		case "CONFLICT", "INPUT_LOCKED", "VERSION_REQUIRED":
			status = 409
		case "BUSY", "QUOTA_EXCEEDED":
			status = 429
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": err})
		return
	}
	_ = json.NewEncoder(w).Encode(v)
}
func decode(r *http.Request, v any) error {
	defer r.Body.Close()
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		return e
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return errors.New("multiple JSON values are not permitted")
	}
	return nil
}
func listInput(r *http.Request) Input {
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	return Input{Action: "list", Offset: int64(offset), Limit: limit}
}
func (a *App) Handler() http.Handler {
	if a.handler != nil {
		return a.handler
	}
	mux := http.NewServeMux()
	a.Auth.Register(mux)
	api := http.NewServeMux()
	api.HandleFunc("GET /api/hosts", func(w http.ResponseWriter, r *http.Request) {
		h, e := a.Hosts()
		reply(w, map[string]any{"hosts": h}, e)
	})
	api.HandleFunc("POST /api/hosts", func(w http.ResponseWriter, r *http.Request) {
		var h Host
		e := decode(r, &h)
		if e == nil {
			h, e = a.SaveHost(h, false)
		}
		reply(w, h, e)
	})
	api.HandleFunc("PATCH /api/hosts/{id}", func(w http.ResponseWriter, r *http.Request) {
		h, e := a.hostRaw(r.PathValue("id"))
		if e != nil {
			reply(w, nil, e)
			return
		}
		var fields map[string]json.RawMessage
		if e = decode(r, &fields); e != nil {
			reply(w, nil, e)
			return
		}
		old := asObject(h)
		for k, b := range fields {
			if k == "encrypted_credentials" || k == "fingerprint" || k == "id" {
				continue
			}
			var v any
			if e = json.Unmarshal(b, &v); e != nil {
				break
			}
			old[k] = v
		}
		if e == nil {
			e = json.Unmarshal(marshal(old), &h)
		}
		if e == nil {
			h.ID = r.PathValue("id")
			h, e = a.SaveHost(h, true)
		}
		reply(w, h, e)
	})
	api.HandleFunc("DELETE /api/hosts/{id}", func(w http.ResponseWriter, r *http.Request) {
		e := a.DeleteHost(r.PathValue("id"))
		reply(w, map[string]any{"state": "deleted"}, e)
	})
	// Keep credential display behind RequireWeb, outside the MCP dispatcher.
	api.HandleFunc("POST /api/hosts/{id}/credential/reveal", a.revealHostCredential)
	api.HandleFunc("POST /api/hosts/{id}/probe", func(w http.ResponseWriter, r *http.Request) {
		x, e := a.SSH.Probe(r.Context(), r.PathValue("id"))
		reply(w, x, e)
	})
	api.HandleFunc("POST /api/hosts/{id}/trust", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Fingerprint string `json:"fingerprint"`
		}
		e := decode(r, &in)
		if e == nil {
			e = a.TrustHost(r.Context(), r.PathValue("id"), in.Fingerprint)
		}
		p, _ := principal(r.Context())
		a.audit(p.ID, "host.trust", r.PathValue("id"), "reviewed")
		reply(w, map[string]any{"state": "trusted"}, e)
	})
	api.HandleFunc("POST /api/hosts/{id}/connect", func(w http.ResponseWriter, r *http.Request) {
		e := a.SSH.StartConnect(r.PathValue("id"))
		reply(w, map[string]any{"state": "connecting"}, e)
	})
	api.HandleFunc("POST /api/hosts/{id}/disconnect", func(w http.ResponseWriter, r *http.Request) {
		e := a.SSH.Disconnect(r.PathValue("id"))
		reply(w, map[string]any{"state": "disconnected"}, e)
	})
	api.HandleFunc("POST /api/hosts/import", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Text   string `json:"text"`
			Format string `json:"format"`
		}
		e := decode(r, &in)
		if e != nil {
			reply(w, nil, e)
			return
		}
		if in.Format == "known_hosts" {
			v, e := a.ImportKnownHosts(r.Context(), in.Text)
			reply(w, v, e)
			return
		}
		hs, notes, e := a.ImportHosts(in.Text, in.Format)
		reply(w, map[string]any{"hosts": hs, "warnings": notes}, e)
	})
	api.HandleFunc("GET /api/hosts/export", func(w http.ResponseWriter, r *http.Request) {
		hs, e := a.Hosts()
		w.Header().Set("Content-Disposition", `attachment; filename="cloudssh-hosts.json"`)
		reply(w, map[string]any{"format": "cloudssh-hosts-v1", "hosts": hs, "credentials_included": false}, e)
	})
	api.HandleFunc("GET /api/auth-challenges", func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]any{"challenges": a.SSH.AuthChallenges()}, nil)
	})
	api.HandleFunc("POST /api/auth-challenges/{id}", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Answers []string `json:"answers"`
		}
		e := decode(r, &in)
		if e == nil {
			e = a.SSH.AnswerAuth(r.PathValue("id"), in.Answers)
		}
		reply(w, map[string]any{"state": "submitted"}, e)
	})
	api.HandleFunc("GET /api/sessions", func(w http.ResponseWriter, r *http.Request) {
		v, e := a.Execute(r.Context(), "shell_control", listInput(r))
		reply(w, v, e)
	})
	api.HandleFunc("POST /api/sessions", func(w http.ResponseWriter, r *http.Request) { a.operation(w, r, "shell_open") })
	api.HandleFunc("POST /api/sessions/{id}/control", func(w http.ResponseWriter, r *http.Request) {
		var in Input
		e := decode(r, &in)
		if e != nil {
			reply(w, nil, e)
			return
		}
		in.SessionID = r.PathValue("id")
		v, e := a.Execute(r.Context(), "shell_control", in)
		reply(w, v, e)
	})
	api.HandleFunc("GET /api/sessions/{id}/ws", a.websocket)
	api.HandleFunc("POST /api/exec", func(w http.ResponseWriter, r *http.Request) { a.operation(w, r, "exec") })
	api.HandleFunc("GET /api/jobs", func(w http.ResponseWriter, r *http.Request) {
		v, e := a.Execute(r.Context(), "jobs", listInput(r))
		reply(w, v, e)
	})
	api.HandleFunc("GET /api/jobs/{id}", func(w http.ResponseWriter, r *http.Request) {
		in := Input{JobID: r.PathValue("id"), Action: "status"}
		q := r.URL.Query()
		if q.Has("stream") {
			in.Action = "read"
			in.Stream = q.Get("stream")
			in.Cursor, _ = strconv.ParseInt(q.Get("cursor"), 10, 64)
			in.Limit, _ = strconv.Atoi(q.Get("limit"))
			in.Search = q.Get("search")
			in.Tail = q.Get("tail") == "true"
		}
		v, e := a.Execute(r.Context(), "jobs", in)
		reply(w, v, e)
	})
	api.HandleFunc("GET /api/jobs/{id}/log", func(w http.ResponseWriter, r *http.Request) {
		if _, _, e := a.checkJob(r.Context(), r.PathValue("id")); e != nil {
			reply(w, nil, e)
			return
		}
		stream := r.URL.Query().Get("stream")
		if stream == "" {
			stream = "stdout"
		}
		if stream != "stdout" && stream != "stderr" {
			reply(w, nil, errors.New("invalid stream"))
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="job-log.txt"`)
		_ = a.SSH.CopyJobLog(r.Context(), r.PathValue("id"), stream, w)
	})
	api.HandleFunc("POST /api/jobs/{id}/{action}", func(w http.ResponseWriter, r *http.Request) {
		v, e := a.Execute(r.Context(), "jobs", Input{JobID: r.PathValue("id"), Action: r.PathValue("action")})
		reply(w, v, e)
	})
	for _, op := range []string{"list", "read", "write", "patch", "manage", "transfer"} {
		op := op
		api.HandleFunc("POST /api/fs/"+op, func(w http.ResponseWriter, r *http.Request) {
			if op == "read" {
				var in FSInput
				e := decode(r, &in)
				if e != nil {
					reply(w, nil, e)
					return
				}
				v, e := a.FSRead(r.Context(), in, true)
				reply(w, v, e)
			} else if op == "write" {
				var in FSInput
				e := decode(r, &in)
				if e != nil {
					reply(w, nil, e)
					return
				}
				v, e := a.FSWrite(r.Context(), in)
				reply(w, v, e)
			} else {
				a.operation(w, r, "fs_"+op)
			}
		})
	}
	api.HandleFunc("GET /api/transfers", func(w http.ResponseWriter, r *http.Request) {
		v, e := a.Transfer(r.Context(), listInput(r))
		reply(w, v, e)
	})
	api.HandleFunc("GET /api/tunnels", func(w http.ResponseWriter, r *http.Request) {
		v, e := a.Execute(r.Context(), "tunnel", listInput(r))
		reply(w, v, e)
	})
	api.HandleFunc("POST /api/tunnels", func(w http.ResponseWriter, r *http.Request) { a.operation(w, r, "tunnel") })
	api.HandleFunc("GET /api/snippets", func(w http.ResponseWriter, r *http.Request) {
		rows, e := a.DB.Page("snippets", 0, 1000)
		reply(w, map[string]any{"snippets": rows}, e)
	})
	api.HandleFunc("GET /api/snippets/export", func(w http.ResponseWriter, r *http.Request) {
		rows, e := a.DB.Page("snippets", 0, 1000)
		w.Header().Set("Content-Disposition", `attachment; filename="cloudssh-snippets.json"`)
		reply(w, map[string]any{"snippets": rows}, e)
	})
	api.HandleFunc("POST /api/snippets/import", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Snippets []Snippet `json:"snippets"`
		}
		if e := decode(r, &in); e != nil {
			reply(w, nil, e)
			return
		}
		if len(in.Snippets)+a.DB.Count("snippets") > 1000 {
			reply(w, nil, errors.New("snippet quota reached"))
			return
		}
		for _, sn := range in.Snippets {
			if len(sn.Name) == 0 || len(sn.Name) > 128 || len(sn.Command) > 64<<10 || len(sn.Group) > 128 {
				reply(w, nil, errors.New("invalid snippet"))
				return
			}
		}
		for i := range in.Snippets {
			in.Snippets[i].ID = newID()
			if e := a.DB.Put("snippets", in.Snippets[i].ID, in.Snippets[i]); e != nil {
				reply(w, nil, e)
				return
			}
		}
		reply(w, map[string]any{"snippets": in.Snippets}, nil)
	})
	api.HandleFunc("POST /api/snippets", a.saveSnippet)
	api.HandleFunc("PATCH /api/snippets/{id}", a.saveSnippet)
	api.HandleFunc("DELETE /api/snippets/{id}", func(w http.ResponseWriter, r *http.Request) {
		e := a.DB.Delete("snippets", r.PathValue("id"))
		reply(w, map[string]any{"state": "deleted"}, e)
	})
	api.HandleFunc("GET /api/audit", func(w http.ResponseWriter, r *http.Request) {
		cursor, _ := strconv.ParseInt(r.URL.Query().Get("cursor"), 10, 64)
		events, e := a.DB.AuditPage(cursor, 200)
		reply(w, map[string]any{"events": events}, e)
	})
	api.HandleFunc("GET /api/metrics", func(w http.ResponseWriter, r *http.Request) { reply(w, a.Metrics(), nil) })
	api.HandleFunc("GET /api/mcp/info", func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]any{"url": strings.TrimRight(a.Config.PublicURL, "/") + "/mcp", "transport": "Streamable HTTP", "oauth": true, "protocol_sdk": "official-go-v1.9.0", "tools": ToolSchemas(), "chatgpt_file_reference": "implemented; actual client not verified", "chatgpt_library_write": "not available to generic MCP; use short-lived download URL or CLI"}, nil)
	})
	api.HandleFunc("GET /api/settings", func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]any{"version": Version, "commit": Commit, "public_url": a.Config.PublicURL, "max_sessions": a.Config.MaxSessions, "max_jobs": a.Config.MaxJobs, "max_transfers": a.Config.MaxTransfers, "history_enabled": a.Config.HistoryEnabled, "audit_enabled": a.Config.AuditEnabled}, nil)
	})
	mux.Handle("/api/", a.Auth.RequireWeb(api))
	mux.Handle("/mcp", a.MCPHandler())
	mux.Handle("/data/", a.Transfers)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]any{"status": "ok", "version": Version}, nil)
	})
	mux.Handle("/", webassets.Handler())
	a.handler = a.transportGuard(mux)
	return a.handler
}
func (a *App) operation(w http.ResponseWriter, r *http.Request, name string) {
	var in Input
	e := decode(r, &in)
	if e != nil {
		reply(w, nil, e)
		return
	}
	v, e := a.Execute(r.Context(), name, in)
	reply(w, v, e)
}

type Snippet struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Group       string `json:"group"`
	Command     string `json:"command"`
	Description string `json:"description,omitempty"`
}

func (a *App) saveSnippet(w http.ResponseWriter, r *http.Request) {
	var s Snippet
	e := decode(r, &s)
	if e == nil {
		if len(s.Name) == 0 || len(s.Name) > 128 || len(s.Command) > 64<<10 || len(s.Group) > 128 {
			e = errors.New("invalid snippet")
		}
	}
	if e == nil {
		if r.PathValue("id") != "" {
			s.ID = r.PathValue("id")
		} else {
			s.ID = newID()
			if a.DB.Count("snippets") >= 1000 {
				e = errors.New("snippet quota reached")
			}
		}
	}
	if e == nil {
		e = a.DB.Put("snippets", s.ID, s)
	}
	reply(w, s, e)
}

var _ = auth.ErrDenied
