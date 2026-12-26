package service

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"

	"cloudssh/internal/auth"
	"cloudssh/internal/sshcore"
	"cloudssh/internal/transfer"
)

type FileReference struct {
	DownloadURL string `json:"download_url"`
	FileID      string `json:"file_id"`
	MIMEType    string `json:"mime_type,omitempty"`
	FileName    string `json:"file_name,omitempty"`
}
type Input struct {
	State           string            `json:"state,omitempty"`
	HostID          string            `json:"host_id,omitempty"`
	Action          string            `json:"action,omitempty"`
	Command         string            `json:"command,omitempty"`
	Cwd             string            `json:"cwd,omitempty"`
	Env             map[string]string `json:"env,omitempty"`
	Stdin           string            `json:"stdin,omitempty"`
	TimeoutSeconds  int               `json:"timeout_seconds,omitempty"`
	WaitMS          int               `json:"wait_ms,omitempty"`
	Background      bool              `json:"background,omitempty"`
	IdempotencyKey  string            `json:"idempotency_key,omitempty"`
	SessionID       string            `json:"session_id,omitempty"`
	JobID           string            `json:"job_id,omitempty"`
	PreviousJobID   string            `json:"previous_job_id,omitempty"`
	TicketID        string            `json:"ticket_id,omitempty"`
	ID              string            `json:"id,omitempty"`
	Cols            int               `json:"cols,omitempty"`
	Rows            int               `json:"rows,omitempty"`
	Tmux            bool              `json:"tmux,omitempty"`
	Name            string            `json:"name,omitempty"`
	Text            string            `json:"text,omitempty"`
	Key             string            `json:"key,omitempty"`
	Cursor          int64             `json:"cursor,omitempty"`
	Limit           int               `json:"limit,omitempty"`
	Stream          string            `json:"stream,omitempty"`
	Search          string            `json:"search,omitempty"`
	Tail            bool              `json:"tail,omitempty"`
	Path            string            `json:"path,omitempty"`
	Offset          int64             `json:"offset,omitempty"`
	ExpectedVersion string            `json:"expected_version,omitempty"`
	DataBase64      string            `json:"data_base64,omitempty"`
	Target          string            `json:"target,omitempty"`
	Mode            string            `json:"mode,omitempty"`
	Hidden          bool              `json:"hidden,omitempty"`
	Append          bool              `json:"append,omitempty"`
	CreateOnly      bool              `json:"create_only,omitempty"`
	Old             string            `json:"old,omitempty"`
	New             string            `json:"new,omitempty"`
	Count           int               `json:"count,omitempty"`
	SourceHost      string            `json:"source_host,omitempty"`
	SourcePath      string            `json:"source_path,omitempty"`
	TargetHost      string            `json:"target_host,omitempty"`
	TargetPath      string            `json:"target_path,omitempty"`
	Size            int64             `json:"size,omitempty"`
	SHA256          string            `json:"sha256,omitempty"`
	File            *FileReference    `json:"file,omitempty"`
	URL             string            `json:"url,omitempty"`
	Kind            string            `json:"kind,omitempty"`
	Listen          string            `json:"listen,omitempty"`
	AllowPublic     bool              `json:"allow_public,omitempty"`
	ClientIDs       []string          `json:"client_ids,omitempty"`
	SourceCIDRs     []string          `json:"source_cidrs,omitempty"`
}

// Connectors with an older cached schema may only have the action field.
// Accept only a list and known filters; never change an operation into a write.
func (in *Input) listFilters() error {
	qs, ok := strings.CutPrefix(in.Action, "list?")
	if !ok {
		return nil
	}
	fields, err := url.ParseQuery(qs)
	invalid := &transfer.Error{Code: "INVALID_ARGUMENT", Message: "use list?host_id=...&state=... with nonempty, nonduplicated filters"}
	if err != nil || len(fields) == 0 {
		return invalid
	}
	for key, values := range fields {
		if len(values) != 1 || values[0] == "" || len(values[0]) > 256 {
			return invalid
		}
		switch key {
		case "host_id":
			if in.HostID != "" {
				return invalid
			}
			in.HostID = values[0]
		case "state":
			if in.State != "" {
				return invalid
			}
			in.State = values[0]
		default:
			return invalid
		}
	}
	in.Action = "list"
	return nil
}

func (in Input) matches(host, state string) bool {
	return (in.HostID == "" || in.HostID == host) && (in.State == "" || in.State == state)
}
func (in Input) fs() FSInput {
	return FSInput{HostID: in.HostID, Path: in.Path, Offset: in.Offset, Limit: in.Limit, Text: in.Text, DataBase64: in.DataBase64, ExpectedVersion: in.ExpectedVersion, Action: in.Action, Target: in.Target, Mode: in.Mode, Hidden: in.Hidden, Search: in.Search, Append: in.Append, CreateOnly: in.CreateOnly, Old: in.Old, New: in.New, Count: in.Count}
}
func boundedWait(ms int) time.Duration {
	if ms < 0 {
		ms = 0
	}
	if ms > 30000 {
		ms = 30000
	}
	return time.Duration(ms) * time.Millisecond
}
func readLimit(v int) int {
	if v <= 0 || v > 32768 {
		return 32768
	}
	return v
}
func (a *App) Execute(ctx context.Context, name string, in Input) (result any, err error) {
	p, e := principal(ctx)
	if e != nil {
		return nil, e
	}
	defer func() {
		outcome := "succeeded"
		if err != nil {
			outcome = errorInfo(err).Code
		}
		a.audit(p.ID, "tool."+name, in.HostID, outcome)
	}()
	if name == "jobs" || name == "shell_control" {
		if err := in.listFilters(); err != nil {
			return nil, err
		}
	}
	// Share the same blocking budget as foreground exec. Exhaustion returns
	// an ordinary status/output page, never an ambiguous command failure.
	if in.WaitMS > 0 && (name == "shell_read" || name == "jobs" && (in.Action == "wait" || in.Action == "read")) && a.longWaiters != nil {
		select {
		case a.longWaiters <- struct{}{}:
			defer func() { <-a.longWaiters }()
		default:
			in.WaitMS = 0
			defer func() {
				if err == nil {
					out := asObject(result)
					out["wait_deferred"] = true
					out["retry_after_ms"] = 500
					result = out
				}
			}()
		}
	}
	switch name {
	case "hosts":
		if in.Action == "connect" {
			if _, e = checked(ctx, "shell", in.HostID); e != nil {
				return nil, e
			}
			e = a.SSH.StartConnect(in.HostID)
			return map[string]any{"host_id": in.HostID, "state": "connecting"}, e
		}
		if e = p.Check("hosts:read", ""); e != nil {
			return nil, e
		}
		hs, e := a.Hosts()
		if e != nil {
			return nil, e
		}
		allowed := []Host{}
		for _, h := range hs {
			if p.Check("hosts:read", h.ID) == nil {
				h.HasCredential = false
				h.AuthType = ""
				allowed = append(allowed, h)
			}
		}
		return pageResult("hosts", allowed, in.Offset, in.Limit), nil
	case "exec":
		if in.PreviousJobID != "" {
			_, old, e := a.checkJob(ctx, in.PreviousJobID)
			if e != nil {
				return nil, e
			}
			if old.HostID != in.HostID {
				return nil, errors.New("retry must use the same authorized host")
			}
			if old.State == "running" || old.State == "queued" || old.State == "connecting" {
				return nil, errors.New("original job is still running; do not duplicate side effects")
			}
		}
		if e = p.Check("exec", in.HostID); e != nil {
			return nil, e
		}
		timeout := in.TimeoutSeconds
		if timeout == 0 {
			timeout = 3600
		}
		if timeout < 1 || timeout > 86400 {
			return nil, errors.New("timeout_seconds must be 1..86400")
		}
		j, e := a.SSH.StartExec(ctx, sshcore.ExecOptions{HostID: in.HostID, Owner: p.ID, Command: in.Command, Cwd: in.Cwd, Env: in.Env, Stdin: in.Stdin, Timeout: time.Duration(timeout) * time.Second, PreviousJobID: in.PreviousJobID, IdempotencyKey: in.IdempotencyKey})
		if e != nil {
			return nil, e
		}
		deduplicated := j.Deduplicated
		metadataWarning := ""
		a.touchHost(in.HostID)
		// Preserve request slots for submissions, cancellation and inspection.
		// Under pressure return the accepted job ID rather than blocking ingress.
		deferredWait := false
		if !in.Background && a.longWaiters != nil {
			select {
			case a.longWaiters <- struct{}{}:
				defer func() { <-a.longWaiters }()
			default:
				deferredWait = true
			}
		}
		if !in.Background && !deferredWait {
			wait := in.WaitMS
			if wait == 0 {
				wait = 1000
			}
			waited, waitErr := a.SSH.WaitJob(ctx, j.ID, boundedWait(wait))
			// A cancelled HTTP wait cannot turn a submitted job into a failed submission.
			if waited.ID != "" {
				j = waited
			}
			if waitErr != nil {
				metadataWarning = "job accepted; wait interrupted, inspect jobs status using job_id"
			}
		}
		result := a.execOutput(ctx, j, readLimit(in.Limit))
		result["deduplicated"] = deduplicated
		if j.PreviousJobID != "" {
			result["previous_job_id"] = j.PreviousJobID
		}
		if p.Check("jobs", in.HostID) != nil && (j.State == "running" || j.State == "queued" || j.State == "connecting") {
			result["poll_warning"] = "jobs permission required to retrieve the final result; do not resubmit this command"
		}
		if deferredWait {
			result["wait_deferred"] = true
			result["retry_after_ms"] = 500
		}
		result["jobs_outstanding"], result["jobs_capacity"] = a.SSH.JobCapacity()
		if metadataWarning != "" {
			result["metadata_warning"] = metadataWarning
		}
		return result, nil
	case "shell_open":
		if in.SessionID != "" {
			_, s, e := a.checkSession(ctx, in.SessionID)
			if e != nil {
				return nil, e
			}
			in.HostID = s.HostID
		}
		if e = p.Check("shell", in.HostID); e != nil {
			return nil, e
		}
		s, e := a.SSH.OpenShell(ctx, sshcore.ShellOptions{HostID: in.HostID, Owner: p.ID, Name: in.Name, Cols: in.Cols, Rows: in.Rows, Tmux: in.Tmux, SessionID: in.SessionID})
		if e != nil {
			return nil, e
		}
		a.touchHost(s.HostID)
		if in.SessionID == "" {
			if e = a.DB.Put("session_access", s.ID, sessionAccess{Creator: p.ID}); e != nil {
				_, _ = a.SSH.ControlShell(ctx, s.ID, p.ID, "close", 0, 0)
				return nil, e
			}
		}
		return s, nil
	case "shell_read":
		_, s, e := a.checkSession(ctx, in.SessionID)
		if e != nil {
			return nil, e
		}
		if in.Tail {
			in.Cursor = s.Cursor - int64(readLimit(in.Limit))
			if in.Cursor < 0 {
				in.Cursor = 0
			}
		}
		r, e := readTextWindow(in, func(cursor int64, limit int, wait time.Duration) (sshcore.ReadResult, error) {
			return a.SSH.ReadShell(ctx, in.SessionID, cursor, limit, wait)
		})
		if in.Search != "" {
			r.Text = filterLines(r.Text, in.Search)
		}
		return r, e
	case "shell_write":
		if _, _, e = a.checkSession(ctx, in.SessionID); e != nil {
			return nil, e
		}
		text := in.Text
		if in.Key != "" {
			keys := map[string]string{"CTRL_C": "\x03", "CTRL_D": "\x04", "CTRL_Z": "\x1a", "ESC": "\x1b", "TAB": "\t", "ENTER": "\r", "UP": "\x1b[A", "DOWN": "\x1b[B", "RIGHT": "\x1b[C", "LEFT": "\x1b[D"}
			var ok bool
			text, ok = keys[strings.ToUpper(in.Key)]
			if !ok {
				return nil, errors.New("unsupported key")
			}
		}
		if len(text) > 64<<10 {
			return nil, errors.New("input exceeds 64 KiB")
		}
		if e = a.SSH.WriteShell(in.SessionID, p.ID, text); e != nil {
			return nil, e
		}
		s, e := a.SSH.Shell(in.SessionID)
		return s, e
	case "shell_control":
		if in.Action == "list" {
			out := []sshcore.ShellInfo{}
			for _, s := range a.SSH.Shells() {
				if in.matches(s.HostID, s.State) && a.sessionAllowed(p, s) == nil {
					out = append(out, s)
				}
			}
			return pageResult("sessions", out, in.Offset, in.Limit), nil
		}
		_, s, e := a.checkSession(ctx, in.SessionID)
		if e != nil {
			return nil, e
		}
		action := in.Action
		if action == "reconnect" {
			action = "recover"
		}
		if action == "snapshot" {
			action = "redraw"
		}
		if !p.Admin && (action == "takeover" || action == "pause") {
			if s.Owner != p.ID && s.Owner != "" && time.Now().Before(s.LeaseUntil) {
				return nil, &transfer.Error{Code: "INPUT_LOCKED", Message: "a different writer owns this session; ask the web administrator to share or release it"}
			}
			action = "acquire"
		}
		if action == "share" {
			if !p.Admin {
				return nil, auth.ErrDenied
			}
			var access sessionAccess
			if e = a.DB.Get("session_access", s.ID, &access); e != nil {
				return nil, e
			}
			for _, id := range in.ClientIDs {
				c, e := a.Auth.ClientPolicy(id)
				if e != nil || !c.Approved {
					return nil, errors.New("cannot share with unknown or unapproved client")
				}
			}
			access.SharedWith = in.ClientIDs
			return map[string]any{"session_id": s.ID, "shared_with": in.ClientIDs}, a.DB.Put("session_access", s.ID, access)
		}
		if action == "rename" {
			e = a.SSH.RenameShell(s.ID, in.Name)
			return map[string]any{"session_id": s.ID, "name": in.Name}, e
		}
		if action == "delete" {
			e = a.SSH.DeleteShell(s.ID)
			if e == nil {
				e = a.DB.Delete("session_access", s.ID)
			}
			return map[string]any{"state": "deleted"}, e
		}
		return a.SSH.ControlShell(ctx, in.SessionID, p.ID, action, in.Cols, in.Rows)
	case "jobs":
		if in.Action == "list" || in.Action == "" {
			out := []sshcore.JobInfo{}
			for _, j := range a.SSH.Jobs() {
				if in.matches(j.HostID, j.State) && jobAllowed(p, j) == nil {
					out = append(out, j)
				}
			}
			return pageResult("jobs", out, in.Offset, in.Limit), nil
		}
		_, j, e := a.checkJob(ctx, in.JobID)
		if e != nil {
			return nil, e
		}
		switch in.Action {
		case "status":
			return j, nil
		case "wait":
			return a.SSH.WaitJob(ctx, j.ID, boundedWait(in.WaitMS))
		case "cancel":
			return a.SSH.CancelJob(j.ID)
		case "delete":
			e = a.SSH.DeleteJob(j.ID)
			return map[string]any{"state": "deleted"}, e
		case "read":
			if in.Tail {
				end := j.StdoutCursor
				if in.Stream == "stderr" {
					end = j.StderrCursor
				}
				in.Cursor = end - int64(readLimit(in.Limit))
				if in.Cursor < 0 {
					in.Cursor = 0
				}
			}
			r, e := readTextWindow(in, func(cursor int64, limit int, wait time.Duration) (sshcore.ReadResult, error) {
				return a.SSH.ReadJob(ctx, j.ID, in.Stream, cursor, limit, wait)
			})
			if in.Search != "" {
				r.Text = filterLines(r.Text, in.Search)
			}
			return r, e
		case "retry":
			return nil, &transfer.Error{Code: "REPLAY_REQUIRES_COMMAND", Message: "commands and stdin are not retained; submit exec explicitly with a new idempotency key"}
		default:
			return nil, errors.New("unsupported jobs action")
		}
	case "fs_list":
		return a.FSList(ctx, in.fs())
	case "fs_read":
		return a.FSRead(ctx, in.fs(), false)
	case "fs_write":
		if len(in.Text) > 32<<10 || len(in.DataBase64) > 44<<10 {
			return nil, errors.New("MCP file text limited to 32 KiB; use file transfer for larger data")
		}
		return a.FSWrite(ctx, in.fs())
	case "fs_patch":
		return a.FSPatch(ctx, in.fs())
	case "fs_manage":
		return a.FSManage(ctx, in.fs())
	case "fs_transfer":
		return a.Transfer(ctx, in)
	case "tunnel":
		if in.Action == "list" || in.Action == "" {
			out := []sshcore.TunnelInfo{}
			for _, t := range a.SSH.Tunnels() {
				if p.Check("tunnels", t.HostID) == nil && (p.Admin || t.Owner == p.ID) {
					out = append(out, t)
				}
			}
			return pageResult("tunnels", out, in.Offset, in.Limit), nil
		}
		if in.Action == "create" {
			if e = p.Check("tunnels", in.HostID); e != nil {
				return nil, e
			}
			if in.AllowPublic && !p.Admin {
				return nil, auth.ErrDenied
			}
			return a.SSH.OpenTunnel(ctx, sshcore.TunnelOptions{HostID: in.HostID, Owner: p.ID, Kind: in.Kind, Listen: in.Listen, Target: in.Target, AllowPublic: in.AllowPublic, SourceCIDRs: in.SourceCIDRs})
		}
		var t *sshcore.TunnelInfo
		for _, x := range a.SSH.Tunnels() {
			if x.ID == in.ID {
				v := x
				t = &v
			}
		}
		if t == nil {
			return nil, errors.New("tunnel not found")
		}
		if e = p.Check("tunnels", t.HostID); e != nil || !p.Admin && t.Owner != p.ID {
			return nil, auth.ErrDenied
		}
		switch in.Action {
		case "stop":
			_, e = a.SSH.StopTunnel(in.ID)
		case "delete":
			e = a.SSH.DeleteTunnel(in.ID)
		default:
			e = errors.New("unsupported tunnel action")
		}
		return map[string]any{"state": "stopped", "id": in.ID}, e
	default:
		return nil, errors.New("unknown tool")
	}
}
func filterLines(text, find string) string {
	lines := strings.Split(text, "\n")
	out := []string{}
	for _, s := range lines {
		if strings.Contains(s, find) {
			out = append(out, s)
		}
	}
	return strings.Join(out, "\n")
}
func (a *App) Transfer(ctx context.Context, in Input) (any, error) {
	p, e := principal(ctx)
	if e != nil {
		return nil, e
	}
	owner := auth.CapabilityOwner(p)
	id := in.TicketID
	if id == "" {
		id = in.ID
	}
	switch in.Action {
	case "list":
		ts := a.Transfers.List(owner, p.Admin)
		out := []transfer.Ticket{}
		for _, t := range ts {
			scope := "files:write"
			if t.Operation == "download" {
				scope = "files:read"
			}
			if p.Check(scope, t.HostID) == nil {
				out = append(out, t)
			}
		}
		return pageResult("transfers", out, in.Offset, in.Limit), nil
	case "download":
		if e = p.Check("files:read", in.HostID); e != nil {
			return nil, e
		}
		return a.Transfers.Download(ctx, owner, in.HostID, in.Path)
	case "upload":
		if e = p.Check("files:write", in.HostID); e != nil {
			return nil, e
		}
		return a.Transfers.Upload(ctx, owner, in.HostID, in.Path, in.Size, in.SHA256)
	case "copy":
		if e = p.Check("files:read", in.SourceHost); e != nil {
			return nil, e
		}
		if e = p.Check("files:write", in.TargetHost); e != nil {
			return nil, e
		}
		return a.Transfers.Copy(ctx, owner, in.SourceHost, in.SourcePath, in.TargetHost, in.TargetPath)
	case "from_url", "import":
		if e = p.Check("files:write", in.HostID); e != nil {
			return nil, e
		}
		u := in.URL
		if in.File != nil {
			if in.File.FileID == "" || in.File.DownloadURL == "" {
				return nil, errors.New("official file reference requires file_id and download_url")
			}
			u = in.File.DownloadURL
		}
		return a.Transfers.PullURL(ctx, owner, in.HostID, in.Path, u, in.SHA256, in.Size)
	default:
		t, e := a.Transfers.Get(id, owner, p.Admin)
		if e != nil {
			return nil, e
		}
		scope := "files:write"
		if t.Operation == "download" {
			scope = "files:read"
		}
		if e = p.Check(scope, t.HostID); e != nil {
			return nil, e
		}
		if t.SourceHost != "" {
			if e = p.Check("files:read", t.SourceHost); e != nil {
				return nil, e
			}
		}
		switch in.Action {
		case "status":
			return t, nil
		case "resume":
			return a.Transfers.Resume(ctx, id, owner, p.Admin, in.Size, in.SHA256)
		case "retry":
			return a.Transfers.Retry(ctx, id, owner, p.Admin)
		case "cancel":
			e = a.Transfers.Cancel(id, owner, p.Admin)
		case "pause":
			e = a.Transfers.Pause(id, owner, p.Admin)
		case "delete":
			e = a.Transfers.Remove(ctx, id, owner, p.Admin)
		default:
			e = errors.New("unsupported transfer action")
		}
		return map[string]any{"id": id, "action": in.Action}, e
	}
}
func errorInfo(e error) *transfer.Error {
	if e == nil {
		return nil
	}
	var se *sshcore.Error
	if errors.As(e, &se) {
		return &transfer.Error{Code: se.Code, Message: se.Message}
	}
	var te *transfer.Error
	if errors.As(e, &te) {
		return te
	}
	if errors.Is(e, auth.ErrDenied) {
		return &transfer.Error{Code: "FORBIDDEN", Message: "capability, host or resource ownership not authorized"}
	}
	if errors.Is(e, auth.ErrUnauthenticated) {
		return &transfer.Error{Code: "UNAUTHENTICATED", Message: "authentication required"}
	}
	if errors.Is(e, context.DeadlineExceeded) {
		return &transfer.Error{Code: "TIMEOUT", Message: "request deadline exceeded; submitted jobs may still be running"}
	}
	if errors.Is(e, context.Canceled) {
		return &transfer.Error{Code: "CANCELLED", Message: "request cancelled; inspect resource status"}
	}
	msg := e.Error()
	if strings.Contains(msg, "https://") || strings.Contains(msg, "Bearer") {
		msg = "operation failed; sensitive details redacted"
	}
	if len(msg) > 500 {
		msg = msg[:500]
	}
	return &transfer.Error{Code: "OPERATION_FAILED", Message: msg}
}
func asObject(v any) map[string]any {
	// Map responses already have the SDK's object shape. Avoid a JSON round trip
	// for output pages, which can contain two 32 KiB streams.
	if out, ok := v.(map[string]any); ok && out != nil {
		return out
	}
	b, _ := json.Marshal(v)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	if out == nil {
		out = map[string]any{"result": v}
	}
	return out
}

func pageResult[T any](key string, items []T, offset int64, limit int) map[string]any {
	if offset < 0 {
		offset = 0
	}
	if offset > int64(len(items)) {
		offset = int64(len(items))
	}
	if limit < 1 || limit > 100 {
		limit = 50
	}
	page := make([]T, 0, limit)
	size := 0
	for i := int(offset); i < len(items) && len(page) < limit; i++ {
		b, _ := json.Marshal(items[i])
		if size+len(b) > 24<<10 && len(page) > 0 {
			break
		}
		page = append(page, items[i])
		size += len(b)
	}
	next := offset + int64(len(page))
	return map[string]any{key: page, "next_cursor": next, "truncated": next < int64(len(items)), "total": len(items)}
}
