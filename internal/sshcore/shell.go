package sshcore

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

type shell struct {
	mu              sync.Mutex
	info            ShellInfo
	session         *ssh.Session
	input           io.WriteCloser
	log             *streamLog
	cancel          context.CancelFunc
	generation      uint64
	closing         bool
	recovering      bool
	confirmingClose bool
	deleted         bool
}

func (s *shell) snapshot() ShellInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.info
	v.HistoryStart, v.Cursor, v.LogError = s.log.snapshotBounds(v.Cursor, v.LogError)
	return v
}
func (m *Manager) Shells() []ShellInfo {
	m.mu.Lock()
	ss := make([]*shell, 0, len(m.shells))
	for _, s := range m.shells {
		ss = append(ss, s)
	}
	m.mu.Unlock()
	out := make([]ShellInfo, 0, len(ss))
	for _, s := range ss {
		out = append(out, s.snapshot())
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}
func (m *Manager) Shell(id string) (ShellInfo, error) {
	s, e := m.getShell(id)
	if e != nil {
		return ShellInfo{}, e
	}
	return s.snapshot(), nil
}
func (m *Manager) getShell(id string) (*shell, error) {
	m.mu.Lock()
	s := m.shells[id]
	m.mu.Unlock()
	if s == nil {
		return nil, problem("NOT_FOUND", "shell not found")
	}
	return s, nil
}

// Caller holds m.mu. New connections and manual reattachments reserve a live
// slot before dialing. Automatic reconnects retain their original slot.
func (m *Manager) activeShellsLocked() int {
	n := 0
	for _, s := range m.shells {
		s.mu.Lock()
		if s.session != nil || s.recovering || s.info.State == "connecting" || s.info.State == "reconnecting" || s.info.State == "connected" {
			n++
		}
		s.mu.Unlock()
	}
	return n
}

func (m *Manager) OpenShell(ctx context.Context, opt ShellOptions) (ShellInfo, error) {
	if opt.Owner == "" || len(opt.Owner) > 256 {
		return ShellInfo{}, problem("INVALID_ARGUMENT", "an authenticated owner is required")
	}
	if opt.SessionID != "" {
		m.mu.Lock()
		s := m.shells[opt.SessionID]
		if s == nil {
			m.mu.Unlock()
			return ShellInfo{}, problem("NOT_FOUND", "shell not found")
		}
		active := m.activeShellsLocked()
		s.mu.Lock()
		var err error
		switch {
		case s.deleted:
			err = problem("NOT_FOUND", "shell not found")
		case opt.HostID != "" && opt.HostID != s.info.HostID:
			s.mu.Unlock()
			m.mu.Unlock()
			return ShellInfo{}, problem("FORBIDDEN", "session belongs to a different host")
		case s.info.State == "connected":
			// Existing attachment does not require a new slot.
		case !s.info.Tmux || s.info.State == "closed" || s.info.State == "exited":
			err = problem("SHELL_LOST", "original shell is not recoverable; explicitly open a new shell")
		case s.confirmingClose || s.recovering || s.session != nil || s.info.State == "connecting":
			err = problem("BUSY", "shell recovery in progress")
		case m.closed || active >= m.cfg.MaxSessions:
			err = problem("RESOURCE_LIMIT", "terminal session limit reached")
		default:
			s.recovering = true
			s.closing = false
			s.info.Owner = opt.Owner
			s.info.LeaseUntil = time.Now().Add(m.cfg.LeaseDuration)
		}
		attached := s.info.State == "connected"
		s.mu.Unlock()
		m.mu.Unlock()
		if err != nil || attached {
			return s.snapshot(), err
		}
		err = m.attachShell(ctx, s, true)
		s.mu.Lock()
		s.recovering = false
		s.mu.Unlock()
		return s.snapshot(), err
	}
	cols, rows, err := validSize(opt.Cols, opt.Rows)
	if err != nil {
		return ShellInfo{}, err
	}
	if opt.HostID == "" {
		return ShellInfo{}, problem("INVALID_ARGUMENT", "host_id required")
	}
	id := randomID()
	name := opt.Name
	if name == "" {
		name = "Terminal"
	}
	if len(name) > 128 {
		return ShellInfo{}, problem("INVALID_ARGUMENT", "session name too long")
	}
	m.mu.Lock()
	if m.closed || m.activeShellsLocked() >= m.cfg.MaxSessions {
		m.mu.Unlock()
		return ShellInfo{}, problem("RESOURCE_LIMIT", "terminal session limit reached")
	}
	if len(m.shells) >= m.cfg.MaxShellRecords {
		m.mu.Unlock()
		return ShellInfo{}, problem("RESOURCE_LIMIT", "terminal history limit reached; archive eligible histories first")
	}
	l, err := m.shellLog(id, true)
	if err != nil {
		m.mu.Unlock()
		return ShellInfo{}, err
	}
	s := &shell{info: ShellInfo{ID: id, HostID: opt.HostID, Name: name, State: "connecting", Tmux: opt.Tmux, Cols: cols, Rows: rows, Owner: opt.Owner, LeaseUntil: time.Now().Add(m.cfg.LeaseDuration), CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}, log: l}
	if opt.Tmux {
		s.info.TmuxName = "cloudssh_" + id
	}
	initial := s.info
	m.shells[id] = s
	m.mu.Unlock()
	if err = m.save("shells", id, initial); err != nil {
		m.mu.Lock()
		delete(m.shells, id)
		m.mu.Unlock()
		l.Close()
		return ShellInfo{}, err
	}
	err = m.attachShell(ctx, s, false)
	if err != nil {
		s.mu.Lock()
		s.info.State = "failed"
		s.info.Error = err.Error()
		info := s.info
		s.mu.Unlock()
		_ = m.save("shells", id, info)
	}
	m.audit("shell_open", opt.HostID, id, opt.Owner, errorCode(err))
	return s.snapshot(), err
}
func (m *Manager) attachShell(ctx context.Context, s *shell, recovering bool) error {
	s.mu.Lock()
	hostID := s.info.HostID
	tmux := s.info.Tmux
	tmuxName := s.info.TmuxName
	cols, rows := s.info.Cols, s.info.Rows
	s.mu.Unlock()
	c, err := m.client(ctx, hostID)
	if err != nil {
		return err
	}
	if tmux {
		check, err := c.NewSession()
		if err != nil {
			return wrapped("CONNECT_FAILED", err)
		}
		cmd := "command -v tmux >/dev/null 2>&1"
		if recovering {
			cmd = "tmux has-session -t " + quote(tmuxName) + " 2>/dev/null"
		}
		err = runBounded(ctx, check, cmd, 10*time.Second)
		if err != nil {
			if recovering {
				s.mu.Lock()
				s.info.State = "lost"
				s.info.Error = "remote tmux session no longer exists; original shell was lost"
				info := s.info
				s.mu.Unlock()
				_ = m.save("shells", info.ID, info)
				return problem("SHELL_LOST", info.Error)
			}
			return problem("TMUX_UNAVAILABLE", "tmux is not installed on target; install it explicitly or open an ordinary shell")
		}
	}
	session, err := c.NewSession()
	if err != nil {
		return wrapped("CONNECT_FAILED", err)
	}
	if err = session.RequestPty("xterm-256color", rows, cols, ssh.TerminalModes{ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 14400, ssh.TTY_OP_OSPEED: 14400}); err != nil {
		session.Close()
		return wrapped("PTY_FAILED", err)
	}
	in, err := session.StdinPipe()
	if err != nil {
		session.Close()
		return err
	}
	session.Stdout = s.log
	session.Stderr = s.log
	if tmux {
		cmd := "exec tmux new-session -s " + quote(tmuxName)
		if recovering {
			cmd = "exec tmux attach-session -t " + quote(tmuxName)
		}
		err = session.Start(cmd)
	} else {
		err = session.Shell()
	}
	if err != nil {
		session.Close()
		return wrapped("SHELL_FAILED", err)
	}
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		session.Close()
		return problem("CANCELLED", "shell closed during connection")
	}
	s.session = session
	s.log.attached()
	s.input = in
	s.generation++
	generation := s.generation
	s.info.State = "connected"
	s.info.Error = ""
	s.info.UpdatedAt = time.Now().UTC()
	info := s.info
	s.mu.Unlock()
	if err = m.save("shells", info.ID, info); err != nil {
		session.Close()
		return err
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		session.Close()
		return problem("CLOSED", "gateway shutting down")
	}
	m.wg.Add(1)
	m.mu.Unlock()
	go m.waitShell(s, session, generation)
	return nil
}
func runBounded(ctx context.Context, s *ssh.Session, cmd string, timeout time.Duration) error {
	defer s.Close()
	done := make(chan error, 1)
	go func() { done <- s.Run(cmd) }()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case e := <-done:
		return e
	case <-ctx.Done():
		s.Close()
		<-done
		return ctx.Err()
	case <-timer.C:
		s.Close()
		<-done
		return context.DeadlineExceeded
	}
}
func (m *Manager) waitShell(s *shell, session *ssh.Session, generation uint64) {
	defer m.wg.Done()
	err := session.Wait()
	session.Close()
	s.mu.Lock()
	if generation != s.generation {
		s.mu.Unlock()
		return
	}
	s.log.cool()
	s.info.HistoryStart, s.info.Cursor, s.info.LogError = s.log.snapshotBounds(s.info.Cursor, s.info.LogError)
	s.session = nil
	s.input = nil
	s.info.UpdatedAt = time.Now().UTC()
	code := 0
	var ee *ssh.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitStatus()
	}
	if s.closing && (s.info.State == "recoverable" || s.info.State == "lost") {
		// An explicit detach retains its precise recoverability status.
	} else if s.closing {
		s.info.State = "closed"
		s.info.ExitCode = &code
	} else if m.ctx.Err() != nil {
		if s.info.Tmux {
			s.info.State = "recoverable"
			s.info.Error = "gateway stopped; remote tmux session must be verified on reattach"
		} else {
			s.info.State = "lost"
			s.info.Error = "gateway stopped; ordinary SSH shell was lost"
		}
	} else if err == nil || errors.As(err, &ee) {
		s.info.State = "exited"
		s.info.ExitCode = &code
	} else if s.info.Tmux {
		s.info.State = "recoverable"
		s.info.Error = "SSH transport lost; verifying tmux before recovery"
	} else {
		s.info.State = "lost"
		s.info.Error = "SSH transport lost; original shell cannot be recovered"
	}
	auto := s.info.State == "recoverable" && m.ctx.Err() == nil && !s.closing && !s.recovering
	if auto {
		s.recovering = true
	}
	info := s.info
	_ = m.save("shells", info.ID, info)
	s.mu.Unlock()
	m.audit("shell_state", info.HostID, info.ID, info.Owner, info.State)
	if auto {
		m.recoverShell(s)
	}
}
func (m *Manager) recoverShell(s *shell) {
	defer func() { s.mu.Lock(); s.recovering = false; s.mu.Unlock() }()
	for attempt := 0; attempt < m.cfg.ReconnectAttempts; attempt++ {
		shift := attempt
		if shift > 5 {
			shift = 5
		}
		delay := time.Duration(1<<shift) * time.Second
		// Random jitter avoids simultaneous reconnect storms after link loss.
		jitter := time.Duration(time.Now().UnixNano() % int64(delay/3+1))
		timer := time.NewTimer(delay + jitter)
		select {
		case <-timer.C:
		case <-m.ctx.Done():
			timer.Stop()
			return
		}
		s.mu.Lock()
		if s.closing || s.info.State == "lost" {
			s.mu.Unlock()
			return
		}
		s.info.State = "reconnecting"
		s.mu.Unlock()
		ctx, cancel := context.WithTimeout(m.ctx, m.cfg.AuthTimeout+m.cfg.ConnectTimeout)
		err := m.attachShell(ctx, s, true)
		cancel()
		if err == nil {
			return
		}
		s.mu.Lock()
		if s.info.State == "lost" {
			s.mu.Unlock()
			return
		}
		s.info.State = "recoverable"
		s.info.Error = err.Error()
		info := s.info
		s.mu.Unlock()
		_ = m.save("shells", info.ID, info)
		var e *Error
		if errors.As(err, &e) && (e.Code == "HOST_KEY_CHANGED" || e.Code == "HOST_KEY_UNTRUSTED" || e.Code == "AUTH_FAILED") {
			return
		}
	}
}
func (m *Manager) ReadShell(ctx context.Context, id string, cursor int64, limit int, wait time.Duration) (ReadResult, error) {
	s, err := m.getShell(id)
	if err != nil {
		return ReadResult{}, err
	}
	s.mu.Lock()
	state := s.info.State
	s.mu.Unlock()
	if state != "connected" {
		wait = 0
	}
	result, err := s.log.read(ctx, cursor, limit, wait)
	result.State = s.snapshot().State
	return result, err
}
func (m *Manager) WriteShell(id, owner, text string) error {
	if len(text) > 64<<10 {
		return problem("OUTPUT_LIMIT", "terminal input exceeds 64 KiB")
	}
	s, err := m.getShell(id)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.input == nil || s.info.State != "connected" {
		return problem("NOT_CONNECTED", "shell is not connected")
	}
	if owner == "" || s.info.Owner != owner || time.Now().After(s.info.LeaseUntil) {
		return problem("INPUT_LOCKED", "acquire the session input lease before writing")
	}
	s.info.LeaseUntil = time.Now().Add(m.cfg.LeaseDuration)
	_, err = io.WriteString(s.input, text)
	// Never record typed data: it can contain passwords and OTPs.
	return wrapped("WRITE_FAILED", err)
}

// ControlShell actions: acquire, takeover, release, pause, resize, interrupt,
// eof, suspend, close, disconnect, recover, redraw. Only a Web administrator may
// call takeover/pause across owners; the authorization layer must enforce that.
func (m *Manager) ControlShell(ctx context.Context, id, owner, action string, cols, rows int) (ShellInfo, error) {
	s, err := m.getShell(id)
	if err != nil {
		return ShellInfo{}, err
	}
	if action == "recover" {
		return m.OpenShell(ctx, ShellOptions{SessionID: id, Owner: owner})
	}
	if action == "redraw" {
		return s.snapshot(), m.RedrawShell(ctx, id)
	}
	s.mu.Lock()
	if s.deleted || s.confirmingClose {
		s.mu.Unlock()
		return ShellInfo{}, problem("BUSY", "terminal being closed or removed")
	}
	var e error
	holds := s.info.Owner == owner && owner != "" && time.Now().Before(s.info.LeaseUntil)
	switch action {
	case "acquire":
		if !holds && s.info.Owner != "" && time.Now().Before(s.info.LeaseUntil) {
			e = problem("INPUT_LOCKED", "another writer holds the input lease")
		} else {
			s.info.Owner = owner
			s.info.LeaseUntil = time.Now().Add(m.cfg.LeaseDuration)
		}
	case "takeover":
		s.info.Owner = owner
		s.info.LeaseUntil = time.Now().Add(m.cfg.LeaseDuration)
	case "release":
		if !holds {
			e = problem("INPUT_LOCKED", "only lease owner may release control")
		} else {
			s.info.Owner = ""
			s.info.LeaseUntil = time.Time{}
		}
	case "pause":
		s.info.Owner = "web:paused"
		s.info.LeaseUntil = time.Now().Add(24 * time.Hour)
	case "resize":
		if !holds {
			e = problem("INPUT_LOCKED", "resize requires input lease")
			break
		}
		cols, rows, e = validSize(cols, rows)
		if e != nil {
			break
		}
		if s.session == nil {
			e = problem("NOT_CONNECTED", "shell is not connected")
			break
		}
		e = s.session.WindowChange(rows, cols)
		if e == nil {
			s.info.Cols = cols
			s.info.Rows = rows
		}
	case "interrupt", "eof", "suspend":
		if !holds {
			e = problem("INPUT_LOCKED", "control key requires input lease")
			break
		}
		if s.input == nil {
			e = problem("NOT_CONNECTED", "shell is not connected")
			break
		}
		b := byte(3)
		if action == "eof" {
			b = 4
		}
		if action == "suspend" {
			b = 26
		}
		_, e = s.input.Write([]byte{b})
	case "disconnect":
		if !holds {
			e = problem("INPUT_LOCKED", "disconnect requires input lease")
			break
		}
		s.closing = true
		if s.session != nil {
			e = s.session.Close()
		}
		if s.info.Tmux {
			s.info.State = "recoverable"
			s.info.Error = "detached from remote tmux; explicit recover available"
		} else {
			s.info.State = "lost"
			s.info.Error = "ordinary SSH shell was explicitly disconnected"
		}
		s.info.Owner = ""
		s.info.LeaseUntil = time.Time{}
	case "close":
		if !holds && s.info.Owner != "" && time.Now().Before(s.info.LeaseUntil) {
			e = problem("INPUT_LOCKED", "close requires input lease")
			break
		}
		s.closing = true
		if s.cancel != nil {
			s.cancel()
		}
		if s.session != nil {
			e = s.session.Close()
		}
		if s.info.Tmux {
			// Only a verified remote close may make tmux history eligible for archiving.
			s.confirmingClose = true
			s.info.State = "recoverable"
			s.info.Error = "remote tmux termination has not been confirmed"
		} else {
			s.info.State = "closed"
		}
		s.info.Owner = ""
		s.info.LeaseUntil = time.Time{}
	default:
		e = problem("INVALID_ARGUMENT", "unsupported shell control action")
	}
	if e == nil {
		s.info.UpdatedAt = time.Now().UTC()
	}
	if s.confirmingClose {
		hostID, tmuxName := s.info.HostID, s.info.TmuxName
		s.mu.Unlock()
		c, ce := m.client(ctx, hostID)
		if ce == nil {
			ss, se := c.NewSession()
			if se == nil {
				ce = runBounded(ctx, ss, "tmux kill-session -t "+quote(tmuxName)+" 2>/dev/null", 10*time.Second)
			} else {
				ce = se
			}
		}
		s.mu.Lock()
		s.confirmingClose = false
		if ce != nil {
			e = problem("REMOTE_CLOSE_UNVERIFIED", "local attachment closed; remote tmux termination could not be confirmed")
			s.info.State = "recoverable"
			s.info.Error = e.Error()
		} else {
			e = nil
			s.info.State = "closed"
			s.info.Error = ""
		}
		s.info.UpdatedAt = time.Now().UTC()
	}
	info := s.info
	if e == nil || errorCode(e) == "REMOTE_CLOSE_UNVERIFIED" {
		if se := m.save("shells", id, info); se != nil && e == nil {
			e = se
		}
	}
	s.mu.Unlock()
	m.audit("shell_"+action, info.HostID, id, owner, errorCode(e))
	return s.snapshot(), e
}

// RedrawShell asks tmux to redraw the current pane; it does not pretend a raw
// byte replay can restore an arbitrary fullscreen application's screen state.
func (m *Manager) RedrawShell(ctx context.Context, id string) error {
	s, err := m.getShell(id)
	if err != nil {
		return err
	}
	info := s.snapshot()
	if !info.Tmux {
		return problem("REDRAW_UNAVAILABLE", "non-tmux recovery replays bounded bytes; request application redraw (Ctrl-L) if needed")
	}
	c, err := m.client(ctx, info.HostID)
	if err != nil {
		return err
	}
	ss, err := c.NewSession()
	if err != nil {
		return err
	}
	return runBounded(ctx, ss, "tmux list-clients -t "+quote(info.TmuxName)+" -F '#{client_tty}' | while IFS= read -r tty; do tmux refresh-client -t \"$tty\"; done", 10*time.Second)
}
func (m *Manager) RenameShell(id, name string) error {
	if len(name) > 128 || strings.TrimSpace(name) == "" {
		return problem("INVALID_ARGUMENT", "invalid session name")
	}
	s, e := m.getShell(id)
	if e != nil {
		return e
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.deleted {
		return problem("NOT_FOUND", "shell not found")
	}
	s.info.Name = name
	return m.save("shells", id, s.info)
}
func (m *Manager) DeleteShell(id string) error {
	s, e := m.getShell(id)
	if e != nil {
		return e
	}
	s.mu.Lock()
	if s.deleted || s.confirmingClose || s.session != nil || s.recovering || s.info.State == "connecting" || s.info.State == "recoverable" || s.info.State == "reconnecting" {
		s.mu.Unlock()
		return problem("BUSY", "close session before deleting history")
	}
	if m.store != nil {
		if e = m.store.Delete("shells", id); e != nil {
			s.mu.Unlock()
			return e
		}
	}
	s.deleted = true
	s.mu.Unlock()
	m.mu.Lock()
	delete(m.shells, id)
	m.mu.Unlock()
	if e = s.log.Close(); e != nil {
		return e
	}
	return os.RemoveAll(filepath.Join(m.cfg.DataDir, "shells", id))
}
func errorCode(err error) string {
	if err == nil {
		return "ok"
	}
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return "failed"
}
