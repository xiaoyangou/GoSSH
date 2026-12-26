package sshcore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

type connection struct {
	client   *ssh.Client
	deps     []*ssh.Client // Private jump transports owned by this connection.
	info     ConnectionInfo
	ready    chan struct{}
	err      error
	lastUsed time.Time
}
type challenge struct {
	info    AuthChallenge
	answers chan []string
}
type Manager struct {
	cfg        Config
	hosts      HostProvider
	store      Persistence
	ctx        context.Context
	cancel     context.CancelFunc
	mu         sync.Mutex
	conns      map[string]*connection
	shells     map[string]*shell
	jobs       map[string]*job
	tunnels    map[string]*tunnel
	challenges map[string]*challenge
	jobSlots   chan struct{}
	// These count admitted work only. Historical jobs stay readable and deduplicable.
	outstanding int
	inputBytes  int
	jobKeys     map[string]*job
	wg          sync.WaitGroup
	closed      bool
}

func New(cfg Config, hosts HostProvider, store Persistence) (*Manager, error) {
	if hosts == nil {
		return nil, errors.New("host provider required")
	}
	if cfg.DataDir == "" {
		return nil, errors.New("data directory required")
	}
	if cfg.MaxConnections <= 0 {
		cfg.MaxConnections = 16
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = 16
	}
	// Bound newly admitted history metadata without hiding existing records.
	if cfg.MaxShellRecords <= 0 {
		cfg.MaxShellRecords = max(1024, cfg.MaxSessions)
	}
	if cfg.MaxJobs <= 0 {
		cfg.MaxJobs = 4
	}
	if cfg.MaxQueuedJobs <= 0 {
		cfg.MaxQueuedJobs = 256
	}
	if cfg.MaxTunnels <= 0 {
		cfg.MaxTunnels = 8
	}
	if cfg.RingBytes <= 0 {
		cfg.RingBytes = 64 << 10
	}
	if cfg.HistoryBytes <= 0 {
		cfg.HistoryBytes = 8 << 20
	}
	if cfg.JobHistoryBytes <= 0 {
		cfg.JobHistoryBytes = 4 << 20
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 5 * time.Minute
	}
	if cfg.KeepAlive <= 0 {
		cfg.KeepAlive = 30 * time.Second
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = 15 * time.Second
	}
	if cfg.AuthTimeout <= 0 {
		cfg.AuthTimeout = 2 * time.Minute
	}
	if cfg.LeaseDuration <= 0 {
		cfg.LeaseDuration = 2 * time.Minute
	}
	if cfg.ReconnectAttempts <= 0 {
		cfg.ReconnectAttempts = 8
	}
	if err := os.MkdirAll(cfg.DataDir, 0700); err != nil {
		return nil, err
	}
	if err := os.Chmod(cfg.DataDir, 0700); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{cfg: cfg, hosts: hosts, store: store, ctx: ctx, cancel: cancel, conns: make(map[string]*connection), shells: make(map[string]*shell), jobs: make(map[string]*job), jobKeys: make(map[string]*job), tunnels: make(map[string]*tunnel), challenges: make(map[string]*challenge), jobSlots: make(chan struct{}, cfg.MaxJobs)}
	if store != nil {
		if err := m.restore(); err != nil {
			cancel()
			return nil, err
		}
	}
	m.wg.Add(1)
	go m.reapIdle()
	return m, nil
}
func (m *Manager) restore() error {
	rows, err := m.store.List("shells")
	if err != nil {
		return err
	}
	for _, raw := range rows {
		var info ShellInfo
		if json.Unmarshal(raw, &info) != nil || !validID(info.ID) {
			continue
		}
		// History and unattended tmux records do not consume live PTY slots.
		// Keep every record visible for explicit recovery or verified archiving.
		original := info
		switch info.State {
		case "connecting", "connected", "reconnecting":
			if info.Tmux {
				info.State = "recoverable"
				info.Error = "gateway restarted; verify and reattach existing tmux session"
			} else {
				info.State = "lost"
				info.Error = "gateway restarted: original non-tmux shell cannot be recovered"
			}
		}
		info.Owner = ""
		info.LeaseUntil = time.Time{}
		l, e := m.shellLog(info.ID, false)
		if e != nil {
			return e
		}
		info.HistoryStart, info.Cursor, info.LogError = l.restoreBounds(info.HistoryStart, info.Cursor, info.LogError)
		m.shells[info.ID] = &shell{info: info, log: l}
		if info != original {
			if e = m.store.Put("shells", info.ID, info); e != nil {
				return e
			}
		}
	}
	// Production store List is capped at 10,000. Page outside a transaction
	// so repairing interrupted jobs never blocks the SQLite reader.
	for offset := 0; ; {
		const batch = 512
		pager, paged := m.store.(interface {
			Page(string, int, int) ([]json.RawMessage, error)
		})
		if paged {
			rows, err = pager.Page("jobs", offset, batch)
		} else {
			rows, err = m.store.List("jobs")
		}
		if err != nil {
			return err
		}
		for _, raw := range rows {
			var saved storedJob
			if json.Unmarshal(raw, &saved) != nil || !validID(saved.ID) {
				continue
			}
			info := saved.JobInfo
			original := info
			if !finished(info.State) {
				info.State = "unknown"
				info.Error = "gateway restarted; remote process status is unknown; command was not replayed"
			}
			out, e := openStreamLog(filepath.Join(m.cfg.DataDir, "jobs", info.ID, "stdout"), 4096, m.cfg.JobHistoryBytes, false)
			if e != nil {
				return e
			}
			er, e := openStreamLog(filepath.Join(m.cfg.DataDir, "jobs", info.ID, "stderr"), 4096, m.cfg.JobHistoryBytes, false)
			if e != nil {
				out.Close()
				return e
			}
			_ = out.Close()
			_ = er.Close()
			done := make(chan struct{})
			close(done)
			info.StdoutStart, info.StdoutCursor, info.StdoutLogError = out.restoreBounds(info.StdoutStart, info.StdoutCursor, info.StdoutLogError)
			info.StderrStart, info.StderrCursor, info.StderrLogError = er.restoreBounds(info.StderrStart, info.StderrCursor, info.StderrLogError)
			m.jobs[info.ID] = &job{requestMAC: saved.RequestMAC, info: info, out: out, errlog: er, done: done}
			if info.IdempotencyHash != "" {
				m.jobKeys[info.IdempotencyHash] = m.jobs[info.ID]
			}
			if info != original {
				if e = m.store.Put("jobs", info.ID, storedJob{info, saved.RequestMAC}); e != nil {
					return e
				}
			}
		}
		if !paged || len(rows) < batch {
			break
		}
		offset += len(rows)
	}
	rows, err = m.store.List("tunnels")
	if err != nil {
		return err
	}
	for _, raw := range rows {
		var info TunnelInfo
		if json.Unmarshal(raw, &info) != nil || !validID(info.ID) {
			continue
		}
		if len(m.tunnels) >= m.cfg.MaxTunnels {
			break
		}
		// Listeners cannot survive a process restart. Preserve the entire rule,
		// including fields from newer builds, and correct only stale runtime state.
		if info.State == "running" {
			var record map[string]json.RawMessage
			if err := json.Unmarshal(raw, &record); err != nil {
				return err
			}
			record["state"] = json.RawMessage(`"stopped"`)
			if err := m.store.Put("tunnels", info.ID, record); err != nil {
				return err
			}
		}
		info.State = "stopped"
		info.Error = "gateway restarted; saved rule requires explicit start"
		m.tunnels[info.ID] = &tunnel{info: info, conns: make(map[net.Conn]struct{})}
	}
	return nil
}
func randomID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}
func validID(s string) bool {
	if len(s) != 32 {
		return false
	}
	_, e := hex.DecodeString(s)
	return e == nil
}
func replaceSingleQuote(s string) string { return strings.ReplaceAll(s, "'", "'\"'\"'") }
func joinHostPort(a, p string) string    { return net.JoinHostPort(strings.Trim(a, "[]"), p) }
func (m *Manager) audit(action, host, id, owner, result string) {
	if m.cfg.Audit != nil {
		m.cfg.Audit(action, host, id, owner, result)
	}
}
func (m *Manager) save(kind, id string, v any) error {
	if m.store == nil {
		return nil
	}
	return m.store.Put(kind, id, v)
}
func (m *Manager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	m.cancel()
	var clients []*ssh.Client
	for _, c := range m.conns {
		if c.client != nil {
			clients = append(clients, c.client)
		}
		clients = append(clients, c.deps...)
	}
	var ss []*shell
	for _, s := range m.shells {
		ss = append(ss, s)
	}
	var tt []*tunnel
	for _, t := range m.tunnels {
		tt = append(tt, t)
	}
	m.mu.Unlock()
	for _, t := range tt {
		t.stop()
	}
	for _, s := range ss {
		s.mu.Lock()
		if s.cancel != nil {
			s.cancel()
		}
		if s.session != nil {
			_ = s.session.Close()
		}
		s.mu.Unlock()
	}
	for _, c := range clients {
		_ = c.Close()
	}
	m.wg.Wait()
	for _, s := range ss {
		_ = s.log.Close()
	}
	return nil
}
func (m *Manager) Connections() []ConnectionInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]ConnectionInfo, 0, len(m.conns))
	for _, c := range m.conns {
		out = append(out, c.info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].HostID < out[j].HostID })
	return out
}
func (m *Manager) Connect(ctx context.Context, hostID string) error {
	_, err := m.client(ctx, hostID)
	return err
}
func (m *Manager) StartConnect(hostID string) error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return problem("CLOSED", "gateway shutting down")
	}
	m.wg.Add(1)
	m.mu.Unlock()
	go func() { defer m.wg.Done(); _ = m.Connect(m.ctx, hostID) }()
	return nil
}
func (m *Manager) Disconnect(hostID string) error {
	m.mu.Lock()
	c := m.conns[hostID]
	var client *ssh.Client
	var deps []*ssh.Client
	if c != nil {
		delete(m.conns, hostID)
		client = c.client
		deps = append(deps, c.deps...)
	}
	m.mu.Unlock()
	if c == nil {
		return nil
	}
	if client != nil {
		_ = client.Close()
	}
	for _, dep := range deps {
		_ = dep.Close()
	}
	m.audit("disconnect", hostID, "", "", "ok")
	return nil
}
func (m *Manager) client(ctx context.Context, id string) (*ssh.Client, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			return nil, problem("CLOSED", "gateway shutting down")
		}
		if c := m.conns[id]; c != nil {
			if c.client != nil {
				c.lastUsed = time.Now()
				client := c.client
				m.mu.Unlock()
				return client, nil
			}
			if c.ready != nil {
				wait := c.ready
				m.mu.Unlock()
				select {
				case <-wait:
					m.mu.Lock()
					previousErr := c.err
					m.mu.Unlock()
					if previousErr != nil {
						return nil, previousErr
					}
					continue
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			delete(m.conns, id)
		}
		active := 0
		for _, v := range m.conns {
			if v.client != nil || v.ready != nil {
				active++
			}
		}
		if active >= m.cfg.MaxConnections {
			m.mu.Unlock()
			return nil, problem("RESOURCE_LIMIT", "SSH connection limit reached")
		}
		c := &connection{info: ConnectionInfo{HostID: id, State: "connecting"}, ready: make(chan struct{})}
		c.lastUsed = time.Now()
		m.conns[id] = c
		m.mu.Unlock()
		client, deps, err := m.dialChain(ctx, id)
		m.mu.Lock()
		if m.closed || m.conns[id] != c {
			if client != nil {
				_ = client.Close()
			}
			for _, d := range deps {
				_ = d.Close()
			}
			err = problem("CANCELLED", "connection was cancelled")
		}
		c.err = err
		c.client = client
		c.deps = deps
		if err != nil {
			c.client = nil
			c.info.State = "failed"
			c.info.Error = err.Error()
		} else {
			c.info.State = "connected"
			c.info.ConnectedAt = time.Now().UTC()
		}
		close(c.ready)
		c.ready = nil
		if err == nil {
			m.wg.Add(1)
		}
		m.mu.Unlock()
		if err != nil {
			return nil, err
		}
		go m.watch(id, c, client, deps)
		return client, nil
	}
}
func (m *Manager) watch(id string, c *connection, client *ssh.Client, deps []*ssh.Client) {
	defer m.wg.Done()
	ticker := time.NewTicker(m.cfg.KeepAlive)
	defer ticker.Stop()
	done := make(chan error, 1)
	go func() { done <- client.Wait() }()
	var cause error
	for cause == nil {
		select {
		case cause = <-done:
			if cause == nil {
				cause = errors.New("SSH transport closed")
			}
		case <-m.ctx.Done():
			cause = m.ctx.Err()
		case <-ticker.C:
			reply := make(chan error, 1)
			go func() { _, _, e := client.SendRequest("keepalive@openssh.com", true, nil); reply <- e }()
			timer := time.NewTimer(m.cfg.ConnectTimeout)
			select {
			case cause = <-reply:
				timer.Stop()
			case <-timer.C:
				cause = errors.New("SSH keepalive timed out")
			case <-m.ctx.Done():
				timer.Stop()
				cause = m.ctx.Err()
			}
		}
	}
	_ = client.Close()
	for _, d := range deps {
		_ = d.Close()
	}
	m.mu.Lock()
	if m.conns[id] == c {
		c.client = nil
		c.deps = nil
		c.info.State = "disconnected"
		c.info.Error = "SSH connection closed"
	}
	m.mu.Unlock()
}
func (m *Manager) dialChain(ctx context.Context, id string) (*ssh.Client, []*ssh.Client, error) {
	h, err := m.hosts(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	if len(h.JumpIDs) > 8 {
		return nil, nil, problem("INVALID_ARGUMENT", "at most eight jump hosts allowed")
	}
	// JumpIDs are an explicit ordered route. Each listed host's own route is ignored.
	ids := append(append([]string(nil), h.JumpIDs...), id)
	return m.dialRoute(ctx, ids)
}
func (m *Manager) dialRoute(ctx context.Context, ids []string) (*ssh.Client, []*ssh.Client, error) {
	if len(ids) == 0 || len(ids) > 9 {
		return nil, nil, problem("INVALID_ARGUMENT", "invalid jump route")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(len(ids))*(m.cfg.ConnectTimeout+m.cfg.AuthTimeout))
	defer cancel()
	stopShutdown := context.AfterFunc(m.ctx, cancel)
	defer stopShutdown()
	seen := map[string]bool{}
	var prior *ssh.Client
	var deps []*ssh.Client
	fail := func(e error) (*ssh.Client, []*ssh.Client, error) {
		if prior != nil {
			_ = prior.Close()
		}
		for _, c := range deps {
			_ = c.Close()
		}
		return nil, nil, e
	}
	for _, hid := range ids {
		if seen[hid] {
			return fail(problem("INVALID_ARGUMENT", "jump chain contains a cycle"))
		}
		seen[hid] = true
		host, e := m.hosts(ctx, hid)
		if e != nil {
			return fail(e)
		}
		if host.Address == "" || host.Username == "" || host.Port < 0 || host.Port > 65535 {
			return fail(problem("INVALID_ARGUMENT", "invalid SSH endpoint"))
		}
		var conn net.Conn
		if prior == nil {
			d := net.Dialer{Timeout: m.cfg.ConnectTimeout}
			conn, e = d.DialContext(ctx, "tcp", host.addr())
		} else {
			conn, e = prior.DialContext(ctx, "tcp", host.addr())
		}
		if e != nil {
			return fail(problem("CONNECT_FAILED", "cannot connect to SSH host "+hid+": "+e.Error()))
		}
		_ = conn.SetDeadline(time.Now().Add(m.cfg.AuthTimeout + m.cfg.ConnectTimeout))
		cfg, hostErr, e := m.clientConfig(ctx, host, nil)
		if e != nil {
			_ = conn.Close()
			return fail(e)
		}
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		cc, chans, reqs, e := ssh.NewClientConn(conn, host.addr(), cfg)
		stop()
		if e != nil {
			_ = conn.Close()
			if *hostErr != nil {
				return fail(*hostErr)
			}
			return fail(problem("AUTH_FAILED", "SSH handshake/authentication failed for "+hid))
		}
		_ = conn.SetDeadline(time.Time{})
		if prior != nil {
			deps = append(deps, prior)
		}
		prior = ssh.NewClient(cc, chans, reqs)
	}
	return prior, deps, nil
}
func (m *Manager) clientConfig(ctx context.Context, h Host, probe *HostKeyInfo) (*ssh.ClientConfig, *error, error) {
	var hostErr error
	cfg := &ssh.ClientConfig{User: h.Username, Timeout: m.cfg.ConnectTimeout, ClientVersion: "SSH-2.0-GoSSH"}
	cfg.HostKeyCallback = func(_ string, _ net.Addr, key ssh.PublicKey) error {
		fp := ssh.FingerprintSHA256(key)
		if probe != nil {
			*probe = HostKeyInfo{HostID: h.ID, Address: h.addr(), Algorithm: key.Type(), Fingerprint: fp, AuthorizedKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))}
			return errors.New("probe complete before authentication")
		}
		if h.Fingerprint == "" {
			hostErr = &Error{Code: "HOST_KEY_UNTRUSTED", Message: "explicit host fingerprint confirmation required", Details: map[string]any{"host_id": h.ID, "fingerprint": fp, "algorithm": key.Type()}}
			return hostErr
		}
		if h.Fingerprint != fp {
			hostErr = &Error{Code: "HOST_KEY_CHANGED", Message: "host key changed; connection refused", Details: map[string]any{"host_id": h.ID, "expected": h.Fingerprint, "observed": fp}}
			return hostErr
		}
		return nil
	}
	if probe != nil {
		return cfg, &hostErr, nil
	}
	if h.PrivateKey != "" {
		var signer ssh.Signer
		var err error
		if h.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(h.PrivateKey), []byte(h.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(h.PrivateKey))
		}
		if err != nil {
			return nil, &hostErr, problem("INVALID_PRIVATE_KEY", "cannot decode SSH private key or passphrase")
		}
		cfg.Auth = append(cfg.Auth, ssh.PublicKeys(signer))
	}
	if h.Password != "" {
		cfg.Auth = append(cfg.Auth, ssh.Password(h.Password))
	}
	cfg.Auth = append(cfg.Auth, ssh.KeyboardInteractive(func(name, instruction string, questions []string, echos []bool) ([]string, error) {
		return m.ask(ctx, h.ID, name, instruction, questions, echos)
	}))
	return cfg, &hostErr, nil
}
func (m *Manager) Probe(ctx context.Context, id string) (HostKeyInfo, error) {
	h, err := m.hosts(ctx, id)
	if err != nil {
		return HostKeyInfo{}, err
	}
	// Probe intermediate hosts in their normal route. A jump must be trusted before
	// it can carry the final host's handshake; no untrusted credential is sent.
	var conn net.Conn
	var parents []*ssh.Client
	if len(h.JumpIDs) > 0 {
		parent, deps, e := m.dialRoute(ctx, h.JumpIDs)
		if e != nil {
			return HostKeyInfo{}, e
		}
		parents = append(deps, parent)
		conn, err = parent.DialContext(ctx, "tcp", h.addr())
	} else {
		d := net.Dialer{Timeout: m.cfg.ConnectTimeout}
		conn, err = d.DialContext(ctx, "tcp", h.addr())
	}
	defer func() {
		for _, p := range parents {
			_ = p.Close()
		}
	}()
	if err != nil {
		return HostKeyInfo{}, wrapped("CONNECT_FAILED", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(m.cfg.ConnectTimeout))
	var info HostKeyInfo
	cfg, _, _ := m.clientConfig(ctx, h, &info)
	_, _, _, _ = ssh.NewClientConn(conn, h.addr(), cfg)
	if info.Fingerprint == "" {
		return info, problem("CONNECT_FAILED", "server did not provide an SSH host key")
	}
	return info, nil
}
func (m *Manager) ask(ctx context.Context, hostID, name, instruction string, questions []string, echos []bool) ([]string, error) {
	if len(questions) > 16 {
		return nil, problem("AUTH_FAILED", "too many authentication questions")
	}
	id := randomID()
	a := &challenge{info: AuthChallenge{ID: id, HostID: hostID, Name: name, Instruction: instruction, Questions: append([]string(nil), questions...), Echos: append([]bool(nil), echos...), ExpiresAt: time.Now().Add(m.cfg.AuthTimeout)}, answers: make(chan []string, 1)}
	m.mu.Lock()
	m.challenges[id] = a
	if c := m.conns[hostID]; c != nil {
		c.info.State = "awaiting_auth"
	}
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.challenges, id)
		if c := m.conns[hostID]; c != nil && c.info.State == "awaiting_auth" {
			c.info.State = "connecting"
		}
		m.mu.Unlock()
	}()
	timer := time.NewTimer(m.cfg.AuthTimeout)
	defer timer.Stop()
	select {
	case answers := <-a.answers:
		return answers, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-m.ctx.Done():
		return nil, m.ctx.Err()
	case <-timer.C:
		return nil, problem("AUTH_TIMEOUT", "manual SSH authentication expired")
	}
}
func (m *Manager) AuthChallenges() []AuthChallenge {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]AuthChallenge, 0, len(m.challenges))
	for _, a := range m.challenges {
		out = append(out, a.info)
	}
	return out
}
func (m *Manager) AnswerAuth(id string, answers []string) error {
	m.mu.Lock()
	a := m.challenges[id]
	m.mu.Unlock()
	if a == nil {
		return problem("NOT_FOUND", "authentication challenge expired")
	}
	if len(answers) != len(a.info.Questions) {
		return problem("INVALID_ARGUMENT", "incorrect answer count")
	}
	for _, a := range answers {
		if len(a) > 8192 {
			return problem("INVALID_ARGUMENT", "authentication answer too long")
		}
	}
	select {
	case a.answers <- append([]string(nil), answers...):
		return nil
	default:
		return problem("CONFLICT", "authentication already answered")
	}
}

// SFTP opens a dedicated transport so bulk transfer cannot starve PTY channels.
// The caller MUST close both returned client and release function. release is idempotent.
func (m *Manager) SFTP(ctx context.Context, id string) (*sftp.Client, func(), error) {
	c, deps, err := m.dialChain(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	var once sync.Once
	done := make(chan struct{})
	release := func() {
		once.Do(func() {
			close(done)
			_ = c.Close()
			for _, d := range deps {
				_ = d.Close()
			}
		})
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		release()
		return nil, nil, problem("CLOSED", "gateway shutting down")
	}
	m.wg.Add(1)
	m.mu.Unlock()
	go func() {
		defer m.wg.Done()
		select {
		case <-done:
		case <-ctx.Done():
			release()
		case <-m.ctx.Done():
			release()
		}
	}()
	// The peer may accept the subsystem but never send SFTP VERSION. Cancellation
	// and the initialization deadline must close transport before NewClient waits.
	initTimer := time.AfterFunc(m.cfg.ConnectTimeout, release)
	s, err := sftp.NewClient(c, sftp.MaxPacket(32<<10), sftp.MaxConcurrentRequestsPerFile(4), sftp.UseConcurrentReads(false), sftp.UseConcurrentWrites(false))
	initTimer.Stop()
	if err != nil {
		release()
		return nil, nil, wrapped("SFTP_FAILED", err)
	}
	if ctx.Err() != nil {
		s.Close()
		release()
		return nil, nil, ctx.Err()
	}
	return s, release, nil
}
func (m *Manager) JobCapacity() (outstanding, capacity int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.outstanding, m.cfg.MaxJobs + m.cfg.MaxQueuedJobs
}
func (m *Manager) Stats() map[string]int {
	m.mu.Lock()
	defer m.mu.Unlock()
	active := 0
	for _, c := range m.conns {
		if c.client != nil {
			active++
		}
	}
	return map[string]int{"connections": active, "shells": m.activeShellsLocked(), "shell_records": len(m.shells), "jobs": len(m.jobs), "jobs_outstanding": m.outstanding, "jobs_capacity": m.cfg.MaxJobs + m.cfg.MaxQueuedJobs, "jobs_input_bytes": m.inputBytes, "jobs_workers": len(m.jobSlots), "tunnels": len(m.tunnels), "auth_challenges": len(m.challenges)}
}

func (m *Manager) IndependentSFTP(ctx context.Context, id string) (*sftp.Client, func(), error) {
	return m.SFTP(ctx, id)
}

func (m *Manager) shellLog(id string, create bool) (*streamLog, error) {
	dir := ""
	if !m.cfg.DisableHistory {
		dir = filepath.Join(m.cfg.DataDir, "shells", id)
	}
	return openStreamLog(dir, m.cfg.RingBytes, m.cfg.HistoryBytes, create)
}
func (m *Manager) reapIdle() {
	defer m.wg.Done()
	period := m.cfg.IdleTimeout / 2
	if period > time.Minute {
		period = time.Minute
	}
	if period < time.Second {
		period = time.Second
	}
	ticker := time.NewTicker(period)
	defer ticker.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-ticker.C:
			var expired []*ssh.Client
			m.mu.Lock()
			for id, c := range m.conns {
				if c.ready != nil || time.Since(c.lastUsed) < m.cfg.IdleTimeout {
					continue
				}
				active := false
				for _, s := range m.shells {
					s.mu.Lock()
					if s.info.HostID == id && (s.session != nil || s.recovering || s.info.State == "connecting") {
						active = true
					}
					s.mu.Unlock()
					if active {
						break
					}
				}
				if !active {
					for _, j := range m.jobs {
						j.mu.Lock()
						if j.info.HostID == id && !finished(j.info.State) {
							active = true
						}
						j.mu.Unlock()
						if active {
							break
						}
					}
				}
				if !active {
					for _, t := range m.tunnels {
						t.mu.Lock()
						if t.info.HostID == id && t.info.State == "running" {
							active = true
						}
						t.mu.Unlock()
						if active {
							break
						}
					}
				}
				if !active {
					if c.client != nil {
						expired = append(expired, c.client)
					}
					expired = append(expired, c.deps...)
					delete(m.conns, id)
				}
			}
			m.mu.Unlock()
			for _, client := range expired {
				_ = client.Close()
			}
		}
	}
}
