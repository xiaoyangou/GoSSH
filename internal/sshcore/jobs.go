package sshcore

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Only the storage representation contains the request MAC. The opaque
// caller-supplied key, command, environment and stdin are never stored.
type storedJob struct {
	JobInfo
	RequestMAC string `json:"request_mac,omitempty"`
}

func requestMAC(opt ExecOptions) string {
	key := opt.IdempotencyKey
	opt.IdempotencyKey = ""
	payload, _ := json.Marshal(struct {
		ExecOptions
		Deadline time.Duration `json:"timeout_ns"`
	}{opt, opt.Timeout})
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte("gossh.exec.v1\x00"))
	mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}

type job struct {
	requestMAC  string // immutable after admission
	mu          sync.Mutex
	inputBytes  int
	info        JobInfo
	out, errlog *streamLog
	session     *ssh.Session
	cancel      context.CancelFunc
	done        chan struct{}
	cancelled   bool
	timedout    bool
}

func finished(s string) bool {
	switch s {
	case "succeeded", "failed", "cancelled", "unknown", "timed_out":
		return true
	}
	return false
}
func (j *job) snapshot() JobInfo {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.snapshotLocked()
}
func (j *job) snapshotLocked() JobInfo {
	v := j.info
	v.StdoutStart, v.StdoutCursor, v.StdoutLogError = j.out.snapshotBounds(v.StdoutCursor, v.StdoutLogError)
	v.StderrStart, v.StderrCursor, v.StderrLogError = j.errlog.snapshotBounds(v.StderrCursor, v.StderrLogError)
	if !v.CreatedAt.IsZero() && (!finished(v.State) || !v.FinishedAt.IsZero()) {
		end := v.FinishedAt
		if end.IsZero() {
			end = time.Now()
		}
		start := v.StartedAt
		if start.IsZero() {
			start = end
		}
		v.QueueMS = max(0, start.Sub(v.CreatedAt).Milliseconds())
		v.ElapsedMS = max(0, end.Sub(v.CreatedAt).Milliseconds())
	}
	if !v.StartedAt.IsZero() && (!finished(v.State) || !v.FinishedAt.IsZero()) {
		end := v.FinishedAt
		if end.IsZero() {
			end = time.Now()
		}
		v.DurationMS = end.Sub(v.StartedAt).Milliseconds()
	}
	return v
}

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func validateExec(opt ExecOptions) error {
	if opt.HostID == "" || opt.Owner == "" || opt.Command == "" {
		return problem("INVALID_ARGUMENT", "host_id, owner and command required")
	}
	if len(opt.Command) > 256<<10 || len(opt.Stdin) > 2<<20 || len(opt.Cwd) > 4096 || len(opt.Env) > 128 || len(opt.IdempotencyKey) > 256 {
		return problem("INPUT_LIMIT", "command input exceeds configured limits")
	}
	if strings.IndexByte(opt.Command, 0) >= 0 || strings.IndexByte(opt.Cwd, 0) >= 0 {
		return problem("INVALID_ARGUMENT", "NUL not valid in a remote command")
	}
	for k, v := range opt.Env {
		if !envName.MatchString(k) || len(v) > 8192 || strings.IndexByte(v, 0) >= 0 {
			return problem("INVALID_ARGUMENT", "invalid environment variable")
		}
	}
	if opt.Timeout < 0 || opt.Timeout > 7*24*time.Hour {
		return problem("INVALID_ARGUMENT", "timeout must be between zero and seven days")
	}
	return nil
}

// StartExec commits the job before returning. The request context is only used
// to reject an already-cancelled submission; the accepted job owns its lifetime.
func (m *Manager) StartExec(ctx context.Context, opt ExecOptions) (JobInfo, error) {
	if err := ctx.Err(); err != nil {
		return JobInfo{}, err
	}
	if err := validateExec(opt); err != nil {
		return JobInfo{}, err
	}
	hash, signature := "", ""
	if opt.IdempotencyKey != "" {
		sum := sha256.Sum256([]byte(opt.Owner + "\x00" + opt.HostID + "\x00" + opt.IdempotencyKey))
		hash = hex.EncodeToString(sum[:])
		signature = requestMAC(opt)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return JobInfo{}, problem("CLOSED", "gateway shutting down")
	}
	// Always resolve a replay before testing admission, even at full load.
	if prior := m.jobKeys[hash]; hash != "" && prior != nil {
		result := prior.snapshot()
		if prior.requestMAC == "" {
			return JobInfo{}, problem("IDEMPOTENCY_UNVERIFIED", "legacy job "+result.ID+" has no request fingerprint; inspect it before retrying")
		}
		if !hmac.Equal([]byte(signature), []byte(prior.requestMAC)) {
			return JobInfo{}, problem("IDEMPOTENCY_CONFLICT", "key belongs to a different request for job "+result.ID+"; no command submitted")
		}
		result.Deduplicated = true
		return result, nil
	}
	if m.outstanding >= m.cfg.MaxJobs+m.cfg.MaxQueuedJobs {
		return JobInfo{}, problem("BUSY", "execution queue full; job not submitted, retry later with the same idempotency key")
	}
	// Bound retained request payloads independently of history and worker count.
	size := len(opt.Command) + len(opt.Stdin) + len(opt.Cwd) + len(opt.IdempotencyKey)
	for k, v := range opt.Env {
		size += len(k) + len(v)
	}
	if size > (16<<20)-m.inputBytes {
		return JobInfo{}, problem("BUSY", "pending command input budget full; job not submitted, retry later")
	}
	id := randomID()
	out, err := newStreamLog(filepath.Join(m.cfg.DataDir, "jobs", id, "stdout"), 4096, m.cfg.JobHistoryBytes)
	if err != nil {
		return JobInfo{}, err
	}
	er, err := newStreamLog(filepath.Join(m.cfg.DataDir, "jobs", id, "stderr"), 4096, m.cfg.JobHistoryBytes)
	if err != nil {
		out.Close()
		return JobInfo{}, err
	}
	j := &job{requestMAC: signature, info: JobInfo{PreviousJobID: opt.PreviousJobID, ID: id, HostID: opt.HostID, Owner: opt.Owner, State: "queued", CreatedAt: time.Now().UTC(), IdempotencyHash: hash}, out: out, errlog: er, done: make(chan struct{})}
	if err = m.save("jobs", id, storedJob{j.info, signature}); err != nil {
		out.Close()
		er.Close()
		return JobInfo{}, err
	}
	var runctx context.Context
	var cancel context.CancelFunc
	if opt.Timeout > 0 {
		runctx, cancel = context.WithDeadline(m.ctx, j.info.CreatedAt.Add(opt.Timeout))
	} else {
		runctx, cancel = context.WithCancel(m.ctx)
	}
	j.cancel = cancel
	m.jobs[id] = j
	if hash != "" {
		m.jobKeys[hash] = j
	}
	j.inputBytes = size
	m.outstanding++
	m.inputBytes += size
	m.wg.Add(1)
	// Copy mutable input so caller mutation cannot race a queued submission.
	env := make(map[string]string, len(opt.Env))
	for k, v := range opt.Env {
		env[k] = v
	}
	opt.Env = env
	initial := j.info
	go m.runJob(runctx, j, opt)
	return initial, nil
}
func remoteCommand(opt ExecOptions) string {
	var b strings.Builder
	// cwd/environment are quoted independently. Only command is intentionally a shell program.
	if opt.Cwd != "" {
		b.WriteString("cd -- ")
		b.WriteString(quote(opt.Cwd))
		b.WriteString(" || exit 125; ")
	}
	keys := make([]string, 0, len(opt.Env))
	for k := range opt.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b.WriteString("export ")
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(quote(opt.Env[k]))
		b.WriteString("; ")
	}
	b.WriteString("exec sh -c ")
	b.WriteString(quote(opt.Command))
	return b.String()
}
func (m *Manager) runJob(ctx context.Context, j *job, opt ExecOptions) {
	defer m.wg.Done()
	defer close(j.done)
	defer j.out.Close()
	defer j.errlog.Close()
	defer j.cancel()
	beforeStart := func() {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			m.finishJob(j, "timed_out", nil, "deadline expired before command execution", true)
		} else {
			m.finishJob(j, "cancelled", nil, "cancelled before execution", true)
		}
	}
	select {
	case m.jobSlots <- struct{}{}:
		defer func() { <-m.jobSlots }()
	case <-ctx.Done():
		beforeStart()
		return
	}
	if ctx.Err() != nil {
		beforeStart()
		return
	}
	j.mu.Lock()
	j.info.State = "connecting"
	j.info.StartedAt = time.Now().UTC()
	info := j.info
	j.mu.Unlock()
	_ = m.save("jobs", info.ID, storedJob{info, j.requestMAC})
	c, err := m.client(ctx, opt.HostID)
	if err != nil {
		state := "failed"
		if ctx.Err() != nil {
			state = "cancelled"
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				state = "timed_out"
			}
		}
		m.finishJob(j, state, nil, err.Error(), state == "cancelled" || state == "timed_out")
		return
	}
	if ctx.Err() != nil {
		beforeStart()
		return
	}
	s, err := c.NewSession()
	if err != nil {
		m.finishJob(j, "failed", nil, "cannot open SSH exec channel", false)
		return
	}
	defer s.Close()
	s.Stdout = j.out
	s.Stderr = j.errlog
	s.Stdin = strings.NewReader(opt.Stdin)
	j.mu.Lock()
	j.session = s
	j.info.State = "running"
	info = j.info
	j.mu.Unlock()
	_ = m.save("jobs", info.ID, storedJob{info, j.requestMAC})
	if ctx.Err() != nil {
		beforeStart()
		return
	}
	if err = s.Start(remoteCommand(opt)); err != nil {
		m.finishJob(j, "failed", nil, "cannot start remote command", false)
		return
	}
	m.audit("exec_start", opt.HostID, info.ID, opt.Owner, "running")
	done := make(chan error, 1)
	go func() { done <- s.Wait() }()
	cancelled := false
	timedout := false
	verified := false
	select {
	case err = <-done:
	case <-ctx.Done():
		cancelled = true
		timedout = errors.Is(ctx.Err(), context.DeadlineExceeded)
		// An acknowledged SSH signal is not proof that children have exited. Only
		// receipt of a real exit-status/signal confirms the tracked remote command.
		_ = s.Signal(ssh.SIGTERM)
		timer := time.NewTimer(1500 * time.Millisecond)
		select {
		case err = <-done:
			timer.Stop()
			verified = exitKnown(err)
		case <-timer.C:
			_ = s.Signal(ssh.SIGKILL)
			timer.Reset(1500 * time.Millisecond)
			select {
			case err = <-done:
				timer.Stop()
				verified = exitKnown(err)
			case <-timer.C:
				_ = s.Close()
				err = <-done
			}
		}
	}
	if !cancelled {
		j.mu.Lock()
		cancelled = j.cancelled
		j.mu.Unlock()
		if cancelled {
			verified = exitKnown(err)
		}
	}
	var code *int
	var ee *ssh.ExitError
	state := "succeeded"
	message := ""
	if err == nil {
		v := 0
		code = &v
	} else if errors.As(err, &ee) {
		v := ee.ExitStatus()
		code = &v
		state = "failed"
	} else {
		state = "unknown"
		message = "SSH channel ended without a reliable exit status; remote command was not replayed"
	}
	if cancelled {
		if verified {
			state = "cancelled"
			if timedout {
				state = "timed_out"
			}
			message = "tracked remote command reported termination; descendant processes may require explicit inspection"
		} else {
			state = "unknown"
			message = "cancellation requested but remote process termination could not be verified"
		}
	}
	m.finishJob(j, state, code, message, verified)
}
func exitKnown(err error) bool { var e *ssh.ExitError; return err == nil || errors.As(err, &e) }
func (m *Manager) finishJob(j *job, state string, code *int, message string, verified bool) {
	// The SSH writers have returned. Flush and capture the retained ranges
	// before publishing the terminal state in memory or in the store.
	_ = j.out.Close()
	_ = j.errlog.Close()
	// Publish the terminal state and release capacity under the same lock
	// order as StartExec. No archive pass or client delete is needed.
	m.mu.Lock()
	j.mu.Lock()
	m.outstanding--
	m.inputBytes -= j.inputBytes
	j.info.State = state
	j.info.ExitCode = code
	j.info.Error = message
	j.info.CancelVerified = verified
	j.info.FinishedAt = time.Now().UTC()
	j.session = nil
	j.info = j.snapshotLocked()
	info := j.info
	j.mu.Unlock()
	m.mu.Unlock()
	if err := m.save("jobs", info.ID, storedJob{info, j.requestMAC}); err != nil {
		j.mu.Lock()
		j.info.Error += "; cannot persist final state"
		j.mu.Unlock()
	}
	m.audit("exec_finish", info.HostID, info.ID, info.Owner, state)
}
func (m *Manager) getJob(id string) (*job, error) {
	m.mu.Lock()
	j := m.jobs[id]
	m.mu.Unlock()
	if j == nil {
		return nil, problem("NOT_FOUND", "job not found")
	}
	return j, nil
}
func (m *Manager) Job(id string) (JobInfo, error) {
	j, e := m.getJob(id)
	if e != nil {
		return JobInfo{}, e
	}
	return j.snapshot(), nil
}
func (m *Manager) Jobs() []JobInfo {
	m.mu.Lock()
	js := make([]*job, 0, len(m.jobs))
	for _, j := range m.jobs {
		js = append(js, j)
	}
	m.mu.Unlock()
	out := make([]JobInfo, 0, len(js))
	for _, j := range js {
		out = append(out, j.snapshot())
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}
func (m *Manager) WaitJob(ctx context.Context, id string, wait time.Duration) (JobInfo, error) {
	j, e := m.getJob(id)
	if e != nil {
		return JobInfo{}, e
	}
	if wait <= 0 {
		return j.snapshot(), nil
	}
	if wait > 30*time.Second {
		wait = 30 * time.Second
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-j.done:
	case <-ctx.Done():
		return j.snapshot(), ctx.Err()
	case <-timer.C:
	}
	return j.snapshot(), nil
}
func (m *Manager) ReadJob(ctx context.Context, id, stream string, cursor int64, limit int, wait time.Duration) (ReadResult, error) {
	j, e := m.getJob(id)
	if e != nil {
		return ReadResult{}, e
	}
	l := j.out
	if stream == "stderr" {
		l = j.errlog
	} else if stream != "stdout" && stream != "" {
		return ReadResult{}, problem("INVALID_ARGUMENT", "stream must be stdout or stderr")
	}
	r, e := l.read(ctx, cursor, limit, wait)
	r.State = j.snapshot().State
	return r, e
}
func (m *Manager) CancelJob(id string) (JobInfo, error) {
	j, e := m.getJob(id)
	if e != nil {
		return JobInfo{}, e
	}
	j.mu.Lock()
	if !finished(j.info.State) {
		j.cancelled = true
		if j.cancel != nil {
			j.cancel()
		}
	}
	j.mu.Unlock()
	return j.snapshot(), nil
}
func (m *Manager) DeleteJob(id string) error {
	j, e := m.getJob(id)
	if e != nil {
		return e
	}
	j.mu.Lock()
	if !finished(j.info.State) {
		j.mu.Unlock()
		return problem("BUSY", "running job cannot be deleted")
	}
	j.mu.Unlock()
	// Wait for writers and final persistence before removing files.
	<-j.done
	if m.store != nil {
		if e = m.store.Delete("jobs", id); e != nil {
			return e
		}
	}
	m.mu.Lock()
	if key := j.info.IdempotencyHash; key != "" && m.jobKeys[key] == j {
		delete(m.jobKeys, key)
	}
	delete(m.jobs, id)
	m.mu.Unlock()
	return os.RemoveAll(filepath.Join(m.cfg.DataDir, "jobs", id))
}

// CopyJobLog streams retained bytes without loading the complete log in memory.
func (m *Manager) CopyJobLog(ctx context.Context, id, stream string, w io.Writer) error {
	cursor := int64(0)
	for {
		r, e := m.ReadJob(ctx, id, stream, cursor, 32<<10, 0)
		if e != nil {
			return e
		}
		if r.Gap && cursor != 0 {
			return problem("HISTORY_GAP", "log rotated during download")
		}
		if len(r.Data) > 0 {
			if _, e = w.Write(r.Data); e != nil {
				return e
			}
		}
		cursor = r.NextCursor
		if !r.Truncated {
			return nil
		}
	}
}
