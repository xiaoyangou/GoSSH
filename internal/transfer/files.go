package transfer

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"os"
	"path"
	"strings"
	"time"

	"github.com/pkg/sftp"
)

const BufferSize = 32 * 1024

func ValidatePath(p string) error {
	if !path.IsAbs(p) || strings.ContainsRune(p, 0) || len(p) > 4096 || path.Clean(p) == "/" {
		return problem("INVALID_PATH", "an absolute non-root POSIX path is required")
	}
	return nil
}
func Version(i os.FileInfo) string {
	return fmt.Sprintf("%d:%d:%o", i.Size(), i.ModTime().UnixNano(), uint32(i.Mode()))
}
func validDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, e := hex.DecodeString(s)
	return e == nil
}
func HashFile(ctx context.Context, c *sftp.Client, p string) (string, error) {
	// Checking before Open prevents an ordinary FIFO/device from blocking the
	// open itself. Checking the opened handle again catches a replacement race.
	before, e := c.Stat(p)
	if e != nil {
		return "", e
	}
	if !before.Mode().IsRegular() || before.Size() < 0 || before.Size() > (1<<63)-2 {
		return "", problem("INVALID_PATH", "hash requires a finite regular file")
	}
	f, e := c.Open(p)
	if e != nil {
		return "", e
	}
	defer f.Close()
	opened, e := f.Stat()
	if e != nil {
		return "", e
	}
	if !opened.Mode().IsRegular() {
		return "", problem("INVALID_PATH", "hash requires a finite regular file")
	}
	if Version(before) != Version(opened) {
		return "", problem("SOURCE_CHANGED", "file changed while opening for checksum")
	}
	h := sha256.New()
	// A growing file, special-file replacement or dishonest remote EOF must not
	// turn a checksum into an unbounded stream. One extra byte detects growth.
	n, e := copyBounded(ctx, h, io.LimitReader(f, before.Size()+1), nil, 0)
	if e != nil {
		return "", e
	}
	if n != before.Size() {
		return "", problem("SOURCE_CHANGED", "file size changed during checksum")
	}
	after, e := f.Stat()
	if e != nil {
		return "", e
	}
	if !after.Mode().IsRegular() || Version(before) != Version(after) {
		return "", problem("SOURCE_CHANGED", "file changed during checksum")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// copyBounded deliberately does not call WriterTo/ReaderFrom implementations
// which could enable unbounded request windows in a remote client.
func copyBounded(ctx context.Context, dst io.Writer, src io.Reader, progress func(int64), bandwidth int64) (int64, error) {
	buf := make([]byte, BufferSize)
	var total int64
	emptyReads := 0
	start := time.Now()
	for {
		if e := ctx.Err(); e != nil {
			return total, e
		}
		n, e := src.Read(buf)
		if n > 0 {
			emptyReads = 0
			nw, we := dst.Write(buf[:n])
			total += int64(nw)
			if progress != nil {
				progress(total)
			}
			if we != nil {
				return total, we
			}
			if nw != n {
				return total, io.ErrShortWrite
			}
			if bandwidth > 0 {
				target := time.Duration(float64(total) / float64(bandwidth) * float64(time.Second))
				if wait := target - time.Since(start); wait > 0 {
					timer := time.NewTimer(wait)
					select {
					case <-ctx.Done():
						timer.Stop()
						return total, ctx.Err()
					case <-timer.C:
					}
				}
			}
		}
		if e == io.EOF {
			return total, nil
		}
		if e != nil {
			return total, e
		}
		if n == 0 {
			emptyReads++
			if emptyReads >= 100 {
				return total, io.ErrNoProgress
			}
			select {
			case <-ctx.Done():
				return total, ctx.Err()
			default:
			}
		}
	}
}
func spaceAvailable(c *sftp.Client, p string, size int64) (bool, error) {
	s, e := c.StatVFS(path.Dir(p))
	if e != nil {
		return false, nil
	}
	if uint64(size) > s.Bavail*s.Frsize {
		return true, problem("NO_SPACE", "insufficient destination space")
	}
	return true, nil
}
func atomicCommit(c *sftp.Client, tmp, dst string) error {
	if _, ok := c.HasExtension("posix-rename@openssh.com"); ok {
		return c.PosixRename(tmp, dst)
	}
	if _, e := c.Lstat(dst); e == nil {
		return problem("ATOMIC_RENAME_UNSUPPORTED", "server lacks posix-rename; existing destination preserved")
	} else if !os.IsNotExist(e) {
		return e
	}
	return c.Rename(tmp, dst)
}
func (m *Manager) updateProgress(id string, base int64) func(int64) {
	last := time.Now()
	start := last
	return func(n int64) {
		if time.Since(last) < 500*time.Millisecond {
			return
		}
		last = time.Now()
		m.mu.Lock()
		if t := m.tickets[id]; t != nil {
			t.Offset = base + n
			t.BytesPerSecond = int64(float64(n) / time.Since(start).Seconds())
			_ = m.saveLocked(t)
		}
		m.mu.Unlock()
	}
}
func (m *Manager) setState(id, state, msg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t := m.tickets[id]; t != nil {
		t.State = state
		t.Error = msg
		_ = m.saveLocked(t)
	}
}
func (m *Manager) verifyCommit(ctx context.Context, t Ticket, c *sftp.Client, source hash.Hash) error {
	m.setState(t.ID, "verifying", "")
	from := hex.EncodeToString(source.Sum(nil))
	if t.SHA256 != "" && !strings.EqualFold(from, t.SHA256) {
		return problem("SOURCE_CHECKSUM_MISMATCH", "received source SHA256 does not match declared digest")
	}
	target, e := HashFile(ctx, c, t.TempPath)
	if e != nil {
		return e
	}
	if from != target {
		return problem("TARGET_CHECKSUM_MISMATCH", "independent target re-read failed SHA256 verification")
	}
	if t.Mode != 0 {
		if e = c.Chmod(t.TempPath, os.FileMode(t.Mode)&0777); e != nil {
			return e
		}
	}
	m.mu.Lock()
	p := m.tickets[t.ID]
	if p == nil {
		m.mu.Unlock()
		return problem("NOT_FOUND", "transfer removed before commit")
	}
	if e = ctx.Err(); e != nil {
		m.mu.Unlock()
		return e
	}
	if p.State == "cancelled" || p.State == "paused" {
		m.mu.Unlock()
		return context.Canceled
	}
	p.State = "committing"
	p.ReceivedSHA256 = from
	p.TargetSHA256 = target
	if e = m.saveLocked(p); e != nil {
		p.State = "failed"
		m.mu.Unlock()
		return problem("PERSIST_FAILED", "cannot record commit intent; destination preserved")
	}
	m.mu.Unlock()
	// Commit is an explicit non-cancellable phase. Cancel/Pause report BUSY_COMMIT
	// rather than claim a cancellation after a remote rename may have completed.
	if e = atomicCommit(c, t.TempPath, t.Path); e != nil {
		return e
	}
	m.mu.Lock()
	p = m.tickets[t.ID]
	if p != nil {
		p.ReceivedSHA256 = from
		p.TargetSHA256 = target
		p.Offset = p.Size
		p.TempPath = ""
		p.State = "succeeded"
		p.Error = ""
		e = m.saveLocked(p)
		if e != nil {
			p.State = "committed_metadata_error"
			p.Error = "destination was atomically committed; final metadata save failed; verify destination, do not blindly retry"
		}
	}
	m.mu.Unlock()
	if m.cfg.Audit != nil {
		result := "succeeded"
		if e != nil {
			result = "committed_metadata_error"
		}
		m.cfg.Audit(t.Owner, "transfer.complete", t.HostID, result)
	}
	if e != nil {
		return problem("COMMITTED_METADATA_ERROR", "destination committed successfully but metadata persistence failed; do not retry blindly")
	}
	return e
}
func (m *Manager) Cancel(id, owner string, admin bool) error {
	if _, e := m.Get(id, owner, admin); e != nil {
		return e
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.tickets[id]
	if t == nil {
		return problem("NOT_FOUND", "transfer removed")
	}
	if t.State == "committing" {
		return problem("BUSY_COMMIT", "atomic commit in progress; wait for its result")
	}
	if t.Operation != "download" && (t.State == "succeeded" || t.State == "committed_metadata_error") {
		return problem("ALREADY_COMPLETE", "destination already committed")
	}
	if a, ok := m.running[id]; ok {
		a.cancel()
	}
	t.State = "cancelled"
	t.SecretHash = ""
	return m.saveLocked(t)
}
func (m *Manager) Pause(id, owner string, admin bool) error {
	if _, e := m.Get(id, owner, admin); e != nil {
		return e
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.tickets[id]
	if t == nil {
		return problem("NOT_FOUND", "transfer removed")
	}
	if t.State == "committing" {
		return problem("BUSY_COMMIT", "atomic commit in progress; wait for its result")
	}
	if t.Operation != "download" && (t.State == "succeeded" || t.State == "committed_metadata_error") {
		return problem("ALREADY_COMPLETE", "destination already committed")
	}
	if a, ok := m.running[id]; ok {
		a.cancel()
	}
	t.State = "paused"
	t.SecretHash = ""
	return m.saveLocked(t)
}
func (m *Manager) Remove(ctx context.Context, id, owner string, admin bool) error {
	t, e := m.Get(id, owner, admin)
	if e != nil {
		return e
	}
	m.mu.Lock()
	if _, ok := m.running[id]; ok {
		m.mu.Unlock()
		return problem("BUSY", "cancel and wait before removing a transfer")
	}
	p := m.tickets[id]
	if p == nil {
		m.mu.Unlock()
		return problem("NOT_FOUND", "transfer already removed")
	}
	p.State = "removing"
	p.SecretHash = ""
	if e = m.saveLocked(p); e != nil {
		m.mu.Unlock()
		return e
	}
	t = *p
	m.mu.Unlock()
	if t.TempPath != "" {
		c, done, e := m.remote(ctx, t.HostID)
		if e != nil {
			return e
		}
		e = c.Remove(t.TempPath)
		done()
		if e != nil && !os.IsNotExist(e) {
			return e
		}
	}
	m.mu.Lock()
	if m.store != nil {
		if e = m.store.Delete("transfer", id); e != nil {
			m.mu.Unlock()
			return e
		}
	}
	delete(m.tickets, id)
	m.mu.Unlock()
	return nil
}
func (m *Manager) begin(id string) (context.Context, func(), error) { return m.beginAuthorized(id, "") }
func (m *Manager) beginAuthorized(id, expectedHash string) (context.Context, func(), error) {
	select {
	case m.slots <- struct{}{}:
	default:
		return nil, nil, problem("BUSY", "transfer concurrency budget exhausted")
	}
	m.mu.Lock()
	if m.closed || m.ctx.Err() != nil {
		m.mu.Unlock()
		<-m.slots
		return nil, nil, problem("CLOSED", "transfer manager is closed")
	}
	t := m.tickets[id]
	if t == nil {
		m.mu.Unlock()
		<-m.slots
		return nil, nil, problem("NOT_FOUND", "transfer not found")
	}
	if expectedHash != "" && subtle.ConstantTimeCompare([]byte(expectedHash), []byte(t.SecretHash)) != 1 {
		m.mu.Unlock()
		<-m.slots
		return nil, nil, problem("FORBIDDEN", "file ticket revoked while starting request")
	}
	if t.State == "paused" || t.State == "cancelled" || t.State == "unknown" || t.State == "committing" || t.State == "removing" || t.State == "committed_metadata_error" || t.State == "succeeded" && t.Operation != "download" {
		m.mu.Unlock()
		<-m.slots
		return nil, nil, problem("INVALID_STATE", "transfer requires explicit resume or verification")
	}
	if time.Now().After(t.ExpiresAt) {
		m.mu.Unlock()
		<-m.slots
		return nil, nil, problem("EXPIRED", "transfer authorization expired; explicitly renew before resuming")
	}
	if m.cfg.OwnerActive != nil && !m.cfg.OwnerActive(t.Owner) {
		m.mu.Unlock()
		<-m.slots
		return nil, nil, problem("FORBIDDEN", "transfer principal revoked")
	}
	scope := "files:write"
	if t.Operation == "download" {
		scope = "files:read"
	}
	if m.cfg.OwnerAllowed != nil && (!m.cfg.OwnerAllowed(t.Owner, scope, t.HostID) || t.SourceHost != "" && !m.cfg.OwnerAllowed(t.Owner, "files:read", t.SourceHost)) {
		m.mu.Unlock()
		<-m.slots
		return nil, nil, problem("FORBIDDEN", "transfer host grant revoked")
	}
	if _, ok := m.running[id]; ok {
		m.mu.Unlock()
		<-m.slots
		return nil, nil, problem("BUSY", "transfer already running")
	}
	ctx, cancel := context.WithCancel(m.ctx)
	a := active{cancel: cancel, done: make(chan struct{})}
	m.running[id] = a
	m.wg.Add(1)
	m.mu.Unlock()
	return ctx, func() {
		cancel()
		m.mu.Lock()
		delete(m.running, id)
		close(a.done)
		m.mu.Unlock()
		<-m.slots
		m.wg.Done()
	}, nil
}
func (m *Manager) finishError(id string, e error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t := m.tickets[id]; t != nil {
		if t.State == "succeeded" || t.State == "committed_metadata_error" {
			return
		}
		if t.State == "committing" {
			t.State = "unknown"
			t.Error = "atomic commit result could not be confirmed; inspect destination SHA256 before retry"
			_ = m.saveLocked(t)
			return
		}
		if t.State != "paused" && t.State != "cancelled" {
			t.State = "failed"
		}
		t.Error = safeError(e)
		_ = m.saveLocked(t)
	}
}
func safeError(e error) string {
	if e == nil {
		return ""
	}
	if x, ok := e.(*Error); ok {
		return x.Error()
	}
	if e == context.Canceled {
		return "operation cancelled; partial remote data retained for explicit resume or cleanup"
	}
	s := e.Error()
	if strings.Contains(s, "https://") || strings.Contains(s, "http://") {
		return "external HTTPS transfer failed"
	}
	if len(s) > 240 {
		s = s[:240]
	}
	return s
}
