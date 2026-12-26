package transfer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path"
	"time"
)

func (m *Manager) Copy(ctx context.Context, owner, srcHost, srcPath, dstHost, dstPath string) (Ticket, error) {
	if e := ValidatePath(srcPath); e != nil {
		return Ticket{}, e
	}
	if srcHost == dstHost && path.Clean(srcPath) == path.Clean(dstPath) {
		return Ticket{}, problem("INVALID_ARGUMENT", "source and target are identical")
	}
	c, done, e := m.remote(ctx, srcHost)
	if e != nil {
		return Ticket{}, e
	}
	i, e := c.Stat(srcPath)
	done()
	if e != nil {
		return Ticket{}, e
	}
	if !i.Mode().IsRegular() {
		return Ticket{}, problem("INVALID_PATH", "copy requires a regular file; archive directories first")
	}
	t, e := m.newTicket(owner, "copy", dstHost, dstPath, i.Size(), "")
	if e != nil {
		return t, e
	}
	t.SourceHost = srcHost
	t.SourcePath = path.Clean(srcPath)
	t.SourceVersion = Version(i)
	t.Mode = uint32(i.Mode().Perm())
	t, e = m.persistNew(t)
	if e != nil {
		return t, e
	}
	if e = m.startCopy(t); e != nil {
		return t, e
	}
	return m.Get(t.ID, owner, false)
}
func (m *Manager) startCopy(t Ticket) error {
	ctx, finish, e := m.begin(t.ID)
	if e != nil {
		return e
	}
	m.setState(t.ID, "running", "")
	go func() {
		defer finish()
		if e := m.copyRemote(ctx, t); e != nil {
			m.finishError(t.ID, e)
		}
	}()
	return nil
}
func (m *Manager) copyRemote(ctx context.Context, t Ticket) error {
	src, sd, e := m.remote(ctx, t.SourceHost)
	if e != nil {
		return e
	}
	defer sd()
	dst, dd, e := m.remote(ctx, t.HostID)
	if e != nil {
		return e
	}
	defer dd()
	sf, e := src.Open(t.SourcePath)
	if e != nil {
		return e
	}
	defer sf.Close()
	i, e := sf.Stat()
	if e != nil {
		return e
	}
	if Version(i) != t.SourceVersion {
		return problem("SOURCE_CHANGED", "source identity changed before resume")
	}
	offset := int64(0)
	flag := os.O_CREATE | os.O_EXCL | os.O_RDWR
	if pi, err := dst.Lstat(t.TempPath); err == nil {
		if !pi.Mode().IsRegular() || pi.Size() > t.Size {
			return problem("INVALID_PARTIAL", "unsafe partial destination")
		}
		offset = pi.Size()
		flag = os.O_RDWR
	} else if !os.IsNotExist(err) {
		return err
	}
	checked, e := spaceAvailable(dst, t.Path, t.Size-offset)
	if e != nil {
		return e
	}
	m.mu.Lock()
	if p := m.tickets[t.ID]; p != nil {
		p.SpaceChecked = checked
	}
	m.mu.Unlock()
	df, e := dst.OpenFile(t.TempPath, flag)
	if e != nil {
		return e
	}
	defer df.Close()
	if offset == 0 {
		_ = df.Chmod(0600)
	}
	stop := context.AfterFunc(ctx, func() { _ = sf.Close(); _ = df.Close() })
	defer stop()
	h := sha256.New()
	// A resumed prefix is compared against the actual current source. Checking only
	// size/mtime or hashing the partial destination alone would not prove identity.
	if offset > 0 {
		prefix := sha256.New()
		if _, e = copyBounded(ctx, h, io.LimitReader(sf, offset), nil, m.cfg.Bandwidth); e != nil {
			return e
		}
		if _, e = copyBounded(ctx, prefix, io.LimitReader(df, offset), nil, m.cfg.Bandwidth); e != nil {
			return e
		}
		if string(h.Sum(nil)) != string(prefix.Sum(nil)) {
			return problem("SOURCE_CHANGED", "partial prefix differs from current source")
		}
	}
	n, e := copyBounded(ctx, io.MultiWriter(df, h), io.LimitReader(sf, t.Size-offset+1), m.updateProgress(t.ID, offset), m.cfg.Bandwidth)
	if e != nil {
		return e
	}
	if offset+n != t.Size {
		return problem("SOURCE_CHANGED", "source size changed during transfer")
	}
	i, e = sf.Stat()
	if e != nil {
		return e
	}
	if Version(i) != t.SourceVersion {
		return problem("SOURCE_CHANGED", "source modified during transfer")
	}
	// SFTP v3 modification timestamps can have only one-second resolution. A
	// second independent source read catches same-size changes within that second.
	actualSource, e := HashFile(ctx, src, t.SourcePath)
	if e != nil {
		return e
	}
	if actualSource != hex.EncodeToString(h.Sum(nil)) {
		return problem("SOURCE_CHANGED", "independent source re-read differs from copied bytes")
	}
	if _, ok := dst.HasExtension("fsync@openssh.com"); ok {
		if e = df.Sync(); e != nil {
			return e
		}
	}
	if e = df.Close(); e != nil {
		return e
	}
	return m.verifyCommit(ctx, t, dst, h)
}
func (m *Manager) Retry(ctx context.Context, id, owner string, admin bool) (Ticket, error) {
	t, e := m.Get(id, owner, admin)
	if e != nil {
		return t, e
	}
	if t.State == "succeeded" || t.State == "committed_metadata_error" {
		return t, problem("ALREADY_COMPLETE", "transfer already completed")
	}
	if t.State == "unknown" || t.State == "committing" {
		return t, problem("RECONCILIATION_REQUIRED", "atomic commit outcome is uncertain; inspect destination before creating a new transfer")
	}
	if t.Operation != "copy" {
		return t, problem("INVALID_ARGUMENT", "URL transfers need a fresh authorized URL; uploads use resume")
	}
	m.mu.Lock()
	if _, busy := m.running[id]; busy {
		m.mu.Unlock()
		return t, problem("BUSY", "transfer already running")
	}
	if p := m.tickets[id]; p != nil {
		p.ExpiresAt = time.Now().UTC().Add(30 * time.Minute)
		p.State = "pending"
		p.Error = ""
		e = m.saveLocked(p)
		t = *p
	}
	m.mu.Unlock()
	if e != nil {
		return t, e
	}
	if e = m.startCopy(t); e != nil {
		return t, e
	}
	return m.Get(id, owner, admin)
}

// PullURL accepts an explicitly supplied HTTPS file reference, streams it once,
// then verifies the independently re-read SFTP target before atomic publication.
// The URL may contain credentials and is deliberately never persisted or logged.
func (m *Manager) PullURL(ctx context.Context, owner, host, dstPath, sourceURL, digest string, declaredSize int64) (Ticket, error) {
	if _, e := validateURL(sourceURL, m.cfg.AllowDomains); e != nil {
		return Ticket{}, e
	}
	if declaredSize < 0 {
		declaredSize = 0
	}
	t, e := m.newTicket(owner, "url", host, dstPath, declaredSize, digest)
	if e != nil {
		return t, e
	}
	t, e = m.persistNew(t)
	if e != nil {
		return t, e
	}
	run, finish, e := m.begin(t.ID)
	if e != nil {
		return t, e
	}
	m.setState(t.ID, "running", "")
	go func() {
		defer finish()
		if e := m.pull(run, t, sourceURL); e != nil {
			m.finishError(t.ID, e)
		}
	}()
	return m.Get(t.ID, owner, false)
}
func (m *Manager) pull(ctx context.Context, t Ticket, url string) error {
	client := safeHTTPClient(m.cfg.AllowDomains)
	defer client.CloseIdleConnections()
	req, e := httpRequest(ctx, url)
	if e != nil {
		return e
	}
	resp, e := client.Do(req)
	if e != nil {
		return problem("URL_FETCH_FAILED", "HTTPS file fetch failed (URL redacted)")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return problem("URL_FETCH_FAILED", "HTTPS source did not return 200")
	}
	if resp.ContentLength > m.cfg.MaxBytes {
		return problem("QUOTA_EXCEEDED", "source larger than quota")
	}
	if t.Size > 0 && resp.ContentLength >= 0 && t.Size != resp.ContentLength {
		return problem("SOURCE_CHANGED", "declared size differs from source")
	}
	c, done, e := m.remote(ctx, t.HostID)
	if e != nil {
		return e
	}
	defer done()
	size := resp.ContentLength
	if size < 0 {
		size = 0
	}
	checked, e := spaceAvailable(c, t.Path, size)
	if e != nil {
		return e
	}
	f, e := c.OpenFile(t.TempPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY)
	if e != nil {
		return e
	}
	defer f.Close()
	_ = f.Chmod(0600)
	stop := context.AfterFunc(ctx, func() { _ = f.Close(); _ = resp.Body.Close() })
	defer stop()
	h := sha256.New()
	n, e := copyBounded(ctx, io.MultiWriter(f, h), io.LimitReader(resp.Body, m.cfg.MaxBytes+1), m.updateProgress(t.ID, 0), m.cfg.Bandwidth)
	if e != nil {
		return e
	}
	if n > m.cfg.MaxBytes {
		return problem("QUOTA_EXCEEDED", "source larger than quota")
	}
	if t.Size > 0 && t.Size != n {
		return problem("SOURCE_CHANGED", "declared source size differs from received size")
	}
	if resp.ContentLength >= 0 && resp.ContentLength != n {
		return io.ErrUnexpectedEOF
	}
	if _, ok := c.HasExtension("fsync@openssh.com"); ok {
		if e = f.Sync(); e != nil {
			return e
		}
	}
	if e = f.Close(); e != nil {
		return e
	}
	m.mu.Lock()
	p := m.tickets[t.ID]
	p.Size = n
	p.Offset = n
	p.SpaceChecked = checked
	p.UpdatedAt = time.Now()
	t = *p
	_ = m.saveLocked(p)
	m.mu.Unlock()
	return m.verifyCommit(ctx, t, c, h)
}
