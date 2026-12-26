package transfer

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"time"
)

func (m *Manager) newTicket(owner, op, host, p string, size int64, digest string) (Ticket, error) {
	if e := ValidatePath(p); e != nil {
		return Ticket{}, e
	}
	if size < 0 || size > m.cfg.MaxBytes {
		return Ticket{}, problem("QUOTA_EXCEEDED", "file size exceeds configured quota")
	}
	if digest != "" && !validDigest(digest) {
		return Ticket{}, problem("INVALID_ARGUMENT", "SHA256 must be 64 hex digits")
	}
	now := time.Now().UTC()
	t := Ticket{ID: randomID(16), Owner: owner, Operation: op, HostID: host, Path: path.Clean(p), Size: size, SHA256: strings.ToLower(digest), State: "pending", CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(30 * time.Minute), Mode: 0600}
	if op != "download" {
		t.TempPath = path.Join(path.Dir(p), ".cloudssh-"+t.ID+".part")
	}
	return t, nil
}
func (m *Manager) persistNew(t Ticket) (Ticket, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.ctx.Err() != nil {
		return Ticket{}, problem("CLOSED", "transfer manager is closed")
	}
	if len(m.tickets) >= 1000 {
		return Ticket{}, problem("QUOTA_EXCEEDED", "1000 retained transfers; remove old records")
	}
	m.tickets[t.ID] = &t
	if e := m.saveLocked(&t); e != nil {
		delete(m.tickets, t.ID)
		return Ticket{}, e
	}
	return t, nil
}
func (m *Manager) sign(t Ticket) (Ticket, error) {
	token := randomID(32)
	sum := sha256.Sum256([]byte(token))
	m.mu.Lock()
	p := m.tickets[t.ID]
	if p == nil {
		m.mu.Unlock()
		return Ticket{}, problem("NOT_FOUND", "ticket disappeared")
	}
	if m.closed {
		m.mu.Unlock()
		return Ticket{}, problem("CLOSED", "transfer manager is closed")
	}
	if p.State == "removing" || p.State == "committing" || p.State == "unknown" || p.State == "committed_metadata_error" {
		m.mu.Unlock()
		return Ticket{}, problem("INVALID_STATE", "transfer cannot issue a new authorization in this state")
	}
	p.SecretHash = hex.EncodeToString(sum[:])
	p.ExpiresAt = time.Now().UTC().Add(30 * time.Minute)
	if p.Operation == "download" && (p.State == "paused" || p.State == "cancelled") {
		p.State = "pending"
		p.Error = ""
	}
	e := m.saveLocked(p)
	t = *p
	m.mu.Unlock()
	if e != nil {
		return Ticket{}, e
	}
	t.URL = strings.TrimRight(m.cfg.PublicURL, "/") + "/data/" + t.ID + "/" + token
	t.TicketID = t.ID
	t.Method = "GET"
	if t.Operation == "upload" {
		t.Method = "PUT"
	}
	return t, nil
}
func (m *Manager) Download(ctx context.Context, owner, host, p string) (Ticket, error) {
	if e := ValidatePath(p); e != nil {
		return Ticket{}, e
	}
	c, done, e := m.remote(ctx, host)
	if e != nil {
		return Ticket{}, e
	}
	defer done()
	i, e := c.Stat(p)
	if e != nil {
		return Ticket{}, e
	}
	if !i.Mode().IsRegular() {
		return Ticket{}, problem("INVALID_PATH", "only regular files can be downloaded")
	}
	t, e := m.newTicket(owner, "download", host, p, i.Size(), "")
	if e != nil {
		return t, e
	}
	t.SourceVersion = Version(i)
	t, e = m.persistNew(t)
	if e != nil {
		return t, e
	}
	return m.sign(t)
}
func (m *Manager) Upload(ctx context.Context, owner, host, p string, size int64, digest string) (Ticket, error) {
	t, e := m.newTicket(owner, "upload", host, p, size, digest)
	if e != nil {
		return t, e
	}
	c, done, e := m.remote(ctx, host)
	if e != nil {
		return t, e
	}
	defer done()
	t.SpaceChecked, e = spaceAvailable(c, p, size)
	if e != nil {
		return t, e
	}
	if i, e := c.Stat(p); e == nil {
		t.Mode = uint32(i.Mode().Perm())
	}
	t, e = m.persistNew(t)
	if e != nil {
		return t, e
	}
	return m.sign(t)
}
func (m *Manager) Resume(ctx context.Context, id, owner string, admin bool, size int64, digest string) (Ticket, error) {
	t, e := m.Get(id, owner, admin)
	if e != nil {
		return t, e
	}
	if t.Operation == "download" {
		return m.sign(t)
	}
	if t.Operation != "upload" {
		return t, problem("INVALID_ARGUMENT", "use retry for gateway copy")
	}
	if t.State == "succeeded" || t.State == "committed_metadata_error" {
		return t, problem("ALREADY_COMPLETE", "destination already committed")
	}
	if t.State == "unknown" || t.State == "committing" {
		return t, problem("RECONCILIATION_REQUIRED", "inspect the possibly committed destination before retrying")
	}
	if t.SHA256 == "" || !strings.EqualFold(digest, t.SHA256) || size != t.Size {
		return t, problem("SOURCE_CHANGED", "resume requires matching original size and SHA256")
	}
	m.mu.Lock()
	_, busy := m.running[id]
	m.mu.Unlock()
	if busy {
		return t, problem("BUSY", "wait for active upload to stop")
	}
	c, done, e := m.remote(ctx, t.HostID)
	if e != nil {
		return t, e
	}
	defer done()
	off := int64(0)
	i, e := c.Lstat(t.TempPath)
	if e == nil {
		if !i.Mode().IsRegular() || i.Size() > t.Size {
			return t, problem("INVALID_PARTIAL", "unsafe partial file")
		}
		off = i.Size()
	} else if !os.IsNotExist(e) {
		return t, e
	}
	m.mu.Lock()
	p := m.tickets[id]
	if p == nil {
		m.mu.Unlock()
		return t, problem("NOT_FOUND", "upload removed during resume")
	}
	if _, busy := m.running[id]; busy {
		m.mu.Unlock()
		return t, problem("BUSY", "upload started while checking resume")
	}
	p.Offset = off
	p.State = "pending"
	p.Error = ""
	e = m.saveLocked(p)
	t = *p
	m.mu.Unlock()
	if e != nil {
		return t, e
	}
	return m.sign(t)
}
func (m *Manager) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/data/"), "/")
	if len(parts) != 2 || len(parts[1]) != 64 {
		http.Error(w, "invalid ticket", http.StatusUnauthorized)
		return
	}
	id, secret := parts[0], parts[1]
	sum := sha256.Sum256([]byte(secret))
	m.mu.Lock()
	t, ok := m.tickets[id]
	var snapshot Ticket
	if ok {
		snapshot = *t
	}
	m.mu.Unlock()
	if !ok || snapshot.SecretHash == "" || time.Now().After(snapshot.ExpiresAt) || subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(snapshot.SecretHash)) != 1 || snapshot.State == "cancelled" {
		http.Error(w, "expired or revoked ticket", http.StatusUnauthorized)
		return
	}
	if m.cfg.OwnerActive != nil && !m.cfg.OwnerActive(snapshot.Owner) {
		http.Error(w, "principal revoked", http.StatusForbidden)
		return
	}
	scope := "files:write"
	if snapshot.Operation == "download" {
		scope = "files:read"
	}
	if m.cfg.OwnerAllowed != nil && !m.cfg.OwnerAllowed(snapshot.Owner, scope, snapshot.HostID) {
		http.Error(w, "grant revoked", http.StatusForbidden)
		return
	}
	if snapshot.Operation == "download" && (r.Method == "GET" || r.Method == "HEAD") {
		m.serveDownload(w, r, snapshot)
		return
	}
	if snapshot.Operation == "upload" && r.Method == "PUT" {
		m.serveUpload(w, r, snapshot)
		return
	}
	w.Header().Set("Allow", snapshot.Method)
	http.Error(w, "method not allowed", 405)
}
func (m *Manager) serveDownload(w http.ResponseWriter, r *http.Request, t Ticket) {
	ctx, finish, e := m.beginAuthorized(t.ID, t.SecretHash)
	if e != nil {
		http.Error(w, e.Error(), 429)
		return
	}
	defer finish()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(r.Context(), cancel)
	defer stop()
	c, done, e := m.remote(ctx, t.HostID)
	if e != nil {
		m.finishError(t.ID, e)
		http.Error(w, "SSH unavailable", 502)
		return
	}
	defer done()
	f, e := c.Open(t.Path)
	if e != nil {
		http.Error(w, "file unavailable", 404)
		return
	}
	defer f.Close()
	stopClose := context.AfterFunc(ctx, func() { _ = f.Close() })
	defer stopClose()
	i, e := f.Stat()
	if e != nil || Version(i) != t.SourceVersion {
		http.Error(w, "source changed; request a new ticket", 409)
		return
	}
	etag := sha256.Sum256([]byte(t.SourceVersion + ":" + t.Path))
	w.Header().Set("ETag", `"`+hex.EncodeToString(etag[:])+`"`)
	w.Header().Set("Content-Type", "application/octet-stream")
	name := strings.Map(func(r rune) rune {
		if r < 32 || r == '"' || r == '\\' {
			return '_'
		}
		return r
	}, path.Base(t.Path))
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
	http.ServeContent(w, r, name, i.ModTime(), f)
}
func (m *Manager) serveUpload(w http.ResponseWriter, r *http.Request, t Ticket) {
	if t.State == "succeeded" || t.State == "committed_metadata_error" {
		http.Error(w, "already committed", 409)
		return
	}
	if t.State == "unknown" || t.State == "committing" {
		http.Error(w, "commit outcome requires explicit verification", 409)
		return
	}
	offset := int64(0)
	if raw := r.Header.Get("Upload-Offset"); raw != "" {
		var e error
		offset, e = strconv.ParseInt(raw, 10, 64)
		if e != nil {
			http.Error(w, "bad Upload-Offset", 400)
			return
		}
	}
	if offset != t.Offset {
		w.Header().Set("Upload-Offset", strconv.FormatInt(t.Offset, 10))
		http.Error(w, "offset mismatch", 409)
		return
	}
	if r.ContentLength >= 0 && r.ContentLength != t.Size-offset {
		http.Error(w, "Content-Length must equal remaining bytes", 400)
		return
	}
	ctx, finish, e := m.beginAuthorized(t.ID, t.SecretHash)
	if e != nil {
		http.Error(w, e.Error(), 429)
		return
	}
	defer finish()
	c, done, e := m.remote(ctx, t.HostID)
	if e != nil {
		m.finishError(t.ID, e)
		http.Error(w, "SSH unavailable", 502)
		return
	}
	defer done()
	// Request-body reads must end on cancellation; receiving local file bytes cannot
	// continue after the browser closes. Once fully received, verification continues.
	stopBody := context.AfterFunc(ctx, func() { _ = r.Body.Close() })
	defer stopBody()
	flag := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if offset > 0 {
		flag = os.O_RDWR
	}
	f, e := c.OpenFile(t.TempPath, flag)
	if e != nil {
		m.finishError(t.ID, e)
		http.Error(w, "cannot open partial file; explicitly resume existing upload", 409)
		return
	}
	defer f.Close()
	if offset == 0 {
		_ = f.Chmod(0600)
	}
	stopFile := context.AfterFunc(ctx, func() { _ = f.Close() })
	defer stopFile()
	h := sha256.New()
	if offset > 0 {
		i, e := f.Stat()
		if e != nil || i.Size() != offset {
			m.finishError(t.ID, problem("INVALID_PARTIAL", "partial file size changed"))
			http.Error(w, "partial file size changed", 409)
			return
		}
		if _, e = copyBounded(ctx, h, io.LimitReader(f, offset), nil, m.cfg.Bandwidth); e != nil {
			m.finishError(t.ID, e)
			http.Error(w, "partial read failed", 502)
			return
		}
		if _, e = f.Seek(offset, io.SeekStart); e != nil {
			m.finishError(t.ID, e)
			http.Error(w, "seek failed", 502)
			return
		}
	}
	m.setState(t.ID, "running", "")
	n, e := copyBounded(ctx, io.MultiWriter(f, h), io.LimitReader(r.Body, t.Size-offset+1), m.updateProgress(t.ID, offset), m.cfg.Bandwidth)
	m.mu.Lock()
	if p := m.tickets[t.ID]; p != nil {
		p.Offset = offset + n
		_ = m.saveLocked(p)
	}
	m.mu.Unlock()
	if e == nil && n != t.Size-offset {
		e = problem("INCOMPLETE_UPLOAD", "received length differs from declared source size")
	}
	if e == nil {
		if _, ok := c.HasExtension("fsync@openssh.com"); ok {
			e = f.Sync()
		}
	}
	if ce := f.Close(); e == nil {
		e = ce
	}
	if e == nil {
		e = m.verifyCommit(ctx, t, c, h)
	}
	if e != nil {
		m.finishError(t.ID, e)
		http.Error(w, safeError(e), 409)
		return
	}
	out, _ := m.Get(t.ID, t.Owner, false)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
