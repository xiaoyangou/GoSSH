package transfer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloudssh/internal/sshcore"
	"cloudssh/internal/testssh"
	"github.com/pkg/sftp"
)

type testStore struct {
	mu        sync.Mutex
	data      map[string]map[string]json.RawMessage
	failFinal bool
}

func (s *testStore) Put(kind, id string, v any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failFinal {
		if d, ok := v.(diskTicket); ok && d.State == "succeeded" {
			return errors.New("injected final metadata write failure")
		}
	}
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	if s.data == nil {
		s.data = map[string]map[string]json.RawMessage{}
	}
	if s.data[kind] == nil {
		s.data[kind] = map[string]json.RawMessage{}
	}
	s.data[kind][id] = b
	return nil
}
func (s *testStore) List(kind string) ([]json.RawMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []json.RawMessage{}
	for _, b := range s.data[kind] {
		out = append(out, append([]byte(nil), b...))
	}
	return out, nil
}
func (s *testStore) Delete(kind, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.data[kind], id)
	return nil
}

type fixture struct {
	m        *Manager
	ssh      *sshcore.Manager
	src, dst *testssh.Server
	store    *testStore
}

func setup(t *testing.T, cfg Config) *fixture {
	t.Helper()
	source, e := testssh.Start(testssh.Options{Root: t.TempDir()})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { source.Close() })
	target, e := testssh.Start(testssh.Options{Root: t.TempDir()})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { target.Close() })
	host := func(id string, s *testssh.Server) sshcore.Host {
		return sshcore.Host{ID: id, Address: s.Address, Port: s.Port, Username: s.Username, Password: s.Password, Fingerprint: s.Fingerprint}
	}
	hosts := map[string]sshcore.Host{"src": host("src", source), "dst": host("dst", target)}
	core, e := sshcore.New(sshcore.Config{DataDir: t.TempDir()}, func(_ context.Context, id string) (sshcore.Host, error) {
		v, ok := hosts[id]
		if !ok {
			return v, errors.New("unknown test host")
		}
		return v, nil
	}, nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { core.Close() })
	if cfg.PublicURL == "" {
		cfg.PublicURL = "https://cloudssh.example"
	}
	if cfg.MaxBytes == 0 {
		cfg.MaxBytes = 16 << 20
	}
	if cfg.Concurrent == 0 {
		cfg.Concurrent = 2
	}
	store := &testStore{}
	manager, e := New(cfg, core.IndependentSFTP, store)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { manager.Close() })
	return &fixture{manager, core, source, target, store}
}
func digest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
func serve(m *Manager, method, link string, body []byte, declared int64, headers map[string]string) *httptest.ResponseRecorder {
	u, _ := url.Parse(link)
	r := httptest.NewRequest(method, u.RequestURI(), bytes.NewReader(body))
	r.ContentLength = declared
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	m.ServeHTTP(w, r)
	return w
}
func waitIdle(t *testing.T, m *Manager, id string) Ticket {
	t.Helper()
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		_, busy := m.running[id]
		m.mu.Unlock()
		v, e := m.Get(id, "owner", true)
		if e != nil {
			t.Fatal(e)
		}
		if !busy {
			return v
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("transfer did not finish")
	return Ticket{}
}
func code(t *testing.T, err error, want string) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) || e.Code != want {
		t.Fatalf("want %s, got %v", want, err)
	}
}
func writeFile(t *testing.T, p string, b []byte) {
	t.Helper()
	if e := os.WriteFile(p, b, 0640); e != nil {
		t.Fatal(e)
	}
}
func readFile(t *testing.T, p string) []byte {
	t.Helper()
	b, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func TestUploadResumeAtomicCommitAndDownloadRange(t *testing.T) {
	f := setup(t, Config{})
	payload := bytes.Repeat([]byte{0, 1, 2, 255, 128, 44, 99}, 120000)
	target := filepath.Join(f.dst.Root, "upload.bin")
	old := []byte("old complete destination")
	writeFile(t, target, old)
	ticket, e := f.m.Upload(context.Background(), "owner", "dst", target, int64(len(payload)), digest(payload))
	if e != nil {
		t.Fatal(e)
	}
	half := len(payload) / 2
	w := serve(f.m, "PUT", ticket.URL, payload[:half], int64(len(payload)), nil)
	if w.Code != 409 {
		t.Fatalf("interrupted upload status %d: %s", w.Code, w.Body.String())
	}
	if !bytes.Equal(readFile(t, target), old) {
		t.Fatal("incomplete upload clobbered destination")
	}
	saved, _ := f.m.Get(ticket.ID, "owner", false)
	if saved.Offset != int64(half) || saved.State != "failed" {
		t.Fatalf("partial state %+v", saved)
	}
	_, e = f.m.Resume(context.Background(), ticket.ID, "owner", false, int64(len(payload)), strings.Repeat("0", 64))
	code(t, e, "SOURCE_CHANGED")
	resumed, e := f.m.Resume(context.Background(), ticket.ID, "owner", false, int64(len(payload)), digest(payload))
	if e != nil {
		t.Fatal(e)
	}
	if resumed.Offset != int64(half) {
		t.Fatal("resume offset incorrect")
	}
	w = serve(f.m, "PUT", ticket.URL, payload[half:], int64(len(payload)-half), map[string]string{"Upload-Offset": "420000"})
	if w.Code != 401 {
		t.Fatalf("old signed ticket should be revoked, got %d", w.Code)
	}
	w = serve(f.m, "PUT", resumed.URL, payload[half:], int64(len(payload)-half), map[string]string{"Upload-Offset": "420000"})
	if w.Code != 200 {
		t.Fatalf("resume %d: %s", w.Code, w.Body.String())
	}
	saved, _ = f.m.Get(ticket.ID, "owner", false)
	if saved.State != "succeeded" || saved.ReceivedSHA256 != digest(payload) || saved.TargetSHA256 != digest(payload) {
		t.Fatalf("verification %+v", saved)
	}
	if !bytes.Equal(readFile(t, target), payload) {
		t.Fatal("uploaded bytes differ")
	}
	stat, _ := os.Stat(target)
	if stat.Mode().Perm() != 0640 {
		t.Fatalf("destination mode not preserved: %v", stat.Mode())
	}
	download, e := f.m.Download(context.Background(), "owner", "dst", target)
	if e != nil {
		t.Fatal(e)
	}
	w = serve(f.m, "GET", download.URL, nil, 0, map[string]string{"Range": "bytes=123-456"})
	if w.Code != 206 || !bytes.Equal(w.Body.Bytes(), payload[123:457]) {
		t.Fatalf("Range %d %d", w.Code, w.Body.Len())
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("missing data channel privacy headers")
	}
	w = serve(f.m, "HEAD", download.URL, nil, 0, nil)
	if w.Code != 200 || w.Body.Len() != 0 {
		t.Fatalf("HEAD %d %d", w.Code, w.Body.Len())
	}
	w = serve(f.m, "GET", download.URL, nil, 0, map[string]string{"Range": "bytes=99999999-"})
	if w.Code != 416 {
		t.Fatalf("invalid range %d", w.Code)
	}
	writeFile(t, target, []byte("changed size"))
	w = serve(f.m, "GET", download.URL, nil, 0, nil)
	if w.Code != 409 {
		t.Fatalf("changed source status %d", w.Code)
	}
}
func TestCopyAcrossHostsAndIndependentSourceValidation(t *testing.T) {
	f := setup(t, Config{Bandwidth: 256 << 10})
	payload := bytes.Repeat([]byte("abcdefgh"), 64<<10)
	source := filepath.Join(f.src.Root, "source.bin")
	target := filepath.Join(f.dst.Root, "target.bin")
	writeFile(t, source, payload)
	writeFile(t, target, []byte("preserved"))
	ticket, e := f.m.Copy(context.Background(), "owner", "src", source, "dst", target)
	if e != nil {
		t.Fatal(e)
	}
	// Mutate an already-copied source byte while retaining exactly the same size
	// and timestamp. SFTP v3 stat alone cannot detect this change.
	original, _ := os.Stat(source)
	deadline := time.Now().Add(5 * time.Second)
	mutated := false
	for time.Now().Before(deadline) {
		info, e := os.Stat(ticket.TempPath)
		if e == nil && info.Size() >= 384<<10 {
			file, e := os.OpenFile(source, os.O_WRONLY, 0)
			if e != nil {
				t.Fatal(e)
			}
			_, e = file.WriteAt([]byte("Z"), 0)
			file.Close()
			if e != nil {
				t.Fatal(e)
			}
			if e = os.Chtimes(source, original.ModTime(), original.ModTime()); e != nil {
				t.Fatal(e)
			}
			mutated = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !mutated {
		t.Fatal("failed to inject source change")
	}
	result := waitIdle(t, f.m, ticket.ID)
	if result.State != "failed" || !strings.Contains(result.Error, "SOURCE_CHANGED") {
		t.Fatalf("source mutation was not stopped: %+v", result)
	}
	if string(readFile(t, target)) != "preserved" {
		t.Fatal("changed source overwrote complete destination")
	}
	if e = f.m.Remove(context.Background(), ticket.ID, "owner", false); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(ticket.TempPath); !os.IsNotExist(e) {
		t.Fatal("partial cleanup failed")
	}
	writeFile(t, source, payload)
	ticket, e = f.m.Copy(context.Background(), "owner", "src", source, "dst", target)
	if e != nil {
		t.Fatal(e)
	}
	result = waitIdle(t, f.m, ticket.ID)
	if result.State != "succeeded" || result.TargetSHA256 != digest(payload) || result.ReceivedSHA256 != digest(payload) {
		t.Fatalf("copy %+v", result)
	}
	if !bytes.Equal(readFile(t, target), payload) {
		t.Fatal("cross-host bytes differ")
	}
}
func TestCopyPauseResumeAndChangedPrefix(t *testing.T) {
	f := setup(t, Config{Bandwidth: 512 << 10})
	payload := bytes.Repeat([]byte("source-data"), 100000)
	source := filepath.Join(f.src.Root, "source.bin")
	target := filepath.Join(f.dst.Root, "target.bin")
	writeFile(t, source, payload)
	ticket, e := f.m.Copy(context.Background(), "owner", "src", source, "dst", target)
	if e != nil {
		t.Fatal(e)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		i, e := os.Stat(ticket.TempPath)
		if e == nil && i.Size() >= 65536 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if e = f.m.Pause(ticket.ID, "owner", false); e != nil {
		t.Fatal(e)
	}
	result := waitIdle(t, f.m, ticket.ID)
	if result.State != "paused" {
		t.Fatalf("pause %+v", result)
	}
	_, e = f.m.Retry(context.Background(), ticket.ID, "owner", false)
	if e != nil {
		t.Fatal(e)
	}
	result = waitIdle(t, f.m, ticket.ID)
	if result.State != "succeeded" || result.TargetSHA256 != digest(payload) {
		t.Fatalf("resumed %+v", result)
	}
}
func TestTicketExpiryRevocationScopesAndPathBinding(t *testing.T) {
	var allowed atomic.Bool
	allowed.Store(true)
	f := setup(t, Config{OwnerActive: func(string) bool { return allowed.Load() }, OwnerAllowed: func(owner, scope, host string) bool { return allowed.Load() && owner == "owner" && host == "dst" }})
	source := filepath.Join(f.dst.Root, "secret")
	writeFile(t, source, []byte("authorized"))
	ticket, e := f.m.Download(context.Background(), "owner", "dst", source)
	if e != nil {
		t.Fatal(e)
	}
	_, e = f.m.Get(ticket.ID, "intruder", false)
	code(t, e, "FORBIDDEN")
	w := serve(f.m, "GET", ticket.URL+"/../../another-file", nil, 0, nil)
	if w.Code != 401 {
		t.Fatalf("path substitution accepted %d", w.Code)
	}
	allowed.Store(false)
	w = serve(f.m, "GET", ticket.URL, nil, 0, nil)
	if w.Code != 403 {
		t.Fatalf("revoked principal accepted %d", w.Code)
	}
	allowed.Store(true)
	f.m.mu.Lock()
	f.m.tickets[ticket.ID].ExpiresAt = time.Now().Add(-time.Second)
	f.m.mu.Unlock()
	w = serve(f.m, "GET", ticket.URL, nil, 0, nil)
	if w.Code != 401 {
		t.Fatalf("expired ticket accepted %d", w.Code)
	}
	renewed, e := f.m.Resume(context.Background(), ticket.ID, "owner", false, 0, "")
	if e != nil {
		t.Fatal(e)
	}
	if e = f.m.Cancel(ticket.ID, "owner", false); e != nil {
		t.Fatal(e)
	}
	w = serve(f.m, "GET", renewed.URL, nil, 0, nil)
	if w.Code != 401 {
		t.Fatalf("cancelled ticket accepted %d", w.Code)
	}
}
func TestUploadDigestFailureAndCommitMetadataFailure(t *testing.T) {
	f := setup(t, Config{})
	target := filepath.Join(f.dst.Root, "stable")
	writeFile(t, target, []byte("original"))
	payload := []byte("new bytes")
	ticket, e := f.m.Upload(context.Background(), "owner", "dst", target, int64(len(payload)), strings.Repeat("0", 64))
	if e != nil {
		t.Fatal(e)
	}
	w := serve(f.m, "PUT", ticket.URL, payload, int64(len(payload)), nil)
	if w.Code != 409 || !strings.Contains(w.Body.String(), "SOURCE_CHECKSUM_MISMATCH") {
		t.Fatalf("digest %d %s", w.Code, w.Body.String())
	}
	if string(readFile(t, target)) != "original" {
		t.Fatal("digest mismatch clobbered target")
	}
	ticket, e = f.m.Upload(context.Background(), "owner", "dst", target, int64(len(payload)), digest(payload))
	if e != nil {
		t.Fatal(e)
	}
	f.store.mu.Lock()
	f.store.failFinal = true
	f.store.mu.Unlock()
	w = serve(f.m, "PUT", ticket.URL, payload, int64(len(payload)), nil)
	if !strings.Contains(w.Body.String(), "COMMITTED_METADATA_ERROR") {
		t.Fatalf("final save error hidden: %d %s", w.Code, w.Body.String())
	}
	saved, _ := f.m.Get(ticket.ID, "owner", false)
	if saved.State != "committed_metadata_error" || string(readFile(t, target)) != string(payload) {
		t.Fatalf("commit outcome wrong: %+v", saved)
	}
	_, e = f.m.Resume(context.Background(), ticket.ID, "owner", false, int64(len(payload)), digest(payload))
	code(t, e, "ALREADY_COMPLETE")
}
func TestRestartUnknownCommitAndClosedManager(t *testing.T) {
	f := setup(t, Config{})
	ticket, e := f.m.newTicket("owner", "copy", "dst", filepath.Join(f.dst.Root, "dst"), 1, "")
	if e != nil {
		t.Fatal(e)
	}
	ticket.State = "committing"
	_, e = f.m.persistNew(ticket)
	if e != nil {
		t.Fatal(e)
	}
	_ = f.m.Close()
	next, e := New(Config{}, f.ssh.IndependentSFTP, f.store)
	if e != nil {
		t.Fatal(e)
	}
	defer next.Close()
	saved, e := next.Get(ticket.ID, "owner", false)
	if e != nil || saved.State != "unknown" {
		t.Fatalf("restart commit %+v %v", saved, e)
	}
	_, e = next.Retry(context.Background(), ticket.ID, "owner", false)
	code(t, e, "RECONCILIATION_REQUIRED")
	_, _, e = f.m.begin(ticket.ID)
	code(t, e, "CLOSED")
}

func TestTargetVerificationSpaceAndPermissionFailures(t *testing.T) {
	f := setup(t, Config{})
	target := filepath.Join(f.dst.Root, "published")
	writeFile(t, target, []byte("unchanged"))
	c, done, e := f.ssh.SFTP(context.Background(), "dst")
	if e != nil {
		t.Fatal(e)
	}
	defer done()
	checked, e := spaceAvailable(c, target, 1<<62)
	if !checked {
		t.Fatal("fixture supports statvfs; actual capacity check was skipped")
	}
	code(t, e, "NO_SPACE")
	ticket, e := f.m.newTicket("owner", "copy", "dst", target, 5, "")
	if e != nil {
		t.Fatal(e)
	}
	_, e = f.m.persistNew(ticket)
	if e != nil {
		t.Fatal(e)
	}
	writeFile(t, ticket.TempPath, []byte("wrong"))
	h := sha256.New()
	_, _ = h.Write([]byte("right"))
	e = f.m.verifyCommit(context.Background(), ticket, c, h)
	code(t, e, "TARGET_CHECKSUM_MISMATCH")
	if string(readFile(t, target)) != "unchanged" {
		t.Fatal("target corruption was committed")
	}
	protected := filepath.Join(f.dst.Root, "read-only")
	if e = os.Mkdir(protected, 0500); e != nil {
		t.Fatal(e)
	}
	defer os.Chmod(protected, 0700)
	upload, e := f.m.Upload(context.Background(), "owner", "dst", filepath.Join(protected, "denied"), 5, digest([]byte("bytes")))
	if e != nil {
		t.Fatal(e)
	}
	w := serve(f.m, "PUT", upload.URL, []byte("bytes"), 5, nil)
	if w.Code == 200 {
		t.Fatal("read-only parent accepted upload")
	}
	saved, _ := f.m.Get(upload.ID, "owner", false)
	if saved.State != "failed" {
		t.Fatalf("permission failure not persisted: %+v", saved)
	}
}
func TestSSRFAndBoundedIO(t *testing.T) {
	for _, raw := range []string{"http://example.com/x", "https://user:pass@example.com/x", "https://example.com:8443/x", "https://localhost/x", "https://metadata.google.internal/x", "https://127.0.0.1/x", "https://169.254.169.254/x", "https://10.0.0.1/x", "https://[::1]/x", "https://[::ffff:127.0.0.1]/x", "https://192.0.2.1/x"} {
		if _, e := validateURL(raw, nil); e == nil {
			t.Errorf("SSRF URL accepted: %s", raw)
		}
	}
	for _, address := range []string{"127.0.0.1", "10.1.1.1", "100.64.0.1", "169.254.169.254", "192.168.1.1", "192.88.99.1", "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "2001:db8::1", "2001::7f00:1", "2002:7f00:1::1"} {
		if publicIP(netip.MustParseAddr(address)) {
			t.Errorf("non-public IP accepted: %s", address)
		}
	}
	if _, e := validateURL("https://files.example.com/blob", []string{"*.example.com"}); e != nil {
		t.Fatal(e)
	}
	if _, e := validateURL("https://evil-example.com/blob", []string{"*.example.com"}); e == nil {
		t.Fatal("allowlist suffix bypass")
	}
	client := safeHTTPClient(nil)
	request, _ := http.NewRequest("GET", "https://127.0.0.1/x", nil)
	if _, e := client.Do(request); e == nil {
		t.Fatal("dial-time SSRF accepted loopback")
	}
	client.CloseIdleConnections()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out bytes.Buffer
	if n, e := copyBounded(ctx, &out, strings.NewReader("never"), nil, 0); n != 0 || e != context.Canceled {
		t.Fatalf("cancelled copy %d %v", n, e)
	}
	short := shortWriter{}
	if _, e := copyBounded(context.Background(), short, strings.NewReader("payload"), nil, 0); e != io.ErrShortWrite {
		t.Fatalf("short write %v", e)
	}
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestListStablePaginationOrder(t *testing.T) {
	m, e := New(Config{}, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	at := time.Now().UTC()
	m.mu.Lock()
	m.tickets["b"] = &Ticket{ID: "b", Owner: "owner", CreatedAt: at}
	m.tickets["a"] = &Ticket{ID: "a", Owner: "owner", CreatedAt: at}
	m.tickets["new"] = &Ticket{ID: "new", Owner: "owner", CreatedAt: at.Add(time.Second)}
	m.tickets["private"] = &Ticket{ID: "private", Owner: "other", CreatedAt: at.Add(2 * time.Second)}
	m.mu.Unlock()
	for i := 0; i < 25; i++ {
		items := m.List("owner", false)
		if len(items) != 3 || items[0].ID != "new" || items[1].ID != "a" || items[2].ID != "b" {
			t.Fatalf("unstable list: %+v", items)
		}
	}
}

func TestExpiryKeepsCleanupMetadataUntilRemoteAvailable(t *testing.T) {
	f := setup(t, Config{})
	var online atomic.Bool
	store := &testStore{}
	m, e := New(Config{Retention: time.Hour}, func(ctx context.Context, id string) (*sftp.Client, func(), error) {
		if !online.Load() {
			return nil, nil, errors.New("target temporarily unavailable")
		}
		return f.ssh.SFTP(ctx, id)
	}, store)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	at := time.Now().Add(-2 * time.Hour)
	ticket := Ticket{ID: "cleanup", HostID: "dst", Owner: "owner", Operation: "upload", TempPath: filepath.Join(f.dst.Root, "partial"), State: "failed", CreatedAt: at, UpdatedAt: at, ExpiresAt: at}
	writeFile(t, ticket.TempPath, []byte("partial"))
	m.mu.Lock()
	m.tickets[ticket.ID] = &ticket
	m.mu.Unlock()
	m.prune(time.Now())
	saved, e := m.Get(ticket.ID, "owner", false)
	if e != nil || saved.State != "removing" || !strings.Contains(saved.Error, "cleanup pending") {
		t.Fatalf("lost partial cleanup metadata: %+v %v", saved, e)
	}
	online.Store(true)
	m.prune(time.Now())
	_, e = m.Get(ticket.ID, "owner", false)
	code(t, e, "NOT_FOUND")
	if _, e = os.Stat(ticket.TempPath); !os.IsNotExist(e) {
		t.Fatal("partial not removed after target returned")
	}
}
