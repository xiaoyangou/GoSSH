package sshcore

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"cloudssh/internal/testssh"
	"golang.org/x/crypto/ssh"
)

type memoryStore struct {
	mu   sync.Mutex
	rows map[string]map[string]json.RawMessage
}

func newStore() *memoryStore { return &memoryStore{rows: make(map[string]map[string]json.RawMessage)} }
func (s *memoryStore) Put(kind, id string, v any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	if s.rows[kind] == nil {
		s.rows[kind] = make(map[string]json.RawMessage)
	}
	s.rows[kind][id] = b
	return nil
}
func (s *memoryStore) List(kind string) ([]json.RawMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []json.RawMessage{}
	for _, v := range s.rows[kind] {
		out = append(out, append([]byte(nil), v...))
	}
	return out, nil
}
func (s *memoryStore) Delete(kind, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.rows[kind], id)
	return nil
}

type hostMap struct {
	mu    sync.Mutex
	hosts map[string]Host
}

func (h *hostMap) get(_ context.Context, id string) (Host, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	v, ok := h.hosts[id]
	if !ok {
		return Host{}, problem("NOT_FOUND", "test host not found")
	}
	return v, nil
}
func (h *hostMap) put(v Host) { h.mu.Lock(); h.hosts[v.ID] = v; h.mu.Unlock() }
func newTarget(t *testing.T, opt testssh.Options) *testssh.Server {
	t.Helper()
	if opt.Root == "" {
		opt.Root = t.TempDir()
	}
	s, e := testssh.Start(opt)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}
func hostFor(id string, s *testssh.Server) Host {
	return Host{ID: id, Name: id, Address: s.Address, Port: s.Port, Username: s.Username, Password: s.Password, Fingerprint: s.Fingerprint}
}
func newManager(t *testing.T, h *hostMap, store Persistence) *Manager {
	t.Helper()
	m, e := New(Config{DataDir: t.TempDir(), ConnectTimeout: 2 * time.Second, AuthTimeout: 3 * time.Second, KeepAlive: time.Second, MaxSessions: 16, HistoryBytes: 2 << 20}, h.get, store)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m
}
func expectCode(t *testing.T, err error, code string) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) || e.Code != code {
		t.Fatalf("wanted %s, got %v", code, err)
	}
}
func readUntil(t *testing.T, m *Manager, id string, cursor int64, want string) (string, int64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var b strings.Builder
	for time.Now().Before(deadline) {
		r, e := m.ReadShell(context.Background(), id, cursor, 32<<10, 100*time.Millisecond)
		if e != nil {
			t.Fatal(e)
		}
		b.Write(r.Data)
		cursor = r.NextCursor
		if strings.Contains(b.String(), want) {
			return b.String(), cursor
		}
	}
	t.Fatalf("did not see %q in %q", want, b.String())
	return "", cursor
}

func TestHostKeyProbeAndPinning(t *testing.T) {
	s := newTarget(t, testssh.Options{})
	h := hostFor("h", s)
	h.Fingerprint = ""
	hosts := &hostMap{hosts: map[string]Host{"h": h}}
	m := newManager(t, hosts, nil)
	probe, e := m.Probe(context.Background(), "h")
	if e != nil || probe.Fingerprint != s.Fingerprint {
		t.Fatalf("probe %v %+v", e, probe)
	}
	expectCode(t, m.Connect(context.Background(), "h"), "HOST_KEY_UNTRUSTED")
	h.Fingerprint = s.Fingerprint
	hosts.put(h)
	if e = m.Connect(context.Background(), "h"); e != nil {
		t.Fatal(e)
	}
	_ = m.Disconnect("h")
	h.Fingerprint = "SHA256:not-the-key"
	hosts.put(h)
	expectCode(t, m.Connect(context.Background(), "h"), "HOST_KEY_CHANGED")
}
func TestKeyTypesAndEncryptedPrivateKeys(t *testing.T) {
	for _, kind := range []string{"ed25519", "rsa", "ecdsa"} {
		t.Run(kind, func(t *testing.T) {
			var key any
			var pub ssh.PublicKey
			if kind == "rsa" {
				v, e := rsa.GenerateKey(rand.Reader, 2048)
				if e != nil {
					t.Fatal(e)
				}
				key = v
				pub, _ = ssh.NewPublicKey(&v.PublicKey)
			}
			if kind == "ecdsa" {
				v, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if e != nil {
					t.Fatal(e)
				}
				key = v
				pub, _ = ssh.NewPublicKey(&v.PublicKey)
			}
			opts := testssh.Options{}
			if pub != nil {
				opts.AuthorizedKeys = []ssh.PublicKey{pub}
			}
			s := newTarget(t, opts)
			if key == nil {
				var e error
				key, e = ssh.ParseRawPrivateKey([]byte(s.PrivateKey))
				if e != nil {
					t.Fatal(e)
				}
			}
			block, e := ssh.MarshalPrivateKeyWithPassphrase(key, "integration", []byte("temporary-passphrase"))
			if e != nil {
				t.Fatal(e)
			}
			h := hostFor("key", s)
			h.Password = ""
			h.PrivateKey = string(pem.EncodeToMemory(block))
			h.Passphrase = "temporary-passphrase"
			hosts := &hostMap{hosts: map[string]Host{"key": h}}
			m := newManager(t, hosts, nil)
			if e = m.Connect(context.Background(), "key"); e != nil {
				t.Fatal(e)
			}
			_ = m.Disconnect("key")
			h.Passphrase = "wrong"
			hosts.put(h)
			expectCode(t, m.Connect(context.Background(), "key"), "INVALID_PRIVATE_KEY")
		})
	}
}
func TestJumpChainAndOTP(t *testing.T) {
	a := newTarget(t, testssh.Options{})
	b := newTarget(t, testssh.Options{})
	target := newTarget(t, testssh.Options{KeyboardInteractive: true, OTP: "123456"})
	h := hostFor("target", target)
	h.Password = ""
	h.JumpIDs = []string{"a", "b"}
	hosts := &hostMap{hosts: map[string]Host{"a": hostFor("a", a), "b": hostFor("b", b), "target": h}}
	m := newManager(t, hosts, nil)
	done := make(chan error, 1)
	go func() { done <- m.Connect(context.Background(), "target") }()
	deadline := time.Now().Add(3 * time.Second)
	var challenge AuthChallenge
	for time.Now().Before(deadline) {
		qs := m.AuthChallenges()
		if len(qs) > 0 {
			challenge = qs[0]
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if challenge.HostID != "target" || len(challenge.Questions) != 1 {
		t.Fatalf("missing OTP challenge: %+v", challenge)
	}
	if e := m.AnswerAuth(challenge.ID, []string{"123456"}); e != nil {
		t.Fatal(e)
	}
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	_ = m.Disconnect("target")
	bad := hostFor("b", b)
	bad.Fingerprint = "changed"
	hosts.put(bad)
	expectCode(t, m.Connect(context.Background(), "target"), "HOST_KEY_CHANGED")
}
func TestPersistentShellAndLease(t *testing.T) {
	s := newTarget(t, testssh.Options{})
	hosts := &hostMap{hosts: map[string]Host{"h": hostFor("h", s)}}
	m := newManager(t, hosts, newStore())
	sh, e := m.OpenShell(context.Background(), ShellOptions{HostID: "h", Owner: "web:a"})
	if e != nil {
		t.Fatal(e)
	}
	if e = m.WriteShell(sh.ID, "web:a", "mkdir -p nested; cd nested; export CLOUDSSH_TEST=retained; printf 'FIRST:%s\\n' \"$CLOUDSSH_TEST\"\n"); e != nil {
		t.Fatal(e)
	}
	_, cursor := readUntil(t, m, sh.ID, 0, "FIRST:retained")
	// No browser/WebSocket is attached between these reads. This is the same shell.
	time.Sleep(50 * time.Millisecond)
	reopened, e := m.OpenShell(context.Background(), ShellOptions{SessionID: sh.ID, Owner: "web:b"})
	if e != nil || reopened.ID != sh.ID {
		t.Fatalf("attach %+v %v", reopened, e)
	}
	expectCode(t, m.WriteShell(sh.ID, "web:b", "echo unwanted\n"), "INPUT_LOCKED")
	if _, e = m.ControlShell(context.Background(), sh.ID, "web:b", "takeover", 0, 0); e != nil {
		t.Fatal(e)
	}
	if e = m.WriteShell(sh.ID, "web:b", "printf 'SECOND:%s:%s\\n' \"$CLOUDSSH_TEST\" \"${PWD##*/}\"\n"); e != nil {
		t.Fatal(e)
	}
	_, cursor = readUntil(t, m, sh.ID, cursor, "SECOND:retained:nested")
	expectCode(t, m.WriteShell(sh.ID, "web:a", "echo unwanted\n"), "INPUT_LOCKED")
	if _, e = m.ControlShell(context.Background(), sh.ID, "web:b", "resize", 132, 42); e != nil {
		t.Fatal(e)
	}
	if e = m.WriteShell(sh.ID, "web:b", "sleep 30\n"); e != nil {
		t.Fatal(e)
	}
	time.Sleep(80 * time.Millisecond)
	if _, e = m.ControlShell(context.Background(), sh.ID, "web:b", "interrupt", 0, 0); e != nil {
		t.Fatal(e)
	}
	if e = m.WriteShell(sh.ID, "web:b", "printf 'AFTER-INT\\n'\n"); e != nil {
		t.Fatal(e)
	}
	_, _ = readUntil(t, m, sh.ID, cursor, "AFTER-INT\r\n")
	if _, e = m.ControlShell(context.Background(), sh.ID, "web:b", "close", 0, 0); e != nil {
		t.Fatal(e)
	}
}
func TestExecExitStreamsInputAndDetachedLifetime(t *testing.T) {
	s := newTarget(t, testssh.Options{})
	hosts := &hostMap{hosts: map[string]Host{"h": hostFor("h", s)}}
	m := newManager(t, hosts, newStore())
	ctx, cancel := context.WithCancel(context.Background())
	j, e := m.StartExec(ctx, ExecOptions{HostID: "h", Owner: "mcp:a", Cwd: s.Root, Env: map[string]string{"X": "hello ' world"}, Stdin: "payload\n", Command: "sleep .05; read x; printf '%s|%s|%s' \"$X\" \"$x\" \"$PWD\"; printf stderr-only >&2; exit 37", IdempotencyKey: "test"})
	if e != nil {
		t.Fatal(e)
	}
	cancel()
	j, e = m.WaitJob(context.Background(), j.ID, 5*time.Second)
	if e != nil || j.ExitCode == nil || *j.ExitCode != 37 || j.State != "failed" {
		t.Fatalf("job %+v %v", j, e)
	}
	out, e := m.ReadJob(context.Background(), j.ID, "stdout", 0, 32768, 0)
	if e != nil || out.Text != "hello ' world|payload|"+s.Root {
		t.Fatalf("stdout %q %v", out.Text, e)
	}
	er, e := m.ReadJob(context.Background(), j.ID, "stderr", 0, 32768, 0)
	if e != nil || er.Text != "stderr-only" {
		t.Fatalf("stderr %q %v", er.Text, e)
	}
	_, e = m.StartExec(context.Background(), ExecOptions{HostID: "h", Owner: "mcp:a", Command: "echo would-be-duplicate", IdempotencyKey: "test"})
	expectCode(t, e, "IDEMPOTENCY_CONFLICT")
}
func TestExecOutputCursorAndCancellation(t *testing.T) {
	s := newTarget(t, testssh.Options{})
	hosts := &hostMap{hosts: map[string]Host{"h": hostFor("h", s)}}
	m := newManager(t, hosts, nil)
	j, e := m.StartExec(context.Background(), ExecOptions{HostID: "h", Owner: "mcp", Command: "head -c 100000 /dev/zero | tr '\\000' x"})
	if e != nil {
		t.Fatal(e)
	}
	j, e = m.WaitJob(context.Background(), j.ID, 5*time.Second)
	if e != nil || j.State != "succeeded" {
		t.Fatalf("%+v %v", j, e)
	}
	r, e := m.ReadJob(context.Background(), j.ID, "stdout", 0, 16384, 0)
	if e != nil || len(r.Data) != 16384 || !r.Truncated {
		t.Fatalf("%+v %v", r, e)
	}
	var out bytes.Buffer
	if e = m.CopyJobLog(context.Background(), j.ID, "stdout", &out); e != nil || out.Len() != 100000 {
		t.Fatalf("length %d, %v", out.Len(), e)
	}
	j, e = m.StartExec(context.Background(), ExecOptions{HostID: "h", Owner: "mcp", Command: "sleep 30", Timeout: 100 * time.Millisecond})
	if e != nil {
		t.Fatal(e)
	}
	j, e = m.WaitJob(context.Background(), j.ID, 5*time.Second)
	if e != nil || j.State != "timed_out" || !j.CancelVerified {
		t.Fatalf("timeout %+v %v", j, e)
	}
}
func TestSFTPAndForwarding(t *testing.T) {
	s := newTarget(t, testssh.Options{})
	hosts := &hostMap{hosts: map[string]Host{"h": hostFor("h", s)}}
	m := newManager(t, hosts, nil)
	client, release, e := m.SFTP(context.Background(), "h")
	if e != nil {
		t.Fatal(e)
	}
	defer release()
	defer client.Close()
	path := filepath.Join(s.Root, "binary.dat")
	f, e := client.Create(path)
	if e != nil {
		t.Fatal(e)
	}
	payload := make([]byte, 1<<20)
	_, _ = rand.Read(payload)
	if _, e = f.Write(payload); e != nil {
		t.Fatal(e)
	}
	_ = f.Close()
	r, e := client.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	hasher := sha256.New()
	if _, e = io.Copy(hasher, r); e != nil {
		t.Fatal(e)
	}
	_ = r.Close()
	want := sha256.Sum256(payload)
	if hex.EncodeToString(hasher.Sum(nil)) != hex.EncodeToString(want[:]) {
		t.Fatal("SFTP SHA256 mismatch")
	}
	echo, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer echo.Close()
	go func() {
		for {
			c, e := echo.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	for _, kind := range []string{"local", "remote", "dynamic"} {
		t.Run(kind, func(t *testing.T) {
			info, e := m.OpenTunnel(context.Background(), TunnelOptions{HostID: "h", Owner: "web", Kind: kind, Target: echo.Addr().String()})
			if e != nil {
				t.Fatal(e)
			}
			defer m.StopTunnel(info.ID)
			c, e := net.DialTimeout("tcp", info.Listen, time.Second)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(3 * time.Second))
			if kind == "dynamic" {
				_, _ = c.Write([]byte{5, 1, 0})
				response := make([]byte, 2)
				if _, e = io.ReadFull(c, response); e != nil || response[1] != 0 {
					t.Fatalf("SOCKS greeting %v %v", response, e)
				}
				addr := echo.Addr().(*net.TCPAddr)
				request := []byte{5, 1, 0, 1, 127, 0, 0, 1, byte(addr.Port >> 8), byte(addr.Port)}
				_, _ = c.Write(request)
				response = make([]byte, 10)
				if _, e = io.ReadFull(c, response); e != nil || response[1] != 0 {
					t.Fatalf("SOCKS CONNECT %v %v", response, e)
				}
			}
			_, _ = c.Write([]byte("echo-payload"))
			got := make([]byte, len("echo-payload"))
			if _, e = io.ReadFull(c, got); e != nil || string(got) != "echo-payload" {
				t.Fatalf("tunnel %q %v", got, e)
			}
		})
	}
	_, e = m.OpenTunnel(context.Background(), TunnelOptions{HostID: "h", Owner: "web", Kind: "local", Listen: "0.0.0.0:0", Target: echo.Addr().String()})
	expectCode(t, e, "FORBIDDEN")
	_, e = m.OpenTunnel(context.Background(), TunnelOptions{HostID: "h", Owner: "web", Kind: "local", Target: "169.254.169.254:80"})
	expectCode(t, e, "FORBIDDEN")
}
func TestRestartNeverReplaysAndMarksLost(t *testing.T) {
	s := newTarget(t, testssh.Options{})
	h := &hostMap{hosts: map[string]Host{"h": hostFor("h", s)}}
	store := newStore()
	dir := t.TempDir()
	cfg := Config{DataDir: dir}
	id := randomID()
	_ = store.Put("jobs", id, JobInfo{ID: id, HostID: "h", Owner: "mcp", State: "running", CreatedAt: time.Now()})
	sid := randomID()
	_ = store.Put("shells", sid, ShellInfo{ID: sid, HostID: "h", State: "connected", Tmux: false})
	tmuxid := randomID()
	_ = store.Put("shells", tmuxid, ShellInfo{ID: tmuxid, HostID: "h", State: "connected", Tmux: true, TmuxName: "cloudssh_" + tmuxid})
	m, e := New(cfg, h.get, store)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	j, e := m.Job(id)
	if e != nil || j.State != "unknown" {
		t.Fatalf("%+v %v", j, e)
	}
	sh, e := m.Shell(sid)
	if e != nil || sh.State != "lost" {
		t.Fatalf("%+v %v", sh, e)
	}
	tm, e := m.Shell(tmuxid)
	if e != nil || tm.State != "recoverable" {
		t.Fatalf("%+v %v", tm, e)
	}
	if len(m.Connections()) != 0 {
		t.Fatal("restoration must not blindly reconnect/replay")
	}
	_, e = m.OpenShell(context.Background(), ShellOptions{SessionID: sid, Owner: "web"})
	expectCode(t, e, "SHELL_LOST")
}
func TestBoundedHistoryRotationAndUTF8Bytes(t *testing.T) {
	dir := t.TempDir()
	l, e := newStreamLog(dir, 4096, 2<<20)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	payload := bytes.Repeat([]byte("a"), 32<<10)
	for i := 0; i < 100; i++ {
		_, _ = l.Write(payload)
	}
	_, _ = l.Write([]byte("\xe4\xb8"))
	_, _ = l.Write([]byte("\xad\xe6\x96\x87"))
	r, e := l.read(context.Background(), 0, 16384, 0)
	if e != nil || !r.Gap || r.StartCursor <= 0 {
		t.Fatalf("rotation gap %+v %v", r, e)
	}
	tail, e := l.read(context.Background(), -6, 32, 0)
	if e != nil || string(tail.Data) != "中文" {
		t.Fatalf("UTF8 bytes %x %v", tail.Data, e)
	}
	entries, e := os.ReadDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	var total int64
	for _, f := range entries {
		info, e := f.Info()
		if e != nil {
			t.Fatal(e)
		}
		total += info.Size()
	}
	if total > 2<<20 {
		t.Fatalf("history quota exceeded: %d", total)
	}
	end := tail.EndCursor
	_ = l.Close()
	reopened, e := newStreamLog(dir, 4096, 2<<20)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	r, e = reopened.read(context.Background(), end-6, 32, 0)
	if e != nil || string(r.Data) != "中文" {
		t.Fatalf("reopen tail %q %v", r.Data, e)
	}
}
func TestFourConcurrentSessionsAndDisconnectLoss(t *testing.T) {
	hosts := &hostMap{hosts: map[string]Host{}}
	servers := []*testssh.Server{}
	for i := 0; i < 4; i++ {
		s := newTarget(t, testssh.Options{})
		servers = append(servers, s)
		hosts.put(hostFor(fmt.Sprint(i), s))
	}
	m := newManager(t, hosts, nil)
	var wg sync.WaitGroup
	ids := make([]string, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s, e := m.OpenShell(context.Background(), ShellOptions{HostID: fmt.Sprint(i), Owner: "mcp"})
			if e != nil {
				t.Error(e)
				return
			}
			ids[i] = s.ID
			if e = m.WriteShell(s.ID, "mcp", "printf 'ready\\n'\n"); e != nil {
				t.Error(e)
			}
		}(i)
	}
	wg.Wait()
	if m.Stats()["connections"] != 4 {
		t.Fatal("expected four reusable transports")
	}
	servers[0].DisconnectAll()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		sh, e := m.Shell(ids[0])
		if e != nil {
			t.Fatal(e)
		}
		if sh.State == "lost" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("lost shell incorrectly reported connected/recovered")
}

func TestTmuxLinkAndGatewayRestartRecovery(t *testing.T) {
	fd, unixErr := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if unixErr != nil {
		t.Skipf("real tmux NOT RUN: environment denies Unix sockets: %v", unixErr)
	}
	_ = syscall.Close(fd)
	if _, e := exec.LookPath("tmux"); e != nil {
		t.Skip("tmux is optional; put an installed tmux on PATH to exercise real recovery")
	}
	server := newTarget(t, testssh.Options{})
	hosts := &hostMap{hosts: map[string]Host{"h": hostFor("h", server)}}
	store := newStore()
	cfg := Config{DataDir: t.TempDir(), ConnectTimeout: 2 * time.Second, KeepAlive: time.Second}
	m, e := New(cfg, hosts.get, store)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	sh, e := m.OpenShell(context.Background(), ShellOptions{HostID: "h", Owner: "web", Tmux: true})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = exec.Command("tmux", "kill-session", "-t", sh.TmuxName).Run() })
	if e = m.WriteShell(sh.ID, "web", "mkdir -p tmux-nested; cd tmux-nested; export TMUX_TEST=still-here; printf 'TMUX-BEFORE:%s\\n' \"$TMUX_TEST\"\n"); e != nil {
		t.Fatal(e)
	}
	_, cursor := readUntil(t, m, sh.ID, 0, "TMUX-BEFORE:still-here")
	server.DisconnectAll()
	deadline := time.Now().Add(8 * time.Second)
	recovered := false
	for time.Now().Before(deadline) {
		s, _ := m.getShell(sh.ID)
		s.mu.Lock()
		recovered = s.generation >= 2 && s.info.State == "connected"
		s.mu.Unlock()
		if recovered {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !recovered {
		info, _ := m.Shell(sh.ID)
		t.Fatalf("tmux link recovery failed: %+v", info)
	}
	if e = m.WriteShell(sh.ID, "web", "printf 'TMUX-LINK:%s:%s\\n' \"$TMUX_TEST\" \"${PWD##*/}\"\n"); e != nil {
		t.Fatal(e)
	}
	_, cursor = readUntil(t, m, sh.ID, cursor, "TMUX-LINK:still-here:tmux-nested")
	if e = m.Close(); e != nil {
		t.Fatal(e)
	}
	next, e := New(cfg, hosts.get, store)
	if e != nil {
		t.Fatal(e)
	}
	defer next.Close()
	pending, e := next.Shell(sh.ID)
	if e != nil || pending.State != "recoverable" {
		t.Fatalf("restart metadata %+v %v", pending, e)
	}
	resumed, e := next.OpenShell(context.Background(), ShellOptions{SessionID: sh.ID, Owner: "web"})
	if e != nil || resumed.ID != sh.ID {
		t.Fatalf("resume %+v %v", resumed, e)
	}
	if e = next.WriteShell(sh.ID, "web", "printf 'TMUX-RESTART:%s:%s\\n' \"$TMUX_TEST\" \"${PWD##*/}\"\n"); e != nil {
		t.Fatal(e)
	}
	_, _ = readUntil(t, next, sh.ID, cursor, "TMUX-RESTART:still-here:tmux-nested")
	if e = next.RedrawShell(context.Background(), sh.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = next.ControlShell(context.Background(), sh.ID, "web", "close", 0, 0); e != nil {
		t.Fatal(e)
	}
}
func TestHistoryDisabledAndIdleTransportRetention(t *testing.T) {
	server := newTarget(t, testssh.Options{})
	hosts := &hostMap{hosts: map[string]Host{"h": hostFor("h", server)}}
	dir := t.TempDir()
	m, e := New(Config{DataDir: dir, DisableHistory: true, IdleTimeout: time.Second, KeepAlive: time.Second}, hosts.get, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	sh, e := m.OpenShell(context.Background(), ShellOptions{HostID: "h", Owner: "web"})
	if e != nil {
		t.Fatal(e)
	}
	if e = m.WriteShell(sh.ID, "web", "printf 'ephemeral-history\\n'\n"); e != nil {
		t.Fatal(e)
	}
	_, _ = readUntil(t, m, sh.ID, 0, "ephemeral-history")
	time.Sleep(2200 * time.Millisecond)
	if m.Stats()["connections"] != 1 {
		t.Fatal("idle timer must not evict an active persistent terminal")
	}
	if _, e = os.Stat(filepath.Join(dir, "shells")); !os.IsNotExist(e) {
		t.Fatal("disabled history wrote terminal bytes to disk")
	}
	if _, e = m.ControlShell(context.Background(), sh.ID, "web", "close", 0, 0); e != nil {
		t.Fatal(e)
	}
	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if m.Stats()["connections"] == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("unused SSH transport was not reaped")
}

func TestSFTPInitializationCancellationAndDeadline(t *testing.T) {
	server := newTarget(t, testssh.Options{StallSFTP: true})
	hosts := &hostMap{hosts: map[string]Host{"h": hostFor("h", server)}}
	for _, cancelRequest := range []bool{true, false} {
		m, e := New(Config{DataDir: t.TempDir(), ConnectTimeout: 150 * time.Millisecond}, hosts.get, nil)
		if e != nil {
			t.Fatal(e)
		}
		ctx := context.Background()
		cancel := func() {}
		if cancelRequest {
			ctx, cancel = context.WithTimeout(ctx, 75*time.Millisecond)
		}
		started := time.Now()
		_, release, e := m.SFTP(ctx, "h")
		cancel()
		if release != nil {
			release()
		}
		if e == nil {
			t.Fatal("stalled SFTP initialization unexpectedly succeeded")
		}
		if time.Since(started) > time.Second {
			t.Fatalf("SFTP init cancellation/deadline failed: %s", time.Since(started))
		}
		_ = m.Close()
	}
}

func TestPublicForwardSourceACL(t *testing.T) {
	server := newTarget(t, testssh.Options{})
	hosts := &hostMap{hosts: map[string]Host{"h": hostFor("h", server)}}
	m, e := New(Config{DataDir: t.TempDir(), AllowForward: func(_, _, _ string) bool { return true }}, hosts.get, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	echo, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer echo.Close()
	go func() {
		for {
			c, e := echo.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	base := TunnelOptions{HostID: "h", Owner: "web", Kind: "local", Listen: "0.0.0.0:0", Target: echo.Addr().String(), AllowPublic: true}
	_, e = m.OpenTunnel(context.Background(), base)
	expectCode(t, e, "FORBIDDEN")
	for _, acl := range []string{"0.0.0.0/0", "::/0", "::ffff:0.0.0.0/96"} {
		opt := base
		opt.SourceCIDRs = []string{acl}
		_, e = m.OpenTunnel(context.Background(), opt)
		expectCode(t, e, "FORBIDDEN")
	}
	for _, entry := range []struct {
		acl     string
		allowed bool
	}{{"127.0.0.0/8", true}, {"10.0.0.0/8", false}} {
		opt := base
		opt.SourceCIDRs = []string{entry.acl}
		info, e := m.OpenTunnel(context.Background(), opt)
		if e != nil {
			t.Fatal(e)
		}
		_, port, _ := net.SplitHostPort(info.Listen)
		c, e := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), time.Second)
		if e != nil {
			t.Fatal(e)
		}
		_ = c.SetDeadline(time.Now().Add(time.Second))
		_, _ = c.Write([]byte("acl"))
		buf := make([]byte, 3)
		_, e = io.ReadFull(c, buf)
		c.Close()
		_, _ = m.StopTunnel(info.ID)
		if entry.allowed && (e != nil || string(buf) != "acl") {
			t.Fatalf("allowed ACL failed: %q %v", buf, e)
		}
		if !entry.allowed && e == nil {
			t.Fatal("source outside ACL reached target")
		}
	}
	for _, kind := range []string{"remote", "dynamic"} {
		opt := base
		opt.Kind = kind
		opt.Listen = "127.0.0.1:0"
		opt.SourceCIDRs = []string{"10.0.0.0/8"}
		info, e := m.OpenTunnel(context.Background(), opt)
		if e != nil {
			t.Fatal(e)
		}
		c, e := net.DialTimeout("tcp", info.Listen, time.Second)
		if e != nil {
			t.Fatal(e)
		}
		_ = c.SetDeadline(time.Now().Add(time.Second))
		_, _ = c.Write([]byte{5, 1, 0})
		buf := make([]byte, 2)
		_, e = io.ReadFull(c, buf)
		c.Close()
		_, _ = m.StopTunnel(info.ID)
		if e == nil {
			t.Fatalf("%s bypassed source ACL", kind)
		}
	}
}
