package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cloudssh/internal/config"
	"cloudssh/internal/testssh"
	"cloudssh/internal/vault"
	"github.com/gorilla/websocket"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type testEnv struct {
	app       *App
	url, csrf string
	client    *http.Client
	target    *testssh.Server
	host      Host
	server    *http.Server
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	dir := t.TempDir()
	target, e := testssh.Start(testssh.Options{Root: filepath.Join(dir, "remote")})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { target.Close() })
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	c := config.Default()
	c.Listen = l.Addr().String()
	c.PublicURL = "http://" + c.Listen
	c.AllowInsecureLoopback = true
	c.DataDir = filepath.Join(dir, "data")
	c.MasterKey = filepath.Join(dir, "key")
	if _, e = vault.Load(c.MasterKey, true); e != nil {
		t.Fatal(e)
	}
	a, e := New(c)
	if e != nil {
		t.Fatal(e)
	}
	if e = a.Auth.Initialize("Temporary-Test-Password-924!"); e != nil {
		t.Fatal(e)
	}
	srv := &http.Server{Handler: a.Handler()}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close(); a.Close() })
	jar, _ := cookiejar.New(nil)
	env := &testEnv{app: a, url: c.PublicURL, client: &http.Client{Jar: jar, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, target: target, server: srv}
	body := env.json(t, "POST", "/api/auth/login", map[string]any{"password": "Temporary-Test-Password-924!"}, 200)
	env.csrf = body["csrf_token"].(string)
	h := env.json(t, "POST", "/api/hosts", Host{Name: "Loopback fixture", Address: target.Address, Port: target.Port, User: target.Username, Auth: &Credential{Type: "password", Password: target.Password}}, 200)
	b, _ := json.Marshal(h)
	_ = json.Unmarshal(b, &env.host)
	return env
}
func (e *testEnv) json(t *testing.T, method, path string, v any, status int) map[string]any {
	t.Helper()
	var body io.Reader
	if v != nil {
		b, _ := json.Marshal(v)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, e.url+path, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", e.url)
	req.Header.Set("X-CSRF-Token", e.csrf)
	res, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != status {
		t.Fatalf("%s %s: got %d want %d: %s", method, path, res.StatusCode, status, b)
	}
	out := map[string]any{}
	if len(b) > 0 && json.Unmarshal(b, &out) != nil {
		t.Fatalf("bad JSON: %s", b)
	}
	return out
}
func (e *testEnv) trust(t *testing.T) {
	probe := e.json(t, "POST", "/api/hosts/"+e.host.ID+"/probe", map[string]any{}, 200)
	if probe["fingerprint"] != e.target.Fingerprint {
		t.Fatal("probe differs")
	}
	e.json(t, "POST", "/api/hosts/"+e.host.ID+"/trust", map[string]any{"fingerprint": e.target.Fingerprint}, 200)
}
func (e *testEnv) token(t *testing.T, scopes []string, hosts []string) string {
	t.Helper()
	reg := e.json(t, "POST", "/oauth/register", map[string]any{"client_name": "Official Go SDK integration test", "redirect_uris": []string{"http://127.0.0.1:9876/callback"}, "token_endpoint_auth_method": "none"}, 201)
	id := reg["client_id"].(string)
	verifier := strings.Repeat("v", 64)
	sum := sha256.Sum256([]byte(verifier))
	form := url.Values{"client_id": {id}, "redirect_uri": {"http://127.0.0.1:9876/callback"}, "response_type": {"code"}, "resource": {e.url + "/mcp"}, "scope": {strings.Join(scopes, " ")}, "state": {"integration-state"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}, "decision": {"approve"}, "csrf_token": {e.csrf}, "grant_scope": scopes, "grant_host": hosts}
	req, _ := http.NewRequest("POST", e.url+"/oauth/authorize", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", e.url)
	res, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 303 {
		t.Fatalf("consent: %d %s", res.StatusCode, b)
	}
	u, _ := url.Parse(res.Header.Get("Location"))
	code := u.Query().Get("code")
	if code == "" {
		t.Fatal("no code")
	}
	form = url.Values{"grant_type": {"authorization_code"}, "client_id": {id}, "code": {code}, "redirect_uri": {"http://127.0.0.1:9876/callback"}, "resource": {e.url + "/mcp"}, "code_verifier": {verifier}}
	req, _ = http.NewRequest("POST", e.url+"/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err = e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var tokens map[string]any
	_ = json.NewDecoder(res.Body).Decode(&tokens)
	if res.StatusCode != 200 {
		t.Fatalf("token: %d %v", res.StatusCode, tokens)
	}
	return tokens["access_token"].(string)
}

type bearerTransport struct{ token string }

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	clone := r.Clone(r.Context())
	clone.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(clone)
}
func (e *testEnv) mcp(t *testing.T, token string) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "cloudssh-acceptance", Version: "1.0"}, nil)
	s, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: e.url + "/mcp", HTTPClient: &http.Client{Transport: bearerTransport{token}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}
func call(t *testing.T, c *mcp.ClientSession, name string, args any, wantError bool) map[string]any {
	t.Helper()
	r, e := c.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if e != nil {
		t.Fatalf("%s protocol: %v", name, e)
	}
	if r.IsError != wantError {
		t.Fatalf("%s error=%t want %t result=%v", name, r.IsError, wantError, r.Content)
	}
	b, _ := json.Marshal(r.StructuredContent)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	if len(out) == 0 {
		for _, v := range r.Content {
			if x, ok := v.(*mcp.TextContent); ok {
				_ = json.Unmarshal([]byte(x.Text), &out)
				break
			}
		}
	}
	return out
}
func TestHTTPMCPRealWorkflow(t *testing.T) {
	e := newTestEnv(t)
	token := e.token(t, []string{"hosts:read", "exec", "shell", "jobs", "files:read", "files:write", "tunnels"}, []string{e.host.ID})
	m := e.mcp(t, token)
	if got := m.InitializeResult().ServerInfo.Name; got != "GoSSH" {
		t.Fatalf("MCP server brand = %q", got)
	}
	list, err := m.ListTools(context.Background(), nil)
	if err != nil || len(list.Tools) != 14 {
		t.Fatalf("tools=%v err=%v", list, err)
	}
	call(t, m, "hosts", map[string]any{}, false)
	pre := call(t, m, "exec", map[string]any{"host_id": e.host.ID, "command": "printf forbidden"}, false)
	if pre["state"] == "succeeded" {
		t.Fatal("untrusted SSH executed")
	}
	e.trust(t)
	r := call(t, m, "exec", map[string]any{"host_id": e.host.ID, "command": "read value; printf '%s:%s' \"$value\" \"$ENV_TEST\"; printf error >&2; exit 7", "stdin": "hello\n", "env": map[string]string{"ENV_TEST": "world"}, "wait_ms": 5000, "idempotency_key": "real-workflow-1"}, false)
	if r["stdout"] != "hello:world" || r["stderr"] != "error" || r["exit_code"] != float64(7) {
		t.Fatalf("exec: %#v", r)
	}
	again := call(t, m, "exec", map[string]any{"host_id": e.host.ID, "command": "read value; printf '%s:%s' \"$value\" \"$ENV_TEST\"; printf error >&2; exit 7", "stdin": "hello\n", "env": map[string]string{"ENV_TEST": "world"}, "idempotency_key": "real-workflow-1"}, false)
	if again["job_id"] != r["job_id"] {
		t.Fatal("idempotency failed")
	}
	sh := call(t, m, "shell_open", map[string]any{"host_id": e.host.ID}, false)
	sid := sh["session_id"].(string)
	call(t, m, "shell_write", map[string]any{"session_id": sid, "text": "cd /tmp; export CLOUDSSH_PERSIST=survived; printf 'READY\\n'\n"}, false)
	_ = m.Close()
	m = e.mcp(t, token)
	call(t, m, "shell_write", map[string]any{"session_id": sid, "text": "printf 'PERSIST:%s:%s\\n' \"$CLOUDSSH_PERSIST\" \"$PWD\"\n"}, false)
	until := time.Now().Add(3 * time.Second)
	var output string
	var cursor float64
	for time.Now().Before(until) {
		v := call(t, m, "shell_read", map[string]any{"session_id": sid, "cursor": int64(cursor), "wait_ms": 200}, false)
		output += v["text"].(string)
		cursor = v["next_cursor"].(float64)
		if strings.Contains(output, "PERSIST:survived:/tmp") {
			break
		}
	}
	if !strings.Contains(output, "PERSIST:survived:/tmp") {
		t.Fatalf("PTY state lost: %q", output)
	}
	path := filepath.Join(e.target.Root, "edit.txt")
	call(t, m, "fs_write", map[string]any{"host_id": e.host.ID, "path": path, "text": "one\r\ntwo\r\n"}, false)
	file := call(t, m, "fs_read", map[string]any{"host_id": e.host.ID, "path": path}, false)
	call(t, m, "fs_patch", map[string]any{"host_id": e.host.ID, "path": path, "old": "two", "new": "three", "expected_version": file["version"]}, false)
	call(t, m, "fs_write", map[string]any{"host_id": e.host.ID, "path": path, "text": "stale", "expected_version": file["version"]}, true)
	d := call(t, m, "fs_transfer", map[string]any{"action": "download", "host_id": e.host.ID, "path": path}, false)
	req, _ := http.NewRequest("GET", d["url"].(string), nil)
	req.Header.Set("Range", "bytes=0-2")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 206 || string(b) != "one" {
		t.Fatalf("range %d %q", res.StatusCode, b)
	}
	e.json(t, "POST", "/api/sessions/"+sid+"/control", map[string]any{"action": "takeover"}, 200)
	call(t, m, "shell_write", map[string]any{"session_id": sid, "text": "must not write\n"}, true)
	call(t, m, "exec", map[string]any{"host_id": "another-host", "command": "id"}, true)
	hosts := e.json(t, "GET", "/api/hosts", nil, 200)
	data, _ := json.Marshal(hosts)
	if bytes.Contains(data, []byte(e.target.Password)) {
		t.Fatal("credential leaked")
	}
	dbBytes, _ := os.ReadFile(filepath.Join(e.app.Config.DataDir, "cloudssh.db"))
	wal, _ := os.ReadFile(filepath.Join(e.app.Config.DataDir, "cloudssh.db-wal"))
	if bytes.Contains(append(dbBytes, wal...), []byte(e.target.Password)) {
		t.Fatal("credential stored in plaintext")
	}
}
func TestWebSocketOwnershipAndOrigin(t *testing.T) {
	e := newTestEnv(t)
	e.trust(t)
	s := e.json(t, "POST", "/api/sessions", map[string]any{"host_id": e.host.ID}, 200)
	id := s["session_id"].(string)
	u, _ := url.Parse(e.url)
	cookies := e.client.Jar.Cookies(u)
	headers := http.Header{"Origin": {e.url}}
	var cookie []string
	for _, c := range cookies {
		cookie = append(cookie, c.Name+"="+c.Value)
	}
	headers.Set("Cookie", strings.Join(cookie, "; "))
	wsurl := strings.Replace(e.url, "http:", "ws:", 1) + "/api/sessions/" + id + "/ws"
	bad := headers.Clone()
	bad.Set("Origin", "https://evil.example")
	if ws, res, err := websocket.DefaultDialer.Dial(wsurl, bad); err == nil {
		ws.Close()
		t.Fatal("bad origin accepted")
	} else if res.StatusCode != 403 {
		t.Fatalf("origin status %d", res.StatusCode)
	}
	ws, _, err := websocket.DefaultDialer.Dial(wsurl, headers)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	if err = ws.WriteJSON(map[string]any{"type": "control", "action": "takeover"}); err != nil {
		t.Fatal(err)
	}
	ws.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		var msg map[string]any
		if err = ws.ReadJSON(&msg); err != nil {
			t.Fatal(err)
		}
		if msg["type"] == "status" {
			st, _ := msg["session"].(map[string]any)
			if st["owner"] == msg["writer_id"] {
				break
			}
		}
	}
	_ = ws.WriteJSON(map[string]any{"type": "input", "data": "printf WEBSOCKET_OK\n"})
	found := false
	for !found {
		var msg map[string]any
		if err = ws.ReadJSON(&msg); err != nil {
			t.Fatal(err)
		}
		if enc, ok := msg["data_base64"].(string); ok {
			b, _ := base64.StdEncoding.DecodeString(enc)
			found = bytes.Contains(b, []byte("WEBSOCKET_OK"))
		}
	}
	ws.Close()
	if _, err = e.app.SSH.Shell(id); err != nil {
		t.Fatal("WS close destroyed shell")
	}
}
func TestHTTPGatesAndPaging(t *testing.T) {
	e := newTestEnv(t)
	req, _ := http.NewRequest("POST", e.url+"/api/hosts", strings.NewReader(`{}`))
	req.Header.Set("Origin", "https://evil.example")
	res, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatalf("CSRF status %d", res.StatusCode)
	}
	req, _ = http.NewRequest("GET", e.url+"/api/hosts", nil)
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 401 {
		t.Fatal("anonymous admin access")
	}
	req, _ = http.NewRequest("GET", e.url+"/mcp", nil)
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 401 || !strings.Contains(res.Header.Get("WWW-Authenticate"), "resource_metadata") {
		t.Fatal("missing OAuth discovery challenge")
	}
	e.trust(t)
	for i := 0; i < 20; i++ {
		_ = os.WriteFile(filepath.Join(e.target.Root, string(rune('a'+i))+".txt"), []byte("fixture"), 0600)
	}
	r := e.json(t, "POST", "/api/fs/list", map[string]any{"host_id": e.host.ID, "path": e.target.Root, "limit": 5, "hidden": true}, 200)
	if len(r["entries"].([]any)) != 5 || r["truncated"] != true {
		t.Fatalf("pagination %v", r)
	}
}
