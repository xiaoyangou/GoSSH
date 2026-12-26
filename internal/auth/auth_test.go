package auth

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

type memoryStore struct {
	mu sync.RWMutex
	m  map[string][]byte
}

func newMemoryStore() *memoryStore { return &memoryStore{m: make(map[string][]byte)} }
func (s *memoryStore) Get(key string) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]byte(nil), s.m[key]...), nil
}
func (s *memoryStore) Put(key string, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[key] = append([]byte{}, value...)
	return nil
}
func (s *memoryStore) PutBatch(entries map[string][]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, b := range entries {
		s.m[k] = append([]byte(nil), b...)
	}
	return nil
}
func (s *memoryStore) Delete(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, key)
	return nil
}
func (s *memoryStore) List(prefix string) (map[string][]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := map[string][]byte{}
	for k, v := range s.m {
		if strings.HasPrefix(k, prefix) {
			out[k] = append([]byte{}, v...)
		}
	}
	return out, nil
}

type testEnv struct {
	m      *Manager
	s      *memoryStore
	h      *http.ServeMux
	now    *time.Time
	cookie *http.Cookie
	csrf   string
}

func newEnv(t *testing.T, initialize bool) *testEnv {
	t.Helper()
	now := time.Unix(1796400000, 0)
	s := newMemoryStore()
	m, err := New(Config{PublicURL: "https://gateway.example", Now: func() time.Time { return now }, ArgonMemoryKiB: 8192, ArgonTime: 2, Hosts: func() []HostChoice { return []HostChoice{{"h1", "Test target one"}, {"h2", "Test target two"}} }}, s)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	h := http.NewServeMux()
	m.Register(h)
	h.Handle("POST /protected", m.RequireWeb(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })))
	h.Handle("/mcp", m.RequireBearer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := CurrentPrincipal(r.Context())
		if !ok {
			t.Error("principal missing")
		}
		writeJSON(w, 200, p)
	})))
	e := &testEnv{m: m, s: s, h: h, now: &now}
	if initialize {
		if err := m.Initialize("temporary-test-password-123"); err != nil {
			t.Fatal(err)
		}
		e.login(t)
	}
	return e
}

func (e *testEnv) req(method, path, body, contentType string, cookie bool) *http.Request {
	r := httptest.NewRequest(method, "https://gateway.example"+path, strings.NewReader(body))
	r.RemoteAddr = "192.0.2.1:12345"
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	if cookie && e.cookie != nil {
		r.AddCookie(e.cookie)
		r.Header.Set("X-CSRF-Token", e.csrf)
	}
	if method != "GET" {
		r.Header.Set("Origin", "https://gateway.example")
	}
	return r
}
func (e *testEnv) do(r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}
func (e *testEnv) json(method, path string, value any, cookie bool) *httptest.ResponseRecorder {
	b, _ := json.Marshal(value)
	return e.do(e.req(method, path, string(b), "application/json", cookie))
}
func decode(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("invalid JSON status=%d: %s", w.Code, w.Body.String())
	}
	return v
}
func status(t *testing.T, w *httptest.ResponseRecorder, expected int) {
	t.Helper()
	if w.Code != expected {
		t.Fatalf("status %d, expected %d; body=%s", w.Code, expected, w.Body.String())
	}
}
func (e *testEnv) login(t *testing.T) {
	t.Helper()
	w := e.json("POST", "/api/auth/login", map[string]any{"password": "temporary-test-password-123"}, false)
	status(t, w, 200)
	e.csrf = decode(t, w)["csrf_token"].(string)
	cs := w.Result().Cookies()
	if len(cs) != 1 {
		t.Fatal("missing cookie")
	}
	e.cookie = cs[0]
}

func TestSecureConfigAndInitialization(t *testing.T) {
	for _, public := range []string{"", "http://public.example", "https://user:pass@host", "https://host/subpath", "https://host/?q=x", "ftp://host"} {
		if _, err := New(Config{PublicURL: public}, newMemoryStore()); err == nil {
			t.Errorf("accepted unsafe origin %q", public)
		}
	}
	local, err := New(Config{PublicURL: "http://127.0.0.1:8080", AllowInsecureLoopback: true}, newMemoryStore())
	if err != nil {
		t.Fatal(err)
	}
	local.Close()
	e := newEnv(t, false)
	w := e.json("GET", "/api/auth/status", nil, false)
	status(t, w, 200)
	if decode(t, w)["setup_enabled"] != false {
		t.Fatal("web bootstrap enabled by default")
	}
	status(t, e.json("POST", "/api/auth/setup", map[string]any{"password": "temporary-test-password-123"}, false), 403)
	status(t, e.json("GET", "/api/auth/me", nil, false), 401)
	if e.m.Initialize("short") == nil {
		t.Fatal("weak length accepted")
	}
	if err := e.m.Initialize("temporary-test-password-123"); err != nil {
		t.Fatal(err)
	}
	if err := e.m.Initialize("different-test-password-456"); err != ErrInitialized {
		t.Fatalf("reinitialize: %v", err)
	}
	raw, _ := e.s.Get("admin")
	if bytes.Contains(raw, []byte("temporary-test-password")) {
		t.Fatal("plaintext password persisted")
	}
	var p passwordRecord
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	if p.Memory != 8192 || p.Time != 2 {
		t.Fatal("hash parameters not retained")
	}
}

func TestWebLoginCSRFCookiesAndExpiry(t *testing.T) {
	e := newEnv(t, true)
	if !e.cookie.HttpOnly || !e.cookie.Secure || e.cookie.Path != "/" || e.cookie.Domain != "" || e.cookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("unsafe session cookie: %+v", e.cookie)
	}
	status(t, e.json("GET", "/api/auth/me", nil, true), 200)
	status(t, e.json("POST", "/protected", nil, true), 204)
	r := e.req("POST", "/protected", "{}", "application/json", true)
	r.Header.Del("X-CSRF-Token")
	status(t, e.do(r), 403)
	r = e.req("POST", "/protected", "{}", "application/json", true)
	r.Header.Set("Origin", "https://evil.example")
	status(t, e.do(r), 403)
	r = e.req("POST", "/api/auth/login", `{"password":"temporary-test-password-123"}`, "application/json", false)
	r.Header.Del("Origin")
	status(t, e.do(r), 403)
	r = e.req("GET", "/mcp", "", "", true)
	status(t, e.do(r), 401)
	status(t, e.json("POST", "/api/auth/login", map[string]any{"password": "wrong-password"}, false), 401)
	*e.now = e.now.Add(13 * time.Hour)
	status(t, e.json("GET", "/api/auth/me", nil, true), 401)
	if err := e.m.Cleanup(); err != nil {
		t.Fatal(err)
	}
	rows, _ := e.s.List("web/")
	if len(rows) != 0 {
		t.Fatal("expired sessions retained")
	}
}

func TestBootstrapRequiresExactTokenAndSingleUse(t *testing.T) {
	e := newEnv(t, false)
	e.m.cfg.SetupToken = strings.Repeat("s", 43)
	status(t, e.json("POST", "/api/auth/setup", map[string]any{"password": "temporary-test-password-123", "setup_token": "bad"}, false), 403)
	status(t, e.json("POST", "/api/auth/setup", map[string]any{"password": "temporary-test-password-123", "setup_token": strings.Repeat("s", 43)}, false), 200)
	status(t, e.json("POST", "/api/auth/setup", map[string]any{"password": "different-password-1234", "setup_token": strings.Repeat("s", 43)}, false), 409)
}

func TestRateLimitsAndHashConcurrencyBound(t *testing.T) {
	e := newEnv(t, true)
	e.m.hashSlot <- struct{}{}
	if _, err := e.m.verifyPassword("temporary-test-password-123"); err == nil {
		t.Fatal("concurrent hash accepted")
	}
	<-e.m.hashSlot
	for i := 0; i < 7; i++ {
		status(t, e.json("POST", "/api/auth/login", map[string]any{"password": "incorrect"}, false), 401)
	}
	r := e.req("POST", "/api/auth/login", `{"password":"incorrect"}`, "application/json", false)
	r.Header.Set("X-Forwarded-For", "198.51.100.99")
	status(t, e.do(r), 429)
	for i := 0; i < 1300; i++ {
		r := e.req("POST", "/fake", "", "", false)
		r.RemoteAddr = string(rune(i + 1000))
		_ = e.m.rate(r, "attack", 1)
	}
	if len(e.m.rates) > 1024 {
		t.Fatal("unbounded limiter memory")
	}
}

func (e *testEnv) register(t *testing.T, confidential bool) (string, string) {
	t.Helper()
	method := "none"
	if confidential {
		method = "client_secret_basic"
	}
	w := e.json("POST", "/oauth/register", map[string]any{"client_name": "Integration <script>alert(1)</script>", "redirect_uris": []string{"https://client.example/callback"}, "token_endpoint_auth_method": method, "scopes": []string{"exec", "shell"}, "hosts": []string{"*"}, "approved": true}, false)
	status(t, w, 201)
	v := decode(t, w)
	id := v["client_id"].(string)
	secret, _ := v["client_secret"].(string)
	c, err := e.m.ClientPolicy(id)
	if err != nil {
		t.Fatal(err)
	}
	if c.Approved || len(c.Scopes) != 0 || len(c.Hosts) != 0 || c.SecretHash != "" {
		t.Fatal("DCR granted permissions or leaked secret")
	}
	return id, secret
}

const verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~"

func challenge() string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}
func authValues(id string) url.Values {
	return url.Values{"client_id": {id}, "redirect_uri": {"https://client.example/callback"}, "resource": {"https://gateway.example/mcp"}, "scope": {"hosts:read exec shell files:read jobs"}, "state": {"unique-client-state"}, "code_challenge": {challenge()}, "code_challenge_method": {"S256"}, "response_type": {"code"}}
}

func (e *testEnv) authorizeCode(t *testing.T, id string) string {
	t.Helper()
	v := authValues(id)
	w := e.do(e.req("GET", "/oauth/authorize?"+v.Encode(), "", "", true))
	status(t, w, 200)
	if strings.Contains(w.Body.String(), "<script>alert(1)</script>") {
		t.Fatal("consent XSS")
	}
	v.Set("csrf_token", e.csrf)
	v.Set("decision", "approve")
	v["grant_scope"] = []string{"hosts:read", "exec", "files:read", "jobs"}
	v["grant_host"] = []string{"h1"}
	w = e.do(e.req("POST", "/oauth/authorize", v.Encode(), "application/x-www-form-urlencoded", true))
	status(t, w, 303)
	u, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("state") != "unique-client-state" || u.Query().Get("iss") != "https://gateway.example" {
		t.Fatal("state or issuer not bound")
	}
	code := u.Query().Get("code")
	if len(code) != 43 {
		t.Fatal("missing code")
	}
	return code
}

func tokenValues(id, code string) url.Values {
	return url.Values{"client_id": {id}, "grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {"https://client.example/callback"}, "resource": {"https://gateway.example/mcp"}}
}
func (e *testEnv) tokenCall(values url.Values, secret string) *httptest.ResponseRecorder {
	r := e.req("POST", "/oauth/token", values.Encode(), "application/x-www-form-urlencoded", false)
	r.Header.Del("Origin")
	if secret != "" {
		r.SetBasicAuth(values.Get("client_id"), secret)
	}
	return e.do(r)
}
func (e *testEnv) issue(t *testing.T, id, secret string) (string, string) {
	t.Helper()
	code := e.authorizeCode(t, id)
	w := e.tokenCall(tokenValues(id, code), secret)
	status(t, w, 200)
	v := decode(t, w)
	return v["access_token"].(string), v["refresh_token"].(string)
}

func TestOAuthDiscoveryAndRegistrationValidation(t *testing.T) {
	e := newEnv(t, true)
	for _, path := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-authorization-server"} {
		status(t, e.do(e.req("GET", path, "", "", false)), 200)
	}
	w := e.do(e.req("GET", "/mcp", "", "", false))
	status(t, w, 401)
	if !strings.Contains(w.Header().Get("WWW-Authenticate"), "resource_metadata=") {
		t.Fatal("no discovery challenge")
	}
	for _, uri := range []string{"http://public.example/cb", "javascript:alert(1)", "https://user:pass@client.example/cb", "https://client.example/cb#fragment"} {
		status(t, e.json("POST", "/oauth/register", map[string]any{"redirect_uris": []string{uri}}, false), 400)
	}
	if !validRedirect("http://127.0.0.1:4567/callback") || !validRedirect("http://[::1]:4567/callback") || validRedirect("http://127.0.0.1.evil.example/callback") {
		t.Fatal("bad loopback validation")
	}
}

func TestOAuthPKCEAudienceReplayAndClientBinding(t *testing.T) {
	e := newEnv(t, true)
	id, secret := e.register(t, false)
	code := e.authorizeCode(t, id)
	v := tokenValues(id, code)
	v.Set("code_verifier", strings.Repeat("x", 50))
	status(t, e.tokenCall(v, secret), 400)
	v = tokenValues(id, code)
	v.Set("resource", "https://other.example/mcp")
	status(t, e.tokenCall(v, secret), 400)
	v = tokenValues(id, code)
	v.Set("redirect_uri", "https://client.example/callback/extra")
	status(t, e.tokenCall(v, secret), 400)
	v = tokenValues(id, code)
	v["code"] = []string{code, code}
	status(t, e.tokenCall(v, secret), 400)
	w := e.tokenCall(tokenValues(id, code), secret)
	status(t, w, 200)
	access := decode(t, w)["access_token"].(string)
	status(t, e.tokenCall(tokenValues(id, code), secret), 400)
	p, err := e.m.AuthenticateToken(access)
	if err != nil {
		t.Fatal(err)
	}
	if p.Admin || p.ID != "oauth:"+id || p.Check("exec", "h1") != nil || p.Check("exec", "h2") == nil || p.Check("shell", "h1") == nil {
		t.Fatalf("bad policy: %+v", p)
	}
	r := e.req("POST", "/mcp", "{}", "application/json", false)
	r.Header.Del("Origin")
	r.Header.Set("Authorization", "Bearer "+access)
	status(t, e.do(r), 200)
	r = e.req("POST", "/protected", "{}", "application/json", false)
	r.Header.Set("Authorization", "Bearer "+access)
	status(t, e.do(r), 401)
	rows, _ := e.s.List("")
	for _, raw := range rows {
		if bytes.Contains(raw, []byte(access)) {
			t.Fatal("raw token stored")
		}
	}
}

func TestConfidentialClientRequiresBasicSecret(t *testing.T) {
	e := newEnv(t, true)
	id, secret := e.register(t, true)
	if len(secret) != 43 {
		t.Fatal("missing initial secret")
	}
	code := e.authorizeCode(t, id)
	status(t, e.tokenCall(tokenValues(id, code), ""), 401)
	status(t, e.tokenCall(tokenValues(id, code), strings.Repeat("x", 43)), 401)
	status(t, e.tokenCall(tokenValues(id, code), secret), 200)
	w := e.json("GET", "/api/oauth/clients", nil, true)
	status(t, w, 200)
	if strings.Contains(w.Body.String(), secret) || strings.Contains(w.Body.String(), "secret_digest") {
		t.Fatal("secret visible in client listing")
	}
}

func TestRefreshRotationReuseRevokesEntireFamily(t *testing.T) {
	e := newEnv(t, true)
	id, secret := e.register(t, false)
	a1, r1 := e.issue(t, id, secret)
	v := url.Values{"client_id": {id}, "grant_type": {"refresh_token"}, "refresh_token": {r1}, "resource": {"https://gateway.example/mcp"}}
	w := e.tokenCall(v, secret)
	status(t, w, 200)
	out := decode(t, w)
	a2 := out["access_token"].(string)
	r2 := out["refresh_token"].(string)
	if a1 == a2 || r1 == r2 {
		t.Fatal("tokens not rotated")
	}
	if _, err := e.m.AuthenticateToken(a2); err != nil {
		t.Fatal(err)
	}
	status(t, e.tokenCall(v, secret), 400)
	if _, err := e.m.AuthenticateToken(a1); err == nil {
		t.Fatal("old access survived refresh reuse")
	}
	if _, err := e.m.AuthenticateToken(a2); err == nil {
		t.Fatal("new access survived refresh reuse")
	}
	v.Set("refresh_token", r2)
	status(t, e.tokenCall(v, secret), 400)
}

func TestRefreshCannotEscalateAndGrantReductionImmediate(t *testing.T) {
	e := newEnv(t, true)
	id, secret := e.register(t, false)
	access, refresh := e.issue(t, id, secret)
	v := url.Values{"client_id": {id}, "grant_type": {"refresh_token"}, "refresh_token": {refresh}, "resource": {"https://gateway.example/mcp"}, "scope": {"tunnels"}}
	status(t, e.tokenCall(v, secret), 400)
	status(t, e.json("PATCH", "/api/oauth/clients/"+id, map[string]any{"scopes": []string{"hosts:read", "files:read"}, "hosts": []string{"h2"}}, true), 200)
	if _, err := e.m.AuthenticateToken(access); err == nil {
		t.Fatal("token retained access to removed host")
	}
	v.Del("scope")
	status(t, e.tokenCall(v, secret), 400)
}

func TestRevocationAndExpiry(t *testing.T) {
	e := newEnv(t, true)
	id, secret := e.register(t, false)
	access, refresh := e.issue(t, id, secret)
	v := url.Values{"client_id": {id}, "token": {refresh}}
	w := e.do(e.req("POST", "/oauth/revoke", v.Encode(), "application/x-www-form-urlencoded", false))
	status(t, w, 200)
	if _, err := e.m.AuthenticateToken(access); err == nil {
		t.Fatal("access survived revocation")
	}
	access, _ = e.issue(t, id, secret)
	*e.now = e.now.Add(16 * time.Minute)
	if _, err := e.m.AuthenticateToken(access); err == nil {
		t.Fatal("expired token accepted")
	}
	status(t, e.json("DELETE", "/api/oauth/clients/"+id, nil, true), 204)
	status(t, e.json("PATCH", "/api/oauth/clients/"+id, map[string]any{"revoked": false}, true), 409)
}

func TestConsentDenialAndNoAutomaticAuthorization(t *testing.T) {
	e := newEnv(t, true)
	id, _ := e.register(t, false)
	v := authValues(id)
	w := e.do(e.req("GET", "/oauth/authorize?"+v.Encode(), "", "", true))
	status(t, w, 200)
	c, _ := e.m.ClientPolicy(id)
	if c.Approved {
		t.Fatal("GET automatically authorized")
	}
	v.Set("csrf_token", e.csrf)
	v.Set("decision", "deny")
	w = e.do(e.req("POST", "/oauth/authorize", v.Encode(), "application/x-www-form-urlencoded", true))
	status(t, w, 303)
	u, _ := url.Parse(w.Header().Get("Location"))
	if u.Query().Get("error") != "access_denied" || u.Query().Get("state") == "" {
		t.Fatal("denial did not preserve state")
	}
	v.Set("decision", "approve")
	status(t, e.do(e.req("POST", "/oauth/authorize", v.Encode(), "application/x-www-form-urlencoded", true)), 400)
	v.Set("redirect_uri", "https://evil.example/callback")
	status(t, e.do(e.req("GET", "/oauth/authorize?"+v.Encode(), "", "", true)), 400)
	v = authValues(id)
	v.Set("code_challenge_method", "plain")
	status(t, e.do(e.req("GET", "/oauth/authorize?"+v.Encode(), "", "", true)), 400)
}

func TestConsentBrowserPostPreservesOriginAndCSRFProtection(t *testing.T) {
	e := newEnv(t, true)
	id, _ := e.register(t, false)
	v := authValues(id)
	page := e.do(e.req("GET", "/oauth/authorize?"+v.Encode(), "", "", true))
	status(t, page, 200)
	if policy := page.Header().Get("Referrer-Policy"); policy != "same-origin" {
		t.Fatalf("consent referrer policy = %q, want same-origin", policy)
	}
	v.Set("decision", "deny")
	for _, tc := range []struct {
		name, origin, site, referrer, csrf string
		want                               int
	}{
		{"opaque", "null", "", "", e.csrf, 403},
		{"opaque-cross-site", "null", "cross-site", "", e.csrf, 403},
		{"opaque-same-site", "null", "same-site", "", e.csrf, 403},
		{"opaque-conflicting-referrer", "null", "same-origin", "https://other.example/x", e.csrf, 403},
		{"opaque-wrong-token", "null", "same-origin", "", "wrong", 403},
		{"opaque-missing-token", "null", "same-origin", "", "", 403},
		{"cross-site", "https://other.example", "same-origin", "", e.csrf, 403},
		{"missing-origin", "", "same-origin", "", e.csrf, 403},
		{"cross-site-metadata", "https://gateway.example", "cross-site", "", e.csrf, 403},
		{"wrong-token", "https://gateway.example", "same-origin", "", "wrong", 403},
		{"browser-form", "https://gateway.example", "same-origin", "", e.csrf, 303},
		{"browser-form-redacted-origin", "null", "same-origin", "", e.csrf, 303},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v.Set("csrf_token", tc.csrf)
			r := e.req("POST", "/oauth/authorize", v.Encode(), "application/x-www-form-urlencoded", true)
			r.Header.Del("X-CSRF-Token")
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			} else {
				r.Header.Del("Origin")
			}
			if tc.site != "" {
				r.Header.Set("Sec-Fetch-Site", tc.site)
			}
			if tc.referrer != "" {
				r.Header.Set("Referer", tc.referrer)
			}
			status(t, e.do(r), tc.want)
		})
	}
}

func TestConsentRedactedBrowserOriginIssuesReadOnlyAuthorization(t *testing.T) {
	e := newEnv(t, true)
	id, _ := e.register(t, false)
	v := authValues(id)
	v.Set("scope", "hosts:read")
	v.Set("csrf_token", e.csrf)
	v.Set("decision", "approve")
	v.Set("grant_scope", "hosts:read")
	v.Set("grant_host", "h1")
	r := e.req("POST", "/oauth/authorize", v.Encode(), "application/x-www-form-urlencoded", true)
	r.Header.Del("X-CSRF-Token")
	r.Header.Set("Origin", "null")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	w := e.do(r)
	status(t, w, 303)
	u, err := url.Parse(w.Header().Get("Location"))
	if err != nil || u.Host != "client.example" || u.Query().Get("code") == "" || u.Query().Get("iss") != "https://gateway.example" {
		t.Fatal("expected an authorization code returned to the registered callback")
	}
	c, err := e.m.ClientPolicy(id)
	if err != nil || !c.Approved || len(c.Scopes) != 1 || c.Scopes[0] != "hosts:read" || len(c.Hosts) != 1 || c.Hosts[0] != "h1" {
		t.Fatal("expected only the explicitly selected scope and host to be granted")
	}
}

func TestConcurrentCodeRedemptionOnlyOnce(t *testing.T) {
	e := newEnv(t, true)
	id, secret := e.register(t, false)
	code := e.authorizeCode(t, id)
	var wg sync.WaitGroup
	codes := make(chan int, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); codes <- e.tokenCall(tokenValues(id, code), secret).Code }()
	}
	wg.Wait()
	close(codes)
	good, bad := 0, 0
	for c := range codes {
		if c == 200 {
			good++
		} else if c == 400 {
			bad++
		}
	}
	if good != 1 || bad != 1 {
		t.Fatalf("redemption successes=%d rejections=%d", good, bad)
	}
}

func TestLogoutResetPasswordAndNoPersistedPlaintext(t *testing.T) {
	e := newEnv(t, true)
	id, secret := e.register(t, false)
	access, _ := e.issue(t, id, secret)
	status(t, e.json("POST", "/api/auth/logout", nil, true), 204)
	status(t, e.json("GET", "/api/auth/me", nil, true), 401)
	e.login(t)
	if err := e.m.ResetPassword("a-new-temporary-password-456"); err != nil {
		t.Fatal(err)
	}
	status(t, e.json("GET", "/api/auth/me", nil, true), 401)
	if _, err := e.m.AuthenticateToken(access); err == nil {
		t.Fatal("oauth survives local password reset")
	}
	status(t, e.json("POST", "/api/auth/login", map[string]any{"password": "temporary-test-password-123"}, false), 401)
	status(t, e.json("POST", "/api/auth/login", map[string]any{"password": "a-new-temporary-password-456"}, false), 200)
}

func TestRealHTTPRoundTripDiscoveryLoginAndScopes(t *testing.T) {
	e := newEnv(t, true)
	srv := httptest.NewServer(e.h)
	defer srv.Close()
	r, err := http.Get(srv.URL + "/.well-known/oauth-protected-resource/mcp")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		t.Fatal(r.StatusCode)
	}
	b, _ := io.ReadAll(r.Body)
	if !bytes.Contains(b, []byte("https://gateway.example/mcp")) {
		t.Fatal("discovery origin was derived from untrusted Host header")
	}
}

func TestResourceOwnerIdentityAndRevocation(t *testing.T) {
	e := newEnv(t, true)
	me := decode(t, e.json("GET", "/api/auth/me", nil, true))
	owner := me["principal"].(map[string]any)["id"].(string)
	if !strings.HasPrefix(owner, "web:") || owner == "admin" || !e.m.OwnerAllowed(owner+":tab-a", "shell", "h1") {
		t.Fatal("web session has no distinct authorized resource owner")
	}
	status(t, e.json("POST", "/api/auth/logout", nil, true), 204)
	if e.m.OwnerActive(owner) {
		t.Fatal("owner remains active after logout")
	}
	e.login(t)
	id, _ := e.register(t, false)
	_ = e.authorizeCode(t, id)
	if !e.m.OwnerAllowed("oauth:"+id, "exec", "h1") || e.m.OwnerAllowed("oauth:"+id, "exec", "h2") {
		t.Fatal("owner host policy failed")
	}
	status(t, e.json("DELETE", "/api/oauth/clients/"+id, nil, true), 204)
	if e.m.OwnerActive("oauth:" + id) {
		t.Fatal("revoked client owner remains active")
	}
}

func TestCleanupAbandonedRegistrationsAndExpiredAuthorizationCode(t *testing.T) {
	e := newEnv(t, true)
	id, _ := e.register(t, false)
	code := e.authorizeCode(t, id)
	*e.now = e.now.Add(6 * time.Minute)
	status(t, e.tokenCall(tokenValues(id, code), ""), 400)
	pending, _ := e.register(t, false)
	*e.now = e.now.Add(8 * 24 * time.Hour)
	if err := e.m.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.ClientPolicy(pending); err == nil {
		t.Fatal("abandoned DCR client retained")
	}
	if _, err := e.m.ClientPolicy(id); err != nil {
		t.Fatal("approved client removed")
	}
}

func TestOfflineAccessScopeCompatibilityDoesNotGrantSSH(t *testing.T) {
	e := newEnv(t, true)
	w := e.do(e.req("GET", "/.well-known/oauth-authorization-server", "", "", false))
	status(t, w, 200)
	if !strings.Contains(w.Body.String(), `"offline_access"`) {
		t.Fatal("offline_access not advertised")
	}
	id, secret := e.register(t, false)
	v := authValues(id)
	v.Set("scope", "hosts:read offline_access")
	v.Set("csrf_token", e.csrf)
	v.Set("decision", "approve")
	v["grant_scope"] = []string{"hosts:read", "offline_access"}
	v["grant_host"] = []string{"h1"}
	w = e.do(e.req("POST", "/oauth/authorize", v.Encode(), "application/x-www-form-urlencoded", true))
	status(t, w, 303)
	u, _ := url.Parse(w.Header().Get("Location"))
	w = e.tokenCall(tokenValues(id, u.Query().Get("code")), secret)
	status(t, w, 200)
	result := decode(t, w)
	if result["refresh_token"] == "" || !strings.Contains(result["scope"].(string), "offline_access") {
		t.Fatal("offline grant not preserved")
	}
	p, err := e.m.AuthenticateToken(result["access_token"].(string))
	if err != nil || p.Check("hosts:read", "h1") != nil || p.Check("exec", "h1") == nil || p.Check("shell", "h1") == nil {
		t.Fatal("offline_access granted extra SSH authority", err)
	}
	if (Principal{ID: "oauth:test", Scopes: []string{"offline_access"}, Hosts: []string{"h1"}}).Check("files:read", "h1") == nil {
		t.Fatal("offline-only principal can read files")
	}
}

func TestFileCapabilityOwnerBoundToRefreshFamily(t *testing.T) {
	e := newEnv(t, true)
	id, secret := e.register(t, false)
	access, refresh := e.issue(t, id, secret)
	p, err := e.m.AuthenticateToken(access)
	if err != nil || len(p.FamilyID) != 43 {
		t.Fatal("missing authenticated token family", err)
	}
	owner := CapabilityOwner(p)
	if !e.m.OwnerAllowed(owner, "files:read", "h1") {
		t.Fatal("new capability is not authorized")
	}
	encoded, _ := json.Marshal(p)
	if bytes.Contains(encoded, []byte(p.FamilyID)) {
		t.Fatal("family ID leaked through principal JSON")
	}
	v := url.Values{"client_id": {id}, "grant_type": {"refresh_token"}, "refresh_token": {refresh}, "resource": {"https://gateway.example/mcp"}}
	w := e.tokenCall(v, secret)
	status(t, w, 200)
	next, err := e.m.AuthenticateToken(decode(t, w)["access_token"].(string))
	if err != nil || CapabilityOwner(next) != owner {
		t.Fatal("normal refresh changed capability owner", err)
	}
	status(t, e.tokenCall(v, secret), 400) // Replay revokes this family.
	if e.m.OwnerActive(owner) || e.m.OwnerAllowed(owner, "files:read", "h1") {
		t.Fatal("capability survived family revocation")
	}
	if !e.m.OwnerActive(p.ID) {
		t.Fatal("family revoke improperly revoked stable client job ownership")
	}
	if e.m.OwnerActive("oauth:" + id + ":family:") {
		t.Fatal("missing family accepted")
	}

	access, _ = e.issue(t, id, secret)
	p, err = e.m.AuthenticateToken(access)
	if err != nil {
		t.Fatal(err)
	}
	owner = CapabilityOwner(p)
	if err = e.m.ResetPassword("new-test-password-for-reset"); err != nil {
		t.Fatal(err)
	}
	if e.m.OwnerActive(owner) {
		t.Fatal("file capability survived password reset")
	}
}
