package auth

import (
	"net/http"
	"testing"
	"time"
)

func TestLongWebSessionExpiryAndRevocation(t *testing.T) {
	const lifetime = 90 * 24 * time.Hour
	now := time.Unix(1796400000, 0)
	store := newMemoryStore()
	cfg := Config{PublicURL: "https://gateway.example", SessionTTL: lifetime, ArgonMemoryKiB: 8192, ArgonTime: 2, Now: func() time.Time { return now }}
	start := func() *testEnv {
		m, err := New(cfg, store)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(m.Close)
		if m.cfg.AccessTTL != 15*time.Minute || m.cfg.RefreshTTL != 30*24*time.Hour {
			t.Fatal("OAuth lifetime changed")
		}
		mux := http.NewServeMux()
		m.Register(mux)
		return &testEnv{m: m, s: store, h: mux, now: &now}
	}
	first := start()
	if err := first.m.Initialize("temporary-test-password-123"); err != nil {
		t.Fatal(err)
	}
	first.login(t)
	if c := first.cookie; c.MaxAge != 7776000 || !c.Expires.Equal(now.Add(lifetime)) || !c.HttpOnly || !c.Secure || c.Name != "__Host-cloudssh" {
		t.Fatal("invalid long session cookie")
	}
	first.m.Close()
	e := start()
	e.cookie, e.csrf = first.cookie, first.csrf
	now = now.Add(lifetime - time.Second)
	status(t, e.json("GET", "/api/auth/me", nil, true), 200)
	now = now.Add(time.Second)
	status(t, e.json("GET", "/api/auth/me", nil, true), 401)
	e.login(t)
	other := *e
	e.login(t)
	bad := e.req("POST", "/api/auth/revoke-sessions", "{}", "application/json", true)
	bad.Header.Del("X-CSRF-Token")
	status(t, e.do(bad), 403)
	status(t, e.json("POST", "/api/auth/revoke-sessions", nil, true), 204)
	status(t, other.json("GET", "/api/auth/me", nil, true), 401)
	status(t, e.json("GET", "/api/auth/me", nil, true), 200)
	status(t, e.json("POST", "/api/auth/logout", nil, true), 204)
	status(t, e.json("GET", "/api/auth/me", nil, true), 401)
}

func TestRejectUnsafeSessionLifetime(t *testing.T) {
	for _, cfg := range []Config{
		{PublicURL: "https://gateway.example", SessionTTL: 90*24*time.Hour + time.Second},
		{PublicURL: "http://localhost:1234", AllowInsecureLoopback: true, SessionTTL: 13 * time.Hour},
	} {
		if m, err := New(cfg, newMemoryStore()); err == nil {
			m.Close()
			t.Fatal("accepted out of range web session TTL")
		}
	}
}
