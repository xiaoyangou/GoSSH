package auth

import (
	"encoding/json"
	"net/http"
	"strings"
)

// Register installs only authentication and authorization routes. Application
// routes must explicitly use RequireWeb or RequireBearer; neither authenticates
// as the other. Public static assets must never embed sensitive data.
func (m *Manager) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/auth/status", m.status)
	mux.HandleFunc("POST /api/auth/setup", m.setup)
	mux.HandleFunc("POST /api/auth/login", m.login)
	mux.Handle("GET /api/auth/me", m.RequireWeb(http.HandlerFunc(m.me)))
	mux.Handle("POST /api/auth/logout", m.RequireWeb(http.HandlerFunc(m.logout)))
	mux.Handle("POST /api/auth/revoke-sessions", m.RequireWeb(http.HandlerFunc(m.revokeWebSessions)))
	mux.Handle("/api/oauth/clients", m.RequireWeb(http.HandlerFunc(m.clients)))
	mux.Handle("/api/oauth/clients/", m.RequireWeb(http.HandlerFunc(m.clientUpdate)))
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", m.resourceMetadata)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", m.resourceMetadata)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", m.serverMetadata)
	mux.HandleFunc("POST /oauth/register", m.registerClient)
	mux.HandleFunc("GET /oauth/authorize", m.authorize)
	mux.HandleFunc("POST /oauth/authorize", m.authorize)
	mux.HandleFunc("POST /oauth/token", m.token)
	mux.HandleFunc("POST /oauth/revoke", m.revoke)
}

func (m *Manager) status(w http.ResponseWriter, r *http.Request) {
	ok, err := m.Initialized()
	if err != nil {
		apiError(w, 503, "storage_unavailable")
		return
	}
	writeJSON(w, 200, map[string]any{"initialized": ok, "setup_enabled": !ok && m.cfg.SetupToken != ""})
}

func (m *Manager) setup(w http.ResponseWriter, r *http.Request) {
	if !m.sameOrigin(r, true) {
		apiError(w, 403, "origin_denied")
		return
	}
	if m.cfg.SetupToken == "" {
		apiError(w, 403, "cli_initialization_required")
		return
	}
	if !m.rate(r, "setup", 5) {
		w.Header().Set("Retry-After", "60")
		apiError(w, 429, "rate_limited")
		return
	}
	var in struct {
		Password   string `json:"password"`
		SetupToken string `json:"setup_token"`
	}
	if decodeJSON(w, r, &in) != nil {
		apiError(w, 400, "invalid_request")
		return
	}
	if !constantEqual(m.cfg.SetupToken, in.SetupToken) {
		m.audit(r, "auth.setup", "anonymous", "", "denied")
		apiError(w, 403, "invalid_setup_token")
		return
	}
	if err := validatePassword(in.Password); err != nil {
		apiError(w, 400, "password_length_12_to_1024_required")
		return
	}
	if err := m.Initialize(in.Password); err != nil {
		if err == ErrInitialized {
			apiError(w, 409, "already_initialized")
		} else {
			apiError(w, 503, "initialization_unavailable")
		}
		return
	}
	m.audit(r, "auth.setup", "admin", "", "success")
	m.createWebSession(w, r)
}

func (m *Manager) login(w http.ResponseWriter, r *http.Request) {
	if !m.sameOrigin(r, true) {
		apiError(w, 403, "origin_denied")
		return
	}
	if !m.rate(r, "login", 8) {
		w.Header().Set("Retry-After", "60")
		apiError(w, 429, "rate_limited")
		return
	}
	var in struct {
		Password string `json:"password"`
	}
	if decodeJSON(w, r, &in) != nil {
		apiError(w, 400, "invalid_request")
		return
	}
	ok, err := m.verifyPassword(in.Password)
	if err != nil {
		w.Header().Set("Retry-After", "2")
		apiError(w, 503, "authentication_unavailable")
		return
	}
	if !ok {
		m.audit(r, "auth.login", "anonymous", "", "denied")
		apiError(w, 401, "invalid_credentials")
		return
	}
	m.audit(r, "auth.login", "admin", "", "success")
	m.createWebSession(w, r)
}

func (m *Manager) session(r *http.Request) (webSession, string, bool) {
	c, err := r.Cookie(m.cookie)
	if err != nil || len(c.Value) != 43 {
		return webSession{}, "", false
	}
	key := "web/" + digest(c.Value)
	var s webSession
	ok, err := m.get(key, &s)
	if err != nil || !ok || s.Expires <= m.cfg.Now().Unix() {
		return webSession{}, "", false
	}
	return s, key, true
}

func (m *Manager) createWebSession(w http.ResponseWriter, r *http.Request) {
	token, err := randomToken()
	if err != nil {
		apiError(w, 503, "random_unavailable")
		return
	}
	csrf, err := randomToken()
	if err != nil {
		apiError(w, 503, "random_unavailable")
		return
	}
	expires := m.cfg.Now().Add(m.cfg.SessionTTL)
	s := webSession{CSRF: csrf, Expires: expires.Unix()}
	m.mu.Lock()
	rows, err := m.store.List("web/")
	if err == nil {
		for key, value := range rows {
			var old webSession
			if json.Unmarshal(value, &old) == nil && old.Expires <= m.cfg.Now().Unix() {
				if err = m.store.Delete(key); err != nil {
					break
				}
				delete(rows, key)
			}
		}
	}
	if err == nil && len(rows) >= 32 {
		m.mu.Unlock()
		apiError(w, 429, "session_limit_revoke_old_sessions")
		return
	}
	if err == nil {
		if _, key, ok := m.session(r); ok {
			err = m.store.Delete(key)
		}
	}
	if err == nil {
		err = m.put("web/"+digest(token), s)
	}
	m.mu.Unlock()
	if err != nil {
		apiError(w, 503, "storage_unavailable")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: m.cookie, Value: token, Path: "/", Secure: m.secure, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: int(m.cfg.SessionTTL.Seconds()), Expires: expires})
	writeJSON(w, 200, map[string]any{"authenticated": true, "csrf_token": csrf, "username": "admin", "principal": Principal{ID: "web:" + digest(token), Admin: true}})
}

func (m *Manager) me(w http.ResponseWriter, r *http.Request) {
	s, _, ok := m.session(r)
	if !ok {
		apiError(w, 401, "unauthenticated")
		return
	}
	p, _ := CurrentPrincipal(r.Context())
	writeJSON(w, 200, map[string]any{"authenticated": true, "csrf_token": s.CSRF, "username": "admin", "principal": p})
}

func (m *Manager) logout(w http.ResponseWriter, r *http.Request) {
	_, key, _ := m.session(r)
	if err := m.store.Delete(key); err != nil {
		apiError(w, 503, "storage_unavailable")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: m.cookie, Value: "", Path: "/", Secure: m.secure, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1})
	m.audit(r, "auth.logout", "admin", "", "success")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(204)
}

func (m *Manager) revokeWebSessions(w http.ResponseWriter, r *http.Request) {
	_, keep, _ := m.session(r)
	m.mu.Lock()
	defer m.mu.Unlock()
	rows, err := m.store.List("web/")
	if err == nil {
		for key := range rows {
			if key != keep {
				if err = m.store.Delete(key); err != nil {
					break
				}
			}
		}
	}
	if err != nil {
		apiError(w, 503, "storage_unavailable")
		return
	}
	m.audit(r, "auth.revoke_sessions", "admin", "", "success")
	w.WriteHeader(204)
}

func (m *Manager) RequireWeb(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, key, ok := m.session(r)
		if !ok {
			apiError(w, 401, "unauthenticated")
			return
		}
		if !safeMethod(r) {
			if !m.sameOrigin(r, true) || !constantEqual(s.CSRF, r.Header.Get("X-CSRF-Token")) {
				apiError(w, 403, "csrf_denied")
				return
			}
		} else if !m.sameOrigin(r, false) {
			apiError(w, 403, "origin_denied")
			return
		}
		ctx := WithPrincipal(r.Context(), Principal{ID: "web:" + strings.TrimPrefix(key, "web/"), Admin: true})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (m *Manager) bearerChallenge(w http.ResponseWriter, status int, code string) {
	w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+m.origin+`/.well-known/oauth-protected-resource/mcp", error="`+code+`"`)
	apiError(w, status, code)
}

func (m *Manager) RequireBearer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !m.sameOrigin(r, false) {
			apiError(w, 403, "origin_denied")
			return
		}
		parts := strings.Fields(r.Header.Get("Authorization"))
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || len(parts[1]) != 43 {
			m.bearerChallenge(w, 401, "invalid_token")
			return
		}
		p, err := m.AuthenticateToken(parts[1])
		if err != nil {
			m.bearerChallenge(w, 401, "invalid_token")
			return
		}
		next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), p)))
	})
}

// OwnerActive checks whether a session/resource owner still exists and is
// enabled. A :family:<id> suffix additionally binds file capabilities to an
// unexpired, unrevoked OAuth family. This is not bearer-token authentication:
// access-token expiry must still be checked by RequireBearer on every MCP call.
func (m *Manager) OwnerActive(owner string) bool {
	p, ok := m.ownerPrincipal(owner)
	return ok && (p.Admin || len(p.Scopes) != 0)
}

// OwnerAllowed lets independently issued short-lived file capabilities and
// active web connections notice logout/client revocation or grant reduction.
// It does not extend a capability's own expiry or original granted operations.
func (m *Manager) OwnerAllowed(owner, scope, host string) bool {
	p, ok := m.ownerPrincipal(owner)
	return ok && p.Check(scope, host) == nil
}

func (m *Manager) ownerPrincipal(owner string) (Principal, bool) {
	parts := strings.SplitN(owner, ":", 3)
	if len(parts) < 2 {
		return Principal{}, false
	}
	switch parts[0] {
	case "web":
		if len(parts[1]) != 64 {
			return Principal{}, false
		}
		var s webSession
		ok, err := m.get("web/"+parts[1], &s)
		if err != nil || !ok || s.Expires <= m.cfg.Now().Unix() {
			return Principal{}, false
		}
		return Principal{ID: "web:" + parts[1], Admin: true}, true
	case "oauth":
		c, err := m.loadClient(parts[1])
		if err != nil || !c.Approved {
			return Principal{}, false
		}
		p := Principal{ID: "oauth:" + c.ID, ClientID: c.ID, Scopes: c.Scopes, Hosts: c.Hosts}
		if len(parts) == 3 && (parts[2] == "family" || strings.HasPrefix(parts[2], "family:")) {
			familyID := strings.TrimPrefix(parts[2], "family:")
			if len(familyID) != 43 {
				return Principal{}, false
			}
			var family tokenFamily
			ok, err := m.get("family/"+familyID, &family)
			if err != nil || !ok || family.ClientID != c.ID || family.Revoked || family.Expires <= m.cfg.Now().Unix() {
				return Principal{}, false
			}
			p.FamilyID = familyID
		}
		return p, true
	}
	return Principal{}, false
}
