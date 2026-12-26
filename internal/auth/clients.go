package auth

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"unicode"
)

func validRedirect(raw string) bool {
	if len(raw) > 2048 || strings.ContainsAny(raw, "\r\n\t") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	// Native clients may register an exact loopback HTTP callback. Wildcard
	// ports, wildcard paths, prefix matching and custom schemes are not accepted.
	return u.Scheme == "http" && isLoopbackName(u.Hostname())
}

func validateScopes(scopes []string) bool {
	if len(scopes) > len(KnownScopes) {
		return false
	}
	seen := make(map[string]bool)
	for _, s := range scopes {
		if !contains(KnownScopes, s) || seen[s] {
			return false
		}
		seen[s] = true
	}
	return true
}

func (m *Manager) validateHosts(hosts []string) bool {
	if len(hosts) > 256 {
		return false
	}
	known := m.cfg.Hosts()
	seen := make(map[string]bool)
	for _, host := range hosts {
		if host == "" || seen[host] {
			return false
		}
		seen[host] = true
		if host == "*" {
			continue
		}
		ok := false
		for _, candidate := range known {
			if candidate.ID == host {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

type registrationRequest struct {
	Name                    string   `json:"name"`
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	Scopes                  []string `json:"scopes"`
	Hosts                   []string `json:"hosts"`
	Approved                bool     `json:"approved"`
}

func (m *Manager) createClient(in registrationRequest, dynamic bool) (Client, string, error) {
	name := in.Name
	if name == "" {
		name = in.ClientName
	}
	if name == "" {
		name = "MCP client"
	}
	if len(name) > 100 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return Client{}, "", errors.New("invalid_client_metadata")
	}
	if len(in.RedirectURIs) < 1 || len(in.RedirectURIs) > 10 {
		return Client{}, "", errors.New("invalid_redirect_uri")
	}
	for _, redirect := range in.RedirectURIs {
		if !validRedirect(redirect) {
			return Client{}, "", errors.New("invalid_redirect_uri")
		}
	}
	method := in.TokenEndpointAuthMethod
	if method == "" {
		method = "none"
	}
	if method != "none" && method != "client_secret_basic" {
		return Client{}, "", errors.New("invalid_client_metadata")
	}
	for _, g := range in.GrantTypes {
		if g != "authorization_code" && g != "refresh_token" {
			return Client{}, "", errors.New("invalid_client_metadata")
		}
	}
	for _, r := range in.ResponseTypes {
		if r != "code" {
			return Client{}, "", errors.New("invalid_client_metadata")
		}
	}
	if dynamic {
		// Registration is identification, never authorization. Ignore any grant
		// fields malicious clients include in their RFC7591 registration.
		in.Scopes, in.Hosts, in.Approved = []string{}, []string{}, false
	} else if !validateScopes(in.Scopes) || !m.validateHosts(in.Hosts) {
		return Client{}, "", errors.New("invalid_grant_policy")
	}
	id, err := randomToken()
	if err != nil {
		return Client{}, "", err
	}
	c := Client{ID: id, Name: name, RedirectURIs: in.RedirectURIs, TokenEndpointAuthMethod: method, Scopes: in.Scopes, Hosts: in.Hosts, Approved: in.Approved, CreatedAt: m.cfg.Now().Unix(), Dynamic: dynamic}
	secret := ""
	if method == "client_secret_basic" {
		secret, err = randomToken()
		if err != nil {
			return Client{}, "", err
		}
		c.SecretHash = digest(secret)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rows, err := m.store.List("client/")
	if err != nil {
		return Client{}, "", err
	}
	// Revoked client IDs must never become valid again, but keeping their
	// tombstones forever would let rejected DCR registrations exhaust capacity.
	// Removing a revoked row is equally fail-closed: old tokens cannot load it.
	if len(rows) >= 100 {
		for key, raw := range rows {
			var retired storedClient
			if json.Unmarshal(raw, &retired) == nil && retired.Revoked {
				if err := m.store.Delete(key); err != nil {
					return Client{}, "", err
				}
				delete(rows, key)
			}
		}
	}
	if len(rows) >= 100 {
		return Client{}, "", errors.New("client_limit")
	}
	err = m.put("client/"+id, storedClient{Client: c, SecretDigest: c.SecretHash})
	return c, secret, err
}

func (m *Manager) loadClient(id string) (Client, error) {
	if len(id) != 43 {
		return Client{}, ErrDenied
	}
	var c storedClient
	ok, err := m.get("client/"+id, &c)
	if err != nil {
		return Client{}, err
	}
	if !ok || c.Revoked {
		return Client{}, ErrDenied
	}
	c.SecretHash = c.SecretDigest
	return c.Client, nil
}

func (m *Manager) clientRegistrationResponse(c Client, secret string) map[string]any {
	out := map[string]any{"client_id": c.ID, "client_id_issued_at": c.CreatedAt, "client_name": c.Name, "redirect_uris": c.RedirectURIs, "token_endpoint_auth_method": c.TokenEndpointAuthMethod, "grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"}}
	if secret != "" {
		out["client_secret"] = secret
		out["client_secret_expires_at"] = 0
	}
	return out
}

func (m *Manager) registerClient(w http.ResponseWriter, r *http.Request) {
	if !m.sameOrigin(r, false) {
		apiError(w, 403, "origin_denied")
		return
	}
	if !m.rate(r, "register", 5) {
		w.Header().Set("Retry-After", "60")
		apiError(w, 429, "rate_limited")
		return
	}
	initialized, err := m.Initialized()
	if err != nil || !initialized {
		apiError(w, 503, "administrator_not_initialized")
		return
	}
	var in registrationRequest
	if decodeJSON(w, r, &in) != nil {
		apiError(w, 400, "invalid_client_metadata")
		return
	}
	c, secret, err := m.createClient(in, true)
	if err != nil {
		apiError(w, 400, "invalid_client_metadata")
		return
	}
	m.audit(r, "oauth.register", "anonymous", c.ID, "pending_approval")
	writeJSON(w, 201, m.clientRegistrationResponse(c, secret))
}

func (m *Manager) clients(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		rows, err := m.store.List("client/")
		if err != nil {
			apiError(w, 503, "storage_unavailable")
			return
		}
		clients, err := sortedClients(rows)
		if err != nil {
			apiError(w, 503, "storage_unavailable")
			return
		}
		writeJSON(w, 200, map[string]any{"clients": clients})
	case http.MethodPost:
		var in registrationRequest
		if decodeJSON(w, r, &in) != nil {
			apiError(w, 400, "invalid_request")
			return
		}
		c, secret, err := m.createClient(in, false)
		if err != nil {
			apiError(w, 400, "invalid_client_metadata_or_grant")
			return
		}
		m.audit(r, "oauth.create_client", "admin", c.ID, "success")
		writeJSON(w, 201, struct {
			Client
			ClientSecret string `json:"client_secret,omitempty"`
		}{Client: c, ClientSecret: secret})
	default:
		w.Header().Set("Allow", "GET, POST")
		apiError(w, 405, "method_not_allowed")
	}
}

func (m *Manager) clientUpdate(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/oauth/clients/")
	if len(id) != 43 || strings.Contains(id, "/") {
		apiError(w, 404, "client_not_found")
		return
	}
	var in struct {
		Scopes   *[]string `json:"scopes"`
		Hosts    *[]string `json:"hosts"`
		Approved *bool     `json:"approved"`
		Revoked  *bool     `json:"revoked"`
	}
	if r.Method != http.MethodDelete && r.Method != http.MethodPatch {
		apiError(w, 405, "method_not_allowed")
		return
	}
	if r.Method == http.MethodPatch {
		if decodeJSON(w, r, &in) != nil {
			apiError(w, 400, "invalid_request")
			return
		}
		if (in.Scopes != nil && !validateScopes(*in.Scopes)) || (in.Hosts != nil && !m.validateHosts(*in.Hosts)) {
			apiError(w, 400, "invalid_grant_policy")
			return
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var c storedClient
	ok, err := m.get("client/"+id, &c)
	if err != nil {
		apiError(w, 503, "storage_unavailable")
		return
	}
	if !ok {
		apiError(w, 404, "client_not_found")
		return
	}
	if r.Method == http.MethodDelete {
		c.Revoked = true
	} else {
		if in.Scopes != nil {
			c.Scopes = append([]string{}, (*in.Scopes)...)
		}
		if in.Hosts != nil {
			c.Hosts = append([]string{}, (*in.Hosts)...)
		}
		if in.Approved != nil {
			c.Approved = *in.Approved
		}
		if in.Revoked != nil {
			// Revocation is one-way so an old stolen token cannot come back to
			// life when a UI toggles the client. Register a new client instead.
			if c.Revoked && !*in.Revoked {
				apiError(w, 409, "revocation_is_permanent")
				return
			}
			c.Revoked = *in.Revoked
		}
	}
	if err = m.put("client/"+id, c); err != nil {
		apiError(w, 503, "storage_unavailable")
		return
	}
	m.audit(r, "oauth.update_grant", "admin", id, "success")
	if r.Method == http.MethodDelete {
		w.WriteHeader(204)
		return
	}
	writeJSON(w, 200, c.Client)
}

func (m *Manager) resourceMetadata(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"resource": m.resource, "authorization_servers": []string{m.origin}, "scopes_supported": KnownScopes, "bearer_methods_supported": []string{"header"}, "resource_name": "GoSSH"})
}

func (m *Manager) serverMetadata(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"issuer": m.origin, "authorization_endpoint": m.origin + "/oauth/authorize", "token_endpoint": m.origin + "/oauth/token", "registration_endpoint": m.origin + "/oauth/register", "revocation_endpoint": m.origin + "/oauth/revoke", "response_types_supported": []string{"code"}, "grant_types_supported": []string{"authorization_code", "refresh_token"}, "code_challenge_methods_supported": []string{"S256"}, "token_endpoint_auth_methods_supported": []string{"none", "client_secret_basic"}, "revocation_endpoint_auth_methods_supported": []string{"none", "client_secret_basic"}, "scopes_supported": KnownScopes, "authorization_response_iss_parameter_supported": true})
}

// ClientPolicy is a read-only administrative inspection helper. SecretDigest
// is not included in its JSON representation or returned secret fields.
func (m *Manager) ClientPolicy(id string) (Client, error) {
	c, err := m.loadClient(id)
	c.SecretHash = ""
	return c, err
}
