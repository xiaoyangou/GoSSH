package auth

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type codeRecord struct {
	ClientID  string   `json:"client_id"`
	Redirect  string   `json:"redirect"`
	Resource  string   `json:"resource"`
	Challenge string   `json:"challenge"`
	Scopes    []string `json:"scopes"`
	Hosts     []string `json:"hosts"`
	Expires   int64    `json:"expires"`
	Used      bool     `json:"used"`
}

type tokenRecord struct {
	ClientID string   `json:"client_id"`
	Resource string   `json:"resource"`
	Scopes   []string `json:"scopes"`
	Hosts    []string `json:"hosts"`
	Family   string   `json:"family"`
	Expires  int64    `json:"expires"`
	Used     bool     `json:"used,omitempty"`
}

type tokenFamily struct {
	ClientID string `json:"client_id"`
	Revoked  bool   `json:"revoked"`
	Expires  int64  `json:"expires"`
}

type authorizationInput struct {
	ClientID, Redirect, Resource, Scope, State, Challenge, Method, ResponseType string
}

func authInput(v url.Values) authorizationInput {
	return authorizationInput{ClientID: v.Get("client_id"), Redirect: v.Get("redirect_uri"), Resource: v.Get("resource"), Scope: v.Get("scope"), State: v.Get("state"), Challenge: v.Get("code_challenge"), Method: v.Get("code_challenge_method"), ResponseType: v.Get("response_type")}
}

func (m *Manager) validateAuthorization(in authorizationInput) (Client, error) {
	c, err := m.loadClient(in.ClientID)
	if err != nil {
		return Client{}, errors.New("invalid_client")
	}
	if !contains(c.RedirectURIs, in.Redirect) {
		return Client{}, errors.New("invalid_redirect_uri")
	}
	if in.ResponseType != "code" {
		return Client{}, errors.New("unsupported_response_type")
	}
	if in.Resource != m.resource {
		return Client{}, errors.New("invalid_target")
	}
	if in.Method != "S256" || len(in.Challenge) != 43 {
		return Client{}, errors.New("invalid_pkce")
	}
	challenge, err := base64.RawURLEncoding.DecodeString(in.Challenge)
	if err != nil || len(challenge) != 32 {
		return Client{}, errors.New("invalid_pkce")
	}
	if len(in.State) > 1024 || len(in.Scope) > 1024 {
		return Client{}, errors.New("invalid_request")
	}
	if !validateScopes(strings.Fields(in.Scope)) {
		return Client{}, errors.New("invalid_scope")
	}
	return c, nil
}

type scopeChoice struct{ Name, Description string }

var scopeDescriptions = map[string]string{
	"hosts:read":     "查看获准主机及连接状态 / List authorized hosts",
	"exec":           "执行任意远程命令（拥有该 SSH 账户完整权限） / Execute commands",
	"shell":          "交互终端（拥有该 SSH 账户完整权限） / Interactive shell",
	"files:read":     "读取、下载远程文件 / Read and download files",
	"files:write":    "写入、删除、上传远程文件 / Write and manage files",
	"jobs":           "查询和管理客户端的后台任务 / Manage this client's jobs",
	"tunnels":        "创建和管理 SSH 端口转发 / Manage SSH forwarding",
	"offline_access": "允许客户端保持授权及刷新令牌；不授予 SSH 操作权限 / Offline access and refresh only",
}

var consentTemplate = template.Must(template.New("consent").Parse(`<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><title>GoSSH · OAuth 授权</title></head>
<body><main><h1>GoSSH · 授权 {{.Client.Name}}</h1><p>只有你明确选择的主机和能力会授予此 MCP 客户端。任意命令或终端权限等价于该 SSH 账户的权限，文件路径限制不能隔离 Shell。</p>
<p>Authorize only the hosts and capabilities you intend this client to use. This approval does not expose your SSH credentials.</p>
<p>返回地址 / Redirect: <code>{{.Input.Redirect}}</code></p>
<form method="post" action="/oauth/authorize">
<input type="hidden" name="csrf_token" value="{{.CSRF}}">
<input type="hidden" name="client_id" value="{{.Input.ClientID}}"><input type="hidden" name="redirect_uri" value="{{.Input.Redirect}}">
<input type="hidden" name="resource" value="{{.Input.Resource}}"><input type="hidden" name="scope" value="{{.Input.Scope}}"><input type="hidden" name="state" value="{{.Input.State}}">
<input type="hidden" name="code_challenge" value="{{.Input.Challenge}}"><input type="hidden" name="code_challenge_method" value="S256"><input type="hidden" name="response_type" value="code">
<fieldset><legend>允许的能力 / Capabilities</legend>{{range .Scopes}}<p><label><input type="checkbox" name="grant_scope" value="{{.Name}}"> <strong>{{.Name}}</strong> — {{.Description}}</label></p>{{end}}</fieldset>
<fieldset><legend>允许的主机 / Hosts</legend>{{range .Hosts}}<p><label><input type="checkbox" name="grant_host" value="{{.ID}}"> {{.Name}} <code>{{.ID}}</code></label></p>{{end}}</fieldset>
<p>所有选项默认不勾选。已批准客户端的额外权限须先在管理页修改。All selections are explicit. Existing client limits cannot be expanded here.</p>
<p><button type="submit" name="decision" value="approve">授权所选 / Approve selected</button> <button type="submit" name="decision" value="deny">拒绝 / Deny</button></p>
</form></main></body></html>`))

// consentSameOrigin is intentionally scoped to the interactive consent form.
// Some browser authorization windows redact Origin even on same-origin POSTs.
// Trust the browser-managed Fetch Metadata only for that specific form case;
// the caller must still independently verify its authenticated session token.
func (m *Manager) consentSameOrigin(r *http.Request) bool {
	sites := r.Header.Values("Sec-Fetch-Site")
	if len(sites) > 0 && (len(sites) != 1 || sites[0] != "same-origin") {
		return false
	}
	origins := r.Header.Values("Origin")
	if len(origins) > 1 {
		return false
	}
	if m.sameOrigin(r, true) {
		return true
	}
	return len(sites) == 1 && len(origins) == 1 && origins[0] == "null" &&
		len(r.Header.Values("Referer")) == 0
}

func (m *Manager) authorize(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	// A no-referrer policy makes browser navigation POSTs send Origin: null,
	// which our same-origin CSRF check correctly rejects. Keep referrers on
	// this origin only; the OAuth callback must not receive one.
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	var values url.Values
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
		if r.ParseForm() != nil {
			apiError(w, 400, "invalid_request")
			return
		}
		values = r.PostForm
	} else {
		values = r.URL.Query()
	}
	for _, name := range []string{"client_id", "redirect_uri", "resource", "scope", "state", "code_challenge", "code_challenge_method", "response_type"} {
		if len(values[name]) > 1 {
			apiError(w, 400, "duplicate_parameter")
			return
		}
	}
	in := authInput(values)
	if in.Scope == "" {
		in.Scope = "hosts:read"
	}
	c, err := m.validateAuthorization(in)
	if err != nil {
		apiError(w, 400, err.Error())
		return
	}
	s, _, authenticated := m.session(r)
	if !authenticated {
		if r.Method != http.MethodGet {
			apiError(w, 401, "unauthenticated")
			return
		}
		// The destination is constructed from the local path only, never a
		// caller-supplied next URL. The frontend validates it again after login.
		http.Redirect(w, r, "/?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
		return
	}
	requested := strings.Fields(in.Scope)
	allowed := requested
	if c.Approved {
		allowed = intersection(requested, c.Scopes)
	}
	choices := m.cfg.Hosts()
	if !c.Approved || contains(c.Hosts, "*") {
		choices = append([]HostChoice{{ID: "*", Name: "明确允许所有当前与未来主机 / All current and future hosts"}}, choices...)
	} else {
		filtered := make([]HostChoice, 0)
		for _, h := range choices {
			if contains(c.Hosts, h.ID) {
				filtered = append(filtered, h)
			}
		}
		choices = filtered
	}
	if r.Method == http.MethodGet {
		scopes := make([]scopeChoice, 0, len(allowed))
		for _, scope := range allowed {
			scopes = append(scopes, scopeChoice{Name: scope, Description: scopeDescriptions[scope]})
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = consentTemplate.Execute(w, struct {
			Client Client
			Input  authorizationInput
			CSRF   string
			Scopes []scopeChoice
			Hosts  []HostChoice
		}{c, in, s.CSRF, scopes, choices})
		return
	}
	if !m.consentSameOrigin(r) || !constantEqual(s.CSRF, r.PostForm.Get("csrf_token")) {
		apiError(w, 403, "csrf_denied")
		return
	}
	redirect, _ := url.Parse(in.Redirect)
	params := redirect.Query()
	if in.State != "" {
		params.Set("state", in.State)
	}
	params.Set("iss", m.origin)
	if r.PostForm.Get("decision") != "approve" {
		params.Set("error", "access_denied")
		redirect.RawQuery = params.Encode()
		m.audit(r, "oauth.consent", "admin", c.ID, "denied")
		finishConsent(w, r, redirect.String(), false)
		return
	}
	selectedScopes, selectedHosts := r.PostForm["grant_scope"], r.PostForm["grant_host"]
	if len(selectedScopes) == 0 || len(selectedHosts) == 0 || !validateScopes(selectedScopes) || !m.validateHosts(selectedHosts) {
		apiError(w, 400, "explicit_scopes_and_hosts_required")
		return
	}
	for _, scope := range selectedScopes {
		if !contains(allowed, scope) {
			apiError(w, 403, "scope_not_permitted")
			return
		}
	}
	for _, host := range selectedHosts {
		if c.Approved && !contains(c.Hosts, "*") && !contains(c.Hosts, host) {
			apiError(w, 403, "host_not_permitted")
			return
		}
	}
	code, err := randomToken()
	if err != nil {
		apiError(w, 503, "random_unavailable")
		return
	}
	m.mu.Lock()
	// Re-read while holding the write lock so a concurrent revoke or grant
	// reduction cannot race against approval.
	latest, err := m.loadClient(c.ID)
	if err == nil && latest.Approved {
		for _, scope := range selectedScopes {
			if !contains(latest.Scopes, scope) {
				err = ErrDenied
			}
		}
		for _, host := range selectedHosts {
			if !contains(latest.Hosts, "*") && !contains(latest.Hosts, host) {
				err = ErrDenied
			}
		}
	}
	if err == nil && !latest.Approved {
		latest.Scopes, latest.Hosts, latest.Approved = selectedScopes, selectedHosts, true
		err = m.put("client/"+latest.ID, storedClient{Client: latest, SecretDigest: latest.SecretHash})
	}
	if err == nil {
		var rows map[string][]byte
		rows, err = m.store.List("code/")
		if err == nil && len(rows) >= 256 {
			err = errors.New("authorization_code_limit")
		}
	}
	if err == nil {
		err = m.put("code/"+digest(code), codeRecord{ClientID: c.ID, Redirect: in.Redirect, Resource: in.Resource, Challenge: in.Challenge, Scopes: selectedScopes, Hosts: selectedHosts, Expires: m.cfg.Now().Add(5 * time.Minute).Unix()})
	}
	m.mu.Unlock()
	if err != nil {
		apiError(w, 403, "authorization_unavailable")
		return
	}
	params.Set("code", code)
	params.Set("scope", strings.Join(selectedScopes, " "))
	redirect.RawQuery = params.Encode()
	m.audit(r, "oauth.consent", "admin", c.ID, "success")
	finishConsent(w, r, redirect.String(), true)
}

func pkceValid(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	for _, c := range verifier {
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~') {
			return false
		}
	}
	h := sha256.Sum256([]byte(verifier))
	return constantEqual(base64.RawURLEncoding.EncodeToString(h[:]), challenge)
}

func parseTokenForm(w http.ResponseWriter, r *http.Request) error {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		return errors.New("invalid_content_type")
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		return err
	}
	for _, values := range r.PostForm {
		if len(values) > 1 {
			return errors.New("duplicate_parameter")
		}
	}
	if len(r.URL.RawQuery) != 0 {
		return errors.New("token_parameters_must_not_be_in_url")
	}
	return nil
}

func (m *Manager) authenticateClient(r *http.Request) (Client, error) {
	id := r.PostForm.Get("client_id")
	basicID, secret, hasBasic := r.BasicAuth()
	if hasBasic {
		var err error
		basicID, err = url.QueryUnescape(basicID)
		if err != nil {
			return Client{}, ErrDenied
		}
		secret, err = url.QueryUnescape(secret)
		if err != nil {
			return Client{}, ErrDenied
		}
		if id != "" && id != basicID {
			return Client{}, ErrDenied
		}
		id = basicID
	}
	c, err := m.loadClient(id)
	if err != nil {
		return Client{}, ErrDenied
	}
	if r.PostForm.Get("client_secret") != "" {
		return Client{}, ErrDenied
	}
	if c.TokenEndpointAuthMethod == "none" {
		if hasBasic {
			return Client{}, ErrDenied
		}
	} else if !hasBasic || !constantEqual(digest(secret), c.SecretHash) {
		return Client{}, ErrDenied
	}
	if !c.Approved {
		return Client{}, ErrDenied
	}
	return c, nil
}

func (m *Manager) tokenCount(prefix string) (int, error) {
	if s, ok := m.store.(interface{ CountPrefix(string) (int, error) }); ok {
		return s.CountPrefix(prefix)
	}
	rows, err := m.store.List(prefix)
	return len(rows), err
}

func (m *Manager) issueTokens(c Client, scopes, hosts []string, familyID string, familyExpiry int64, consumeKey string, consumed any) (map[string]any, error) {
	// Caller holds m.mu. Token records retain only SHA-256 digests of opaque,
	// cryptographically random 256-bit credentials.
	rows, err := m.tokenCount("access/")
	if err != nil {
		return nil, err
	}
	if rows >= 2048 {
		return nil, errors.New("token_limit")
	}
	refreshRows, err := m.tokenCount("refresh/")
	if err != nil {
		return nil, err
	}
	if refreshRows >= 4096 {
		return nil, errors.New("refresh_token_limit")
	}
	access, err := randomToken()
	if err != nil {
		return nil, err
	}
	refresh, err := randomToken()
	if err != nil {
		return nil, err
	}
	changes := map[string]any{consumeKey: consumed}
	if familyID == "" {
		families, err := m.tokenCount("family/")
		if err != nil {
			return nil, err
		}
		if families >= 256 {
			return nil, errors.New("token_family_limit")
		}
		familyID, err = randomToken()
		if err != nil {
			return nil, err
		}
		familyExpiry = m.cfg.Now().Add(m.cfg.RefreshTTL).Unix()
		changes["family/"+familyID] = tokenFamily{ClientID: c.ID, Expires: familyExpiry}
	}
	expires := m.cfg.Now().Add(m.cfg.AccessTTL).Unix()
	if expires > familyExpiry {
		expires = familyExpiry
	}
	base := tokenRecord{ClientID: c.ID, Resource: m.resource, Scopes: append([]string{}, scopes...), Hosts: append([]string{}, hosts...), Family: familyID, Expires: expires}
	changes["access/"+digest(access)] = base
	base.Expires = familyExpiry
	changes["refresh/"+digest(refresh)] = base
	batch := make(map[string][]byte, len(changes))
	for k, v := range changes {
		b, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		batch[k] = b
	}
	if err := m.store.PutBatch(batch); err != nil {
		return nil, err
	}
	return map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": expires - m.cfg.Now().Unix(), "refresh_token": refresh, "scope": strings.Join(scopes, " "), "resource": m.resource}, nil
}

func (m *Manager) token(w http.ResponseWriter, r *http.Request) {
	if !m.sameOrigin(r, false) {
		apiError(w, 403, "origin_denied")
		return
	}
	if !m.rate(r, "token", 60) {
		w.Header().Set("Retry-After", "60")
		apiError(w, 429, "rate_limited")
		return
	}
	if err := parseTokenForm(w, r); err != nil {
		apiError(w, 400, "invalid_request")
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	c, err := m.authenticateClient(r)
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Basic realm="GoSSH OAuth"`)
		apiError(w, 401, "invalid_client")
		return
	}
	if r.PostForm.Get("resource") != m.resource {
		apiError(w, 400, "invalid_target")
		return
	}
	var result map[string]any
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		raw := r.PostForm.Get("code")
		if len(raw) != 43 {
			apiError(w, 400, "invalid_grant")
			return
		}
		var code codeRecord
		ok, readErr := m.get("code/"+digest(raw), &code)
		if readErr != nil || !ok || code.Used || code.Expires <= m.cfg.Now().Unix() || code.ClientID != c.ID || code.Redirect != r.PostForm.Get("redirect_uri") || code.Resource != m.resource || !pkceValid(r.PostForm.Get("code_verifier"), code.Challenge) {
			apiError(w, 400, "invalid_grant")
			return
		}
		// A concurrent grant reduction never broadens an old authorization code.
		scopes := intersection(code.Scopes, c.Scopes)
		hosts := effectiveHosts(code.Hosts, c.Hosts)
		if len(scopes) == 0 || len(hosts) == 0 {
			apiError(w, 400, "invalid_grant")
			return
		}
		code.Used = true
		result, err = m.issueTokens(c, scopes, hosts, "", 0, "code/"+digest(raw), code)
	case "refresh_token":
		raw := r.PostForm.Get("refresh_token")
		if len(raw) != 43 {
			apiError(w, 400, "invalid_grant")
			return
		}
		var old tokenRecord
		ok, readErr := m.get("refresh/"+digest(raw), &old)
		if readErr != nil || !ok || old.Expires <= m.cfg.Now().Unix() || old.ClientID != c.ID || old.Resource != m.resource {
			apiError(w, 400, "invalid_grant")
			return
		}
		var family tokenFamily
		ok, readErr = m.get("family/"+old.Family, &family)
		if readErr != nil || !ok || family.Revoked || family.ClientID != c.ID || family.Expires <= m.cfg.Now().Unix() {
			apiError(w, 400, "invalid_grant")
			return
		}
		if old.Used {
			family.Revoked = true
			if err := m.put("family/"+old.Family, family); err != nil {
				apiError(w, 503, "storage_unavailable")
				return
			}
			m.audit(r, "oauth.refresh_reuse", "oauth:"+c.ID, c.ID, "family_revoked")
			apiError(w, 400, "invalid_grant")
			return
		}
		scopes := intersection(old.Scopes, c.Scopes)
		if requested := r.PostForm.Get("scope"); requested != "" {
			want := strings.Fields(requested)
			if !validateScopes(want) {
				apiError(w, 400, "invalid_scope")
				return
			}
			for _, scope := range want {
				if !contains(scopes, scope) {
					apiError(w, 400, "invalid_scope")
					return
				}
			}
			scopes = want
		}
		hosts := effectiveHosts(old.Hosts, c.Hosts)
		if len(scopes) == 0 || len(hosts) == 0 {
			apiError(w, 400, "invalid_grant")
			return
		}
		old.Used = true
		result, err = m.issueTokens(c, scopes, hosts, old.Family, family.Expires, "refresh/"+digest(raw), old)
	default:
		apiError(w, 400, "unsupported_grant_type")
		return
	}
	if err != nil {
		apiError(w, 503, "token_issuance_unavailable")
		return
	}
	m.audit(r, "oauth.issue_token", "oauth:"+c.ID, c.ID, "success")
	writeJSON(w, 200, result)
}

func (m *Manager) AuthenticateToken(raw string) (Principal, error) {
	if len(raw) != 43 {
		return Principal{}, ErrUnauthenticated
	}
	var t tokenRecord
	ok, err := m.get("access/"+digest(raw), &t)
	if err != nil || !ok || t.Expires <= m.cfg.Now().Unix() || t.Resource != m.resource {
		return Principal{}, ErrUnauthenticated
	}
	c, err := m.loadClient(t.ClientID)
	if err != nil || !c.Approved {
		return Principal{}, ErrUnauthenticated
	}
	var f tokenFamily
	ok, err = m.get("family/"+t.Family, &f)
	if err != nil || !ok || f.Revoked || f.ClientID != c.ID || f.Expires <= m.cfg.Now().Unix() {
		return Principal{}, ErrUnauthenticated
	}
	p := Principal{ID: "oauth:" + c.ID, ClientID: c.ID, FamilyID: t.Family, Scopes: intersection(t.Scopes, c.Scopes), Hosts: effectiveHosts(t.Hosts, c.Hosts)}
	if len(p.Scopes) == 0 || len(p.Hosts) == 0 {
		return Principal{}, ErrUnauthenticated
	}
	return p, nil
}

func (m *Manager) revoke(w http.ResponseWriter, r *http.Request) {
	if !m.sameOrigin(r, false) {
		apiError(w, 403, "origin_denied")
		return
	}
	if !m.rate(r, "revoke", 60) {
		apiError(w, 429, "rate_limited")
		return
	}
	if parseTokenForm(w, r) != nil {
		apiError(w, 400, "invalid_request")
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	c, err := m.authenticateClient(r)
	if err != nil {
		apiError(w, 401, "invalid_client")
		return
	}
	raw := r.PostForm.Get("token")
	if len(raw) == 43 {
		for _, prefix := range []string{"access/", "refresh/"} {
			var t tokenRecord
			ok, readErr := m.get(prefix+digest(raw), &t)
			if readErr != nil {
				apiError(w, 503, "storage_unavailable")
				return
			}
			if ok && t.ClientID == c.ID {
				var f tokenFamily
				ok, readErr = m.get("family/"+t.Family, &f)
				if readErr != nil {
					apiError(w, 503, "storage_unavailable")
					return
				}
				if ok {
					f.Revoked = true
					if err = m.put("family/"+t.Family, f); err != nil {
						apiError(w, 503, "storage_unavailable")
						return
					}
				}
				m.audit(r, "oauth.revoke_token", "oauth:"+c.ID, c.ID, "success")
			}
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}

func (m *Manager) String() string { return fmt.Sprintf("GoSSH OAuth(%s)", m.resource) }
