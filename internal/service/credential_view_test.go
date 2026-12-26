package service

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cloudssh/internal/auth"
)

// All identities and secrets in these tests are isolated loopback fixtures.
func viewRequest(t *testing.T, client *http.Client, method, target, origin, csrf, bearer, body string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", origin)
	req.Header.Set("X-CSRF-Token", csrf)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Header.Get("Cache-Control"), "no-store") {
		t.Fatal("sensitive response was cacheable")
	}
	return res.StatusCode, b
}

func TestCredentialViewSingleFieldAndRedaction(t *testing.T) {
	e := newTestEnv(t)
	dummy := Credential{Type: "key", Password: "pw-" + newID(), PrivateKey: "synthetic-" + newID() + "\nsecond line\n", Passphrase: "phrase-" + newID()}
	h, err := e.app.SaveHost(Host{Name: "Test", Address: "127.0.0.1", Port: 22, User: "fixture", Auth: &dummy}, false)
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/hosts/" + h.ID + "/credential/reveal"
	before, err := e.app.hostRaw(h.ID)
	if err != nil || before.Encrypted == "" || before.Auth != nil {
		t.Fatal("expected encrypted record")
	}
	checkNoSecrets := func(b []byte) {
		t.Helper()
		for _, s := range []string{dummy.Password, strings.Split(dummy.PrivateKey, "\n")[0], dummy.Passphrase, before.Encrypted} {
			if bytes.Contains(b, []byte(s)) {
				t.Fatal("unexpected sensitive field in response or log")
			}
		}
	}
	for kind, want := range map[string]string{"password": dummy.Password, "private_key": dummy.PrivateKey} {
		code, body := viewRequest(t, e.client, "POST", e.url+path, e.url, e.csrf, "", `{"kind":"`+kind+`"}`)
		var out map[string]string
		if code != 200 || json.Unmarshal(body, &out) != nil || len(out) != 1 || out["value"] != want {
			t.Fatalf("wrong %s projection or unexpected extra fields, HTTP %d", kind, code)
		}
	}
	for _, req := range []string{`{}`, `{"kind":"passphrase"}`, `{"kind":"encrypted_credentials"}`, `{"kind":"all"}`, `{"kind":"password","extra":true}`, `{"kind":"private_key"}{}`, `{"kind":"password","x` + dummy.Password + `":0}`, strings.Repeat(" ", 1025) + `{"kind":"password"}`} {
		code, b := viewRequest(t, e.client, "POST", e.url+path, e.url, e.csrf, "", req)
		if code != 400 {
			t.Errorf("bad request accepted: status %d", code)
		}
		checkNoSecrets(b)
	}
	after, err := e.app.hostRaw(h.ID)
	if err != nil || after.Encrypted != before.Encrypted {
		t.Fatal("view changed stored credential")
	}
	for _, get := range []string{"/api/hosts", "/api/hosts/export", "/api/audit", "/api/mcp/info"} {
		status, b := viewRequest(t, e.client, "GET", e.url+get, e.url, e.csrf, "", "")
		if status != 200 {
			t.Fatalf("%s %d", get, status)
		}
		checkNoSecrets(b)
		if get == "/api/audit" && !bytes.Contains(b, []byte("host.credential.reveal")) {
			t.Fatal("review not audited")
		}
		if get == "/api/mcp/info" && bytes.Contains(b, []byte("credential/reveal")) {
			t.Fatal("MCP advertised private web operation")
		}
	}
	result := e.json(t, "POST", "/api/hosts/"+e.host.ID+"/credential/reveal", map[string]any{"kind": "private_key"}, 200)
	if len(result) != 1 || result["value"] != "" {
		t.Fatal("missing private key returned unexpected data")
	}
}

func TestCredentialViewRejectsOtherPrincipalsAndRevokedWeb(t *testing.T) {
	e := newTestEnv(t)
	token := e.token(t, []string{"hosts:read"}, []string{e.host.ID})
	path := e.url + "/api/hosts/" + e.host.ID + "/credential/reveal"
	body := `{"kind":"password"}`
	for _, tc := range []struct {
		session              bool
		origin, csrf, bearer string
		status               int
	}{
		{false, e.url, e.csrf, "", 401},
		{false, e.url, e.csrf, token, 401},
		{true, e.url, "", "", 403},
		{true, "https://wrong-origin.example", e.csrf, "", 403},
		{true, "", e.csrf, "", 403},
	} {
		client := e.client
		if !tc.session {
			client = &http.Client{}
		}
		code, b := viewRequest(t, client, "POST", path, tc.origin, tc.csrf, tc.bearer, body)
		if code != tc.status || bytes.Contains(b, []byte(e.target.Password)) {
			t.Fatalf("access check failed with HTTP %d", code)
		}
	}
	req := httptest.NewRequest("POST", path, strings.NewReader(body))
	req = req.WithContext(auth.WithPrincipal(req.Context(), auth.Principal{ID: "oauth:test", Admin: true}))
	w := httptest.NewRecorder()
	e.app.revealHostCredential(w, req)
	if w.Code != 403 {
		t.Fatal("non-web principal reached credential display")
	}
	var saved []*http.Cookie
	u, _ := http.NewRequest("GET", path, nil)
	saved = e.client.Jar.Cookies(u.URL)
	e.json(t, "POST", "/api/auth/logout", map[string]any{}, 204)
	e.client.Jar.SetCookies(u.URL, saved)
	status, b := viewRequest(t, e.client, "POST", path, e.url, e.csrf, "", body)
	if status != 401 || bytes.Contains(b, []byte(e.target.Password)) {
		t.Fatal("signed-out cookie was honored")
	}
}

func TestCredentialViewMissingOrDamagedRecord(t *testing.T) {
	e := newTestEnv(t)
	h, err := e.app.hostRaw(e.host.ID)
	if err != nil {
		t.Fatal(err)
	}
	h.Encrypted = "test-invalid-" + newID()
	if err = e.app.DB.Put("hosts", h.ID, h); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id   string
		want int
	}{{h.ID, 400}, {newID(), 404}, {"unknown", 404}} {
		status, b := viewRequest(t, e.client, "POST", e.url+"/api/hosts/"+tc.id+"/credential/reveal", e.url, e.csrf, "", `{"kind":"password"}`)
		if status != tc.want || bytes.Contains(b, []byte(h.Encrypted)) || bytes.Contains(b, []byte(e.target.Password)) {
			t.Fatalf("storage failure handling: %d", status)
		}
	}
}
