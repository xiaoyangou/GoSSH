package auth

import (
	"crypto/sha256"
	"encoding/base64"
	"html"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

func TestConsentTransport(t *testing.T) {
	for _, tc := range []struct {
		mode, dest, accept string
		html               bool
	}{
		{"navigate", "document", "*/*", true},
		{"", "document", "", true},
		{"", "", "text/html,application/xhtml+xml", true},
		{"", "", "application/json, text/html;q=0.8", true},
		{"", "", "text/html;q=0, */*", false},
		{"", "", "application/json", false},
		{"", "", "*/*", false},
		{"", "", "", false},
		{"cors", "empty", "text/html", false},
		{"", "empty", "text/html", false},
	} {
		r := httptest.NewRequest("POST", "/oauth/authorize", nil)
		r.Header.Set("Sec-Fetch-Mode", tc.mode)
		r.Header.Set("Sec-Fetch-Dest", tc.dest)
		r.Header.Set("Accept", tc.accept)
		if browserConsent(r) != tc.html {
			t.Errorf("unexpected transport for %+v", tc)
		}
	}
}

func TestBrowserConsentReturn(t *testing.T) {
	e := newEnv(t, true)
	id, _ := e.register(t, false)
	values := authValues(id)
	values.Set("csrf_token", e.csrf)
	values.Set("state", "a&b=1 + % </script><script>alert(2)</script> 标点")
	values.Set("grant_host", "h1")
	values.Set("grant_scope", "hosts:read")
	post := func(v url.Values, browser bool) *httptest.ResponseRecorder {
		r := e.req("POST", "/oauth/authorize", v.Encode(), "application/x-www-form-urlencoded", true)
		r.Header.Del("X-CSRF-Token")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		if browser {
			r.Header.Set("Sec-Fetch-Mode", "navigate")
		} else {
			r.Header.Set("Accept", "application/json")
		}
		return e.do(r)
	}
	for _, decision := range []string{"deny", "approve"} {
		values.Set("decision", decision)
		w := post(values, true)
		status(t, w, 200)
		h := w.Header()
		if h.Get("Location") != "" || h.Get("Referrer-Policy") != "no-referrer" || h.Get("Cache-Control") != "no-store" || h.Get("X-Frame-Options") != "DENY" || !strings.HasPrefix(h.Get("Content-Type"), "text/html") {
			t.Fatal("consent return response headers")
		}
		body := w.Body.String()
		script := regexp.MustCompile(`<script>([^<]+)</script>`).FindStringSubmatch(body)
		if len(script) != 2 || strings.Count(body, "<script") != 1 || script[1] != returnScript || strings.Contains(body, e.csrf) || strings.Contains(body, "alert(2)") {
			t.Fatal("untrusted content on return page")
		}
		sum := sha256.Sum256([]byte(script[1]))
		csp := h.Get("Content-Security-Policy")
		if !strings.Contains(csp, "script-src 'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'") || strings.Contains(csp, "unsafe-inline") || !strings.Contains(csp, "form-action 'none'") {
			t.Fatal("unexpected return CSP")
		}
		link := regexp.MustCompile(`id="return-to-client" href="([^"]+)"`).FindStringSubmatch(body)
		if len(link) != 2 {
			t.Fatal("missing manual return link")
		}
		u, err := url.Parse(html.UnescapeString(link[1]))
		if err != nil || u.Scheme != "https" || u.Host != "client.example" || u.Path != "/callback" {
			t.Fatal("wrong destination")
		}
		q := u.Query()
		if q.Get("state") != values.Get("state") || q.Get("iss") != "https://gateway.example" {
			t.Fatal("state or issuer changed")
		}
		if decision == "deny" {
			c, err := e.m.ClientPolicy(id)
			if err != nil || c.Approved || q.Has("code") || q.Get("error") != "access_denied" {
				t.Fatal("denial changed client or issued code")
			}
		} else {
			if q.Get("scope") != "hosts:read" || q.Has("error") {
				t.Fatal("selected scopes changed")
			}
			request := tokenValues(id, q.Get("code"))
			request.Set("code_verifier", strings.Repeat("x", 43))
			status(t, e.tokenCall(request, ""), 400)
			request.Set("code_verifier", verifier)
			status(t, e.tokenCall(request, ""), 200)
			status(t, e.tokenCall(request, ""), 400)
		}
		api := post(values, false)
		status(t, api, 303)
		if !strings.HasPrefix(api.Header().Get("Location"), "https://client.example/callback?") {
			t.Fatal("missing protocol redirect")
		}
	}
	for _, tc := range []struct {
		key, value string
		want       int
	}{
		{"redirect_uri", "https://other.example/callback", 400},
		{"csrf_token", "incorrect", 403},
		{"code_challenge_method", "plain", 400},
		{"grant_scope", "exec", 403},
		{"grant_host", "h2", 403},
		{"grant_host", "unknown", 400},
	} {
		original := values.Get(tc.key)
		values.Set(tc.key, tc.value)
		w := post(values, true)
		status(t, w, tc.want)
		if w.Header().Get("Location") != "" || strings.Contains(w.Body.String(), "return-to-client") {
			t.Fatal("invalid request reached callback")
		}
		values.Set(tc.key, original)
	}
}
