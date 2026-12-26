package auth

import (
	"crypto/sha256"
	"encoding/base64"
	"html/template"
	"mime"
	"net/http"
	"strconv"
	"strings"
)

// A navigation POST followed by a cross-origin 303 is subject to the consent
// form's form-action policy. Finish the POST on this origin and let the new
// document navigate. Only this fixed script is allowed, never callback data.
const returnScript = `window.location.replace(document.getElementById("return-to-client").href);`

var returnPolicy = func() string {
	h := sha256.Sum256([]byte(returnScript))
	return "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; script-src 'sha256-" + base64.StdEncoding.EncodeToString(h[:]) + "'"
}()

var returnTemplate = template.Must(template.New("oauth-return").Parse(`<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer"><title>GoSSH · 返回 MCP 客户端</title></head>
<body><main>
<h1>{{if .Approved}}授权已完成{{else}}已拒绝授权{{end}}</h1>
<p>如果没有自动返回，请点击下方链接。</p>
<p><a id="return-to-client" href="{{.Callback}}" rel="noreferrer noopener" referrerpolicy="no-referrer">返回 MCP 客户端 / Return to client</a></p>
</main><script>` + returnScript + `</script></body></html>`))

// This is content negotiation only. It never participates in authorization.
// Prefer Fetch Metadata when present. Older browsers send an explicit HTML
// Accept value. Default and wildcard API requests keep the protocol redirect.
func browserConsent(r *http.Request) bool {
	if mode := r.Header.Get("Sec-Fetch-Mode"); mode != "" {
		return mode == "navigate"
	}
	if dest := r.Header.Get("Sec-Fetch-Dest"); dest != "" {
		return dest == "document"
	}
	for _, header := range r.Header.Values("Accept") {
		for _, item := range strings.Split(header, ",") {
			media, params, err := mime.ParseMediaType(strings.TrimSpace(item))
			if err != nil || media != "text/html" {
				continue
			}
			if q, ok := params["q"]; ok {
				n, err := strconv.ParseFloat(q, 64)
				if err != nil || !(n > 0 && n <= 1) {
					continue
				}
			}
			return true
		}
	}
	return false
}

// callback is built only from the exact registered redirect URI after the
// session, CSRF, authorization request and consent decision have been checked.
func finishConsent(w http.ResponseWriter, r *http.Request, callback string, approved bool) {
	if !browserConsent(r) {
		http.Redirect(w, r, callback, http.StatusSeeOther)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", returnPolicy)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_ = returnTemplate.Execute(w, struct {
		Callback string
		Approved bool
	}{callback, approved})
}
