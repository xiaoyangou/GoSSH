// Package webassets embeds all browser resources. No production Node.js or CDN is needed.
package webassets

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed static/* static/fonts/*
var assets embed.FS

// FS returns resources rooted at index.html.
func FS() fs.FS {
	f, err := fs.Sub(assets, "static")
	if err != nil {
		panic(err)
	}
	return f
}

// Handler serves only embedded public assets. Authentication belongs to /api and /mcp.
func Handler() http.Handler {
	server := http.FileServer(http.FS(FS()))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if r.URL.Path == "/" || r.URL.Path == "/index.html" || r.URL.Path == "/sw.js" {
			w.Header().Set("Cache-Control", "no-store")
		} else {
			w.Header().Set("Cache-Control", "public, max-age=3600")
		}
		server.ServeHTTP(w, r)
	})
}
