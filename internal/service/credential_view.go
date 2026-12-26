package service

import (
	"encoding/hex"
	"errors"
	"mime"
	"net/http"
	"os"
	"strings"

	"cloudssh/internal/auth"
	"cloudssh/internal/transfer"
)

// Only the web administrator can request a single, explicitly named field.
// Never return Credential, Host, passphrase, or the encrypted blob here.
func (a *App) revealHostCredential(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	p, err := principal(r.Context())
	if err != nil || !p.Admin || !strings.HasPrefix(p.ID, "web:") {
		reply(w, nil, auth.ErrDenied)
		return
	}
	id := r.PathValue("id")
	if _, err = hex.DecodeString(id); len(id) != 32 || err != nil {
		reply(w, nil, &transfer.Error{Code: "NOT_FOUND", Message: "host not found"})
		return
	}
	audit := func(result string) { a.audit("admin", "host.credential.reveal", id, result) }
	var in struct {
		Kind string `json:"kind"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if media != "application/json" || decode(r, &in) != nil || (in.Kind != "password" && in.Kind != "private_key") {
		audit("invalid_request")
		reply(w, nil, errors.New("invalid credential request"))
		return
	}
	h, err := a.hostRaw(id)
	if errors.Is(err, os.ErrNotExist) {
		audit("not_found")
		reply(w, nil, &transfer.Error{Code: "NOT_FOUND", Message: "host not found"})
		return
	}
	var value string
	if err == nil {
		switch in.Kind {
		case "password":
			var field struct {
				Password string `json:"password"`
			}
			err = a.readCredential(id, h, &field)
			value = field.Password
		case "private_key":
			var field struct {
				Key string `json:"private_key"`
			}
			err = a.readCredential(id, h, &field)
			value = field.Key
		}
	}
	if err != nil {
		audit("unavailable")
		reply(w, nil, errors.New("stored credential unavailable"))
		return
	}
	if !a.Auth.OwnerActive(p.ID) {
		audit("session_expired")
		reply(w, nil, auth.ErrUnauthenticated)
		return
	}
	if value == "" {
		audit("empty")
	} else {
		audit(in.Kind)
	}
	reply(w, struct {
		Value string `json:"value"`
	}{value}, nil)
}
