package service

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"cloudssh/internal/auth"
	"cloudssh/internal/config"
	"cloudssh/internal/sshcore"
	"cloudssh/internal/store"
	"cloudssh/internal/testssh"
	"cloudssh/internal/vault"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func knownHostsApp(t *testing.T) (*App, *testssh.Server, Host) {
	t.Helper()
	target, e := testssh.Start(testssh.Options{Root: t.TempDir()})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { target.Close() })
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	db, e := store.Open(filepath.Join(cfg.DataDir, "test.db"))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { db.Close() })
	v, e := vault.New(make([]byte, 32))
	if e != nil {
		t.Fatal(e)
	}
	app := &App{Config: cfg, DB: db, Vault: v}
	app.SSH, e = sshcore.New(sshcore.Config{DataDir: filepath.Join(cfg.DataDir, "history")}, app.sshHost, db)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { app.SSH.Close() })
	// Deliberately incorrect credential proves import uses a pre-authentication
	// public-key probe rather than authenticating to the target.
	host, e := app.SaveHost(Host{Name: "imported", Address: target.Address, Port: target.Port, User: target.Username, Auth: &Credential{Type: "password", Password: "deliberately-not-the-password"}}, false)
	if e != nil {
		t.Fatal(e)
	}
	_, e = app.SaveHost(Host{Name: "unmatched", Address: "127.0.0.1", Port: 1, User: "test"}, false)
	if e != nil {
		t.Fatal(e)
	}
	return app, target, host
}
func TestKnownHostsHashedImportAndMismatch(t *testing.T) {
	app, target, host := knownHostsApp(t)
	ctx := auth.WithPrincipal(context.Background(), auth.Principal{ID: "web:test", Admin: true})
	address := net.JoinHostPort(host.Address, strconv.Itoa(host.Port))
	hash := knownhosts.HashHostname(knownhosts.Normalize(address))
	text := hash + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(target.HostKey.PublicKey()))) + "\n"
	raw, e := app.ImportKnownHosts(ctx, text)
	if e != nil {
		t.Fatal(e)
	}
	result := raw.(KnownHostsImport)
	if len(result.Matches) != 1 || result.Probed != 1 || result.Skipped != 1 {
		t.Fatalf("import result %+v", result)
	}
	saved, e := app.hostRaw(host.ID)
	if e != nil || saved.Fingerprint != target.Fingerprint {
		t.Fatalf("saved key %s %v", saved.Fingerprint, e)
	}
	other, e := testssh.Start(testssh.Options{Root: t.TempDir()})
	if e != nil {
		t.Fatal(e)
	}
	defer other.Close()
	wrong := knownhosts.Line([]string{address}, other.HostKey.PublicKey())
	raw, e = app.ImportKnownHosts(ctx, wrong)
	if e != nil {
		t.Fatal(e)
	}
	result = raw.(KnownHostsImport)
	if len(result.Matches) != 0 || len(result.Warnings) == 0 {
		t.Fatalf("mismatching known host accepted %+v", result)
	}
	saved, _ = app.hostRaw(host.ID)
	if saved.Fingerprint != target.Fingerprint {
		t.Fatal("mismatch changed saved key")
	}
}
func TestKnownHostsRevocationAndAdminOnly(t *testing.T) {
	app, target, host := knownHostsApp(t)
	address := net.JoinHostPort(host.Address, strconv.Itoa(host.Port))
	line := knownhosts.Line([]string{address}, target.HostKey.PublicKey())
	ctx := auth.WithPrincipal(context.Background(), auth.Principal{ID: "web:test", Admin: true})
	_, e := app.ImportKnownHosts(auth.WithPrincipal(context.Background(), auth.Principal{ID: "mcp:test", Scopes: []string{"hosts:read"}, Hosts: []string{"*"}}), line)
	if !errors.Is(e, auth.ErrDenied) {
		t.Fatalf("MCP principal could import trust: %v", e)
	}
	raw, e := app.ImportKnownHosts(ctx, line+"\n@revoked "+line)
	if e != nil {
		t.Fatal(e)
	}
	result := raw.(KnownHostsImport)
	if len(result.Matches) != 0 {
		t.Fatal("revoked key trusted")
	}
	saved, _ := app.hostRaw(host.ID)
	if saved.Fingerprint != "" {
		t.Fatal("revoked key persisted")
	}
	_, e = app.ImportKnownHosts(ctx, "not-a-known-host-line")
	if e == nil {
		t.Fatal("malformed known_hosts accepted")
	}
}
