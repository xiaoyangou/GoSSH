// GoSSH is a single-process SSH gateway. Tests use separate loopback fixtures.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"syscall"
	"time"

	"cloudssh/internal/auth"
	"cloudssh/internal/config"
	"cloudssh/internal/service"
	"cloudssh/internal/store"
	"cloudssh/internal/vault"
	"golang.org/x/sys/unix"
)

var version = "1.0.3"
var commit = "development"

func main() {
	unix.Umask(0077)
	service.Version = version
	service.Commit = commit
	if e := run(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, "gossh:", e)
		os.Exit(1)
	}
}
func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: gossh serve|init|check|backup|restore|rotate-key|password-reset|version|schemas")
	}
	cmd := args[0]
	if cmd == "version" {
		fmt.Printf("GoSSH %s (%s)\n", version, commit)
		return nil
	}
	if cmd == "schemas" {
		return json.NewEncoder(os.Stdout).Encode(service.ToolSchemas())
	}
	f := flag.NewFlagSet(cmd, flag.ContinueOnError)
	cfgPath := f.String("config", "/etc/cloudssh/config.json", "configuration path")
	passwordFile := f.String("password-file", "", "read administrator password from private file (never from command line)")
	out := f.String("output", "", "backup archive path")
	archive := f.String("archive", "", "backup archive to restore into an EMPTY data directory")
	listen := f.Bool("listen", false, "check listener can be bound and close it immediately")
	recoverKey := f.Bool("recover", false, "recover interrupted key rotation from protected staged key")
	if e := f.Parse(args[1:]); e != nil {
		return e
	}
	c, e := config.Load(*cfgPath)
	if e != nil {
		return e
	}
	if cmd == "check" {
		if *listen {
			l, e := net.Listen("tcp", c.Listen)
			if e != nil {
				return fmt.Errorf("listen conflict %s: %w", c.Listen, e)
			}
			l.Close()
		}
		fmt.Println("configuration valid")
		return nil
	}
	if cmd == "restore" {
		return restore(c, *archive)
	}
	if cmd == "serve" {
		if os.Geteuid() == 0 {
			return errors.New("refusing to serve as root; use the dedicated cloudssh system user")
		}
		debug.SetMemoryLimit(int64(c.GOMEMLimitMiB) << 20)
		debug.SetGCPercent(100)
		app, e := service.New(c)
		if e != nil {
			return e
		}
		defer app.Close()
		server := &http.Server{Addr: c.Listen, Handler: app.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		done := make(chan error, 1)
		go func() {
			if c.TLSCert != "" {
				done <- server.ListenAndServeTLS(c.TLSCert, c.TLSKey)
			} else {
				done <- server.ListenAndServe()
			}
		}()
		fmt.Fprintln(os.Stderr, "GoSSH", version, "listening on", c.Listen)
		select {
		case e = <-done:
			if e == http.ErrServerClosed {
				return nil
			}
			return e
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			return server.Shutdown(shutdown)
		}
	}
	unlock, e := lockData(c)
	if e != nil {
		return e
	}
	defer unlock()
	if cmd == "init" || cmd == "password-reset" {
		p, e := readPassword(*passwordFile)
		if e != nil {
			return e
		}
		if _, e = vault.Load(c.MasterKey, cmd == "init"); e != nil {
			return e
		}
		db, e := store.Open(filepath.Join(c.DataDir, "cloudssh.db"))
		if e != nil {
			return e
		}
		defer db.Close()
		m, e := auth.New(auth.Config{PublicURL: c.PublicURL, SessionTTL: c.WebSessionTTL(), AllowInsecureLoopback: c.AllowInsecureLoopback}, store.Namespace{S: db, Kind: "auth"})
		if e != nil {
			return e
		}
		defer m.Close()
		if cmd == "init" {
			e = m.Initialize(p)
		} else {
			e = m.ResetPassword(p)
		}
		if e == nil {
			fmt.Println("administrator initialized; no password was written to output")
		}
		return e
	}
	db, e := store.Open(filepath.Join(c.DataDir, "cloudssh.db"))
	if e != nil {
		return e
	}
	defer db.Close()
	switch cmd {
	case "backup":
		if *out == "" {
			return errors.New("-output is required")
		}
		return backup(c, *cfgPath, *out, db)
	case "rotate-key":
		return rotate(c, db, *recoverKey)
	default:
		return errors.New("unknown command: " + cmd)
	}
}
func lockData(c config.Config) (func(), error) {
	if e := noSymlinkDirectory(c.DataDir); e != nil {
		return nil, e
	}
	if e := os.MkdirAll(c.DataDir, 0700); e != nil {
		return nil, e
	}
	f, e := os.OpenFile(filepath.Join(c.DataDir, "service.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if e = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
		f.Close()
		return nil, errors.New("stop GoSSH before offline maintenance")
	}
	return func() { _ = unix.Flock(int(f.Fd()), unix.LOCK_UN); f.Close() }, nil
}
