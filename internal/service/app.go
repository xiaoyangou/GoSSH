package service

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"cloudssh/internal/auth"
	"cloudssh/internal/config"
	"cloudssh/internal/sshcore"
	"cloudssh/internal/store"
	"cloudssh/internal/transfer"
	"cloudssh/internal/vault"
	"golang.org/x/sys/unix"
)

var Version = "1.0.5"
var Commit = "development"

type App struct {
	requestSlots   chan struct{}
	requestQueue   chan struct{}
	longWaiters    chan struct{}
	websocketSlots chan struct{}
	Config         config.Config
	DB             *store.Store
	Vault          *vault.Vault
	Auth           *auth.Manager
	SSH            *sshcore.Manager
	Transfers      *transfer.Manager
	lock           *os.File
	mu             sync.Mutex
	fsLocks        [64]sync.Mutex
	ctx            context.Context
	cancel         context.CancelFunc
	wg             sync.WaitGroup
	handler        http.Handler
}

func New(c config.Config) (a *App, err error) {
	if err = c.Validate(); err != nil {
		return nil, err
	}
	if err = os.MkdirAll(c.DataDir, 0700); err != nil {
		return nil, err
	}
	if err = os.Chmod(c.DataDir, 0700); err != nil {
		return nil, err
	}
	l, err := os.OpenFile(filepath.Join(c.DataDir, "service.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(l.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		l.Close()
		return nil, errors.New("another GoSSH process holds the data directory lock")
	}
	a = &App{Config: c, lock: l, requestSlots: make(chan struct{}, 8), requestQueue: make(chan struct{}, 64), longWaiters: make(chan struct{}, 4), websocketSlots: make(chan struct{}, 16)}
	a.ctx, a.cancel = context.WithCancel(context.Background())
	partial := a
	defer func() {
		if err != nil {
			partial.Close()
		}
	}()
	for _, marker := range []string{filepath.Join(c.DataDir, ".restore-in-progress"), c.MasterKey + ".rotation"} {
		if _, e := os.Lstat(marker); e == nil {
			return nil, errors.New("interrupted offline maintenance detected; complete restore or rotate-key -recover before starting")
		} else if !os.IsNotExist(e) {
			return nil, e
		}
	}
	a.DB, err = store.Open(filepath.Join(c.DataDir, "cloudssh.db"))
	if err != nil {
		return nil, err
	}
	a.Vault, err = vault.Load(c.MasterKey, false)
	if err != nil {
		return nil, err
	}
	a.Auth, err = auth.New(auth.Config{PublicURL: c.PublicURL, SessionTTL: c.WebSessionTTL(), AllowInsecureLoopback: c.AllowInsecureLoopback, Hosts: func() []auth.HostChoice {
		hs, _ := a.Hosts()
		out := make([]auth.HostChoice, 0, len(hs))
		for _, h := range hs {
			out = append(out, auth.HostChoice{ID: h.ID, Name: h.Name})
		}
		return out
	}, Audit: func(ev auth.AuditEvent) { a.audit(ev.Actor, ev.Action, "", ev.Result) }}, store.Namespace{S: a.DB, Kind: "auth"})
	if err != nil {
		return nil, err
	}
	a.SSH, err = sshcore.New(sshcore.Config{DataDir: filepath.Join(c.DataDir, "logs"), MaxConnections: c.MaxSessions + 4, MaxSessions: c.MaxSessions, MaxJobs: c.MaxJobs, MaxQueuedJobs: c.MaxQueuedJobs, MaxTunnels: 8, RingBytes: 32 << 10, HistoryBytes: c.TerminalLogBytes, JobHistoryBytes: c.LogBytes, DisableHistory: !c.HistoryEnabled, KeepAlive: time.Duration(c.SSHKeepaliveSeconds) * time.Second, Audit: func(action, host, id, owner, result string) { a.audit(owner, action, host, result) }, AllowForward: a.allowForward}, a.sshHost, a.DB)
	if err != nil {
		return nil, err
	}
	a.Transfers, err = transfer.New(transfer.Config{PublicURL: c.PublicURL, MaxBytes: c.MaxFileBytes, Concurrent: c.MaxTransfers, Bandwidth: c.BandwidthBytes, Retention: time.Duration(c.TransferRetentionHours) * time.Hour, AllowDomains: c.URLAllowDomains, Audit: a.audit, OwnerActive: a.Auth.OwnerActive, OwnerAllowed: a.Auth.OwnerAllowed}, a.SSH.SFTP, a.DB)
	if err != nil {
		return nil, err
	}
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		tick := time.NewTicker(time.Hour)
		defer tick.Stop()
		for {
			select {
			case <-a.ctx.Done():
				return
			case <-tick.C:
				_ = a.DB.PruneAudit(c.AuditDays, 100000)
			}
		}
	}()
	return a, nil
}
func (a *App) Close() error {
	if a == nil {
		return nil
	}
	if a.cancel != nil {
		a.cancel()
	}
	if a.Transfers != nil {
		_ = a.Transfers.Close()
	}
	if a.SSH != nil {
		_ = a.SSH.Close()
	}
	if a.Auth != nil {
		a.Auth.Close()
	}
	a.wg.Wait()
	if a.DB != nil {
		_ = a.DB.Close()
	}
	if a.lock != nil {
		_ = unix.Flock(int(a.lock.Fd()), unix.LOCK_UN)
		return a.lock.Close()
	}
	return nil
}
func (a *App) audit(owner, action, host, result string) {
	if a.Config.AuditEnabled && a.DB != nil {
		_ = a.DB.Audit(owner, action, host, result)
	}
}
func (a *App) allowForward(hostID, kind, address string) bool {
	host, port, e := net.SplitHostPort(address)
	if e != nil {
		return false
	}
	p, e := strconv.Atoi(port)
	if e != nil || p < 0 || p > 65535 {
		return false
	}
	ip := net.ParseIP(host)
	// Listener default is loopback. Public forwards are unavailable unless both
	// config and per-rule flags explicitly opt in; SSH credentials still authorize targets.
	if strings.Contains(kind, "listen") {
		return ip != nil && ip.IsLoopback() || host == "localhost" || a.Config.AllowPublicTunnels
	}
	if ip != nil && (ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()) {
		return false
	}
	lower := strings.ToLower(host)
	if strings.Contains(lower, "metadata") || lower == "169.254.169.254" {
		return false
	}
	// Protect the gateway admin listener from forwarding through this gateway.
	lh, lp, _ := net.SplitHostPort(a.Config.Listen)
	if port == lp && (kind == "remote" || host == lh || ip != nil && ip.IsLoopback() || host == "localhost") {
		return false
	}
	return true
}
func principal(ctx context.Context) (auth.Principal, error) {
	p, ok := auth.PrincipalFromContext(ctx)
	if !ok {
		return p, auth.ErrUnauthenticated
	}
	return p, nil
}
func checked(ctx context.Context, scope, host string) (auth.Principal, error) {
	p, e := principal(ctx)
	if e != nil {
		return p, e
	}
	return p, p.Check(scope, host)
}
func (a *App) checkSession(ctx context.Context, id string) (auth.Principal, sshcore.ShellInfo, error) {
	p, e := principal(ctx)
	if e != nil {
		return p, sshcore.ShellInfo{}, e
	}
	s, e := a.SSH.Shell(id)
	if e != nil {
		return p, s, e
	}
	return p, s, a.sessionAllowed(p, s)
}

func (a *App) sessionAllowed(p auth.Principal, s sshcore.ShellInfo) error {
	if err := p.Check("shell", s.HostID); err != nil {
		return err
	}
	if !p.Admin {
		var access sessionAccess
		if err := a.DB.Get("session_access", s.ID, &access); err != nil || access.Creator != p.ID && !contains(access.SharedWith, p.ClientID) {
			return auth.ErrDenied
		}
	}
	return nil
}

type sessionAccess struct {
	Creator    string   `json:"creator"`
	SharedWith []string `json:"shared_with"`
}

func (a *App) checkJob(ctx context.Context, id string) (auth.Principal, sshcore.JobInfo, error) {
	p, e := principal(ctx)
	if e != nil {
		return p, sshcore.JobInfo{}, e
	}
	j, e := a.SSH.Job(id)
	if e != nil {
		return p, j, e
	}
	return p, j, jobAllowed(p, j)
}

func jobAllowed(p auth.Principal, j sshcore.JobInfo) error {
	if err := p.Check("jobs", j.HostID); err != nil {
		return err
	}
	if !p.Admin && j.Owner != p.ID {
		return auth.ErrDenied
	}
	return nil
}

func contains(a []string, s string) bool {
	for _, v := range a {
		if v == s {
			return true
		}
	}
	return false
}
func marshal(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
func (a *App) transportGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		isWebSocket := strings.HasSuffix(r.URL.Path, "/ws")
		isData := strings.HasPrefix(r.URL.Path, "/data/")
		if !isData && !isWebSocket {
			// Bound slow control-plane request bodies independently of operation
			// duration. The binary data plane implements its own streaming limits.
			controller := http.NewResponseController(w)
			_ = controller.SetReadDeadline(time.Now().Add(30 * time.Second))
			defer controller.SetReadDeadline(time.Time{})
		}
		if (strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/oauth/") || r.URL.Path == "/mcp") && !isWebSocket {
		admission:
			select {
			case a.requestSlots <- struct{}{}:
				defer func() { <-a.requestSlots }()
			default:
				// Absorb short MCP bursts, without admitting unbounded bodies.
				if r.URL.Path == "/mcp" {
					select {
					case a.requestQueue <- struct{}{}:
						timer := time.NewTimer(2 * time.Second)
						select {
						case a.requestSlots <- struct{}{}:
							timer.Stop()
							<-a.requestQueue
							defer func() { <-a.requestSlots }()
							break admission
						case <-r.Context().Done():
							timer.Stop()
							<-a.requestQueue
							return
						case <-timer.C:
							<-a.requestQueue
						}
					default:
					}
				}
				w.Header().Set("Retry-After", "1")
				http.Error(w, "request concurrency budget exhausted", 429)
				return
			}
		}
		origin, _ := url.Parse(a.Config.PublicURL)
		if !strings.EqualFold(r.Host, origin.Host) {
			http.Error(w, "invalid Host header", 400)
			return
		}
		remote, _, _ := net.SplitHostPort(r.RemoteAddr)
		trusted := false
		for _, raw := range a.Config.TrustedProxies {
			if raw == remote {
				trusted = true
				break
			}
			_, n, e := net.ParseCIDR(raw)
			if e == nil && n.Contains(net.ParseIP(remote)) {
				trusted = true
				break
			}
		}
		if r.TLS == nil && origin.Scheme == "https" {
			if !trusted || r.Header.Get("X-Forwarded-Proto") != "https" {
				http.Error(w, "HTTPS required through explicitly trusted proxy", 400)
				return
			}
		}
		// Forwarding headers are never used for identity, host, origin or client IP.
		if r.TLS != nil {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'; worker-src 'self' blob:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/oauth/") || strings.HasPrefix(r.URL.Path, "/mcp") {
			w.Header().Set("Cache-Control", "no-store")
		}
		if !strings.HasPrefix(r.URL.Path, "/data/") {
			r.Body = http.MaxBytesReader(w, r.Body, 3<<20)
		}
		next.ServeHTTP(w, r)
	})
}
