package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
)

type Manager struct {
	cfg      Config
	store    Store
	mu       sync.Mutex
	hashSlot chan struct{}
	rateMu   sync.Mutex
	rates    map[string]rateBucket
	origin   string
	resource string
	secure   bool
	cookie   string
	stop     chan struct{}
	stopOnce sync.Once
}

type rateBucket struct {
	Start time.Time
	Count int
}

type passwordRecord struct {
	Salt   string `json:"salt"`
	Hash   string `json:"hash"`
	Memory uint32 `json:"memory_kib"`
	Time   uint32 `json:"time"`
	// Parallelism is fixed at one to bound peak authentication memory.
	Version int `json:"version"`
}

type webSession struct {
	CSRF    string `json:"csrf"`
	Expires int64  `json:"expires"`
}

func New(cfg Config, store Store) (*Manager, error) {
	if store == nil {
		return nil, errors.New("auth: durable store is required")
	}
	u, err := url.Parse(cfg.PublicURL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("auth: PublicURL must be an absolute origin without path/query/userinfo")
	}
	secure := u.Scheme == "https"
	if !secure && !(cfg.AllowInsecureLoopback && u.Scheme == "http" && isLoopbackName(u.Hostname())) {
		return nil, errors.New("auth: HTTPS is required (explicit loopback development exception only)")
	}
	if cfg.SessionTTL == 0 {
		cfg.SessionTTL = 12 * time.Hour
	}
	if cfg.AccessTTL == 0 {
		cfg.AccessTTL = 15 * time.Minute
	}
	if cfg.RefreshTTL == 0 {
		cfg.RefreshTTL = 30 * 24 * time.Hour
	}
	if cfg.SessionTTL <= 0 || cfg.AccessTTL <= 0 || cfg.RefreshTTL <= 0 || cfg.AccessTTL > time.Hour || cfg.SessionTTL > 90*24*time.Hour || (!secure && cfg.SessionTTL > 12*time.Hour) || cfg.RefreshTTL > 90*24*time.Hour {
		return nil, errors.New("auth: invalid authentication lifetimes")
	}
	if cfg.ArgonMemoryKiB == 0 {
		cfg.ArgonMemoryKiB = 12288
	}
	if cfg.ArgonTime == 0 {
		cfg.ArgonTime = 3
	}
	if cfg.ArgonMemoryKiB < 8192 || cfg.ArgonMemoryKiB > 262144 || cfg.ArgonTime < 2 || cfg.ArgonTime > 10 {
		return nil, errors.New("auth: Argon2id memory must be 8192..262144 KiB and iterations 2..10")
	}
	if cfg.SetupToken != "" && len(cfg.SetupToken) < 32 {
		return nil, errors.New("auth: setup token must contain at least 32 characters of securely generated entropy")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Hosts == nil {
		cfg.Hosts = func() []HostChoice { return nil }
	}
	origin := u.Scheme + "://" + u.Host
	cookie := "__Host-cloudssh"
	if !secure {
		cookie = "cloudssh_dev"
	}
	m := &Manager{cfg: cfg, store: store, hashSlot: make(chan struct{}, 1), rates: make(map[string]rateBucket), origin: origin, resource: origin + "/mcp", secure: secure, cookie: cookie, stop: make(chan struct{})}
	if _, err := store.Get("admin"); err != nil {
		return nil, fmt.Errorf("auth: read administrator: %w", err)
	}
	go m.janitor()
	return m, nil
}

func (m *Manager) Close() { m.stopOnce.Do(func() { close(m.stop) }) }

func (m *Manager) Origin() string   { return m.origin }
func (m *Manager) Resource() string { return m.resource }

func isLoopbackName(s string) bool {
	if strings.EqualFold(s, "localhost") {
		return true
	}
	ip := net.ParseIP(s)
	return ip != nil && ip.IsLoopback()
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func digest(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func constantEqual(a, b string) bool {
	aHash, bHash := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(aHash[:], bHash[:]) == 1
}

func (m *Manager) put(key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return m.store.Put(key, b)
}

func (m *Manager) get(key string, out any) (bool, error) {
	b, err := m.store.Get(key)
	if err != nil || len(b) == 0 {
		return false, err
	}
	if err := json.Unmarshal(b, out); err != nil {
		return false, fmt.Errorf("invalid auth record: %w", err)
	}
	return true, nil
}

func (m *Manager) Initialized() (bool, error) {
	b, err := m.store.Get("admin")
	return len(b) > 0, err
}

func validatePassword(password string) error {
	if len(password) < 12 || len(password) > 1024 {
		return errors.New("password must be 12..1024 bytes")
	}
	return nil
}

func (m *Manager) hashPassword(password string) (passwordRecord, error) {
	if err := validatePassword(password); err != nil {
		return passwordRecord{}, err
	}
	select {
	case m.hashSlot <- struct{}{}:
		defer func() { <-m.hashSlot }()
	default:
		return passwordRecord{}, errors.New("authentication_busy")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return passwordRecord{}, err
	}
	h := argon2.IDKey([]byte(password), salt, m.cfg.ArgonTime, m.cfg.ArgonMemoryKiB, 1, 32)
	return passwordRecord{Salt: base64.RawStdEncoding.EncodeToString(salt), Hash: base64.RawStdEncoding.EncodeToString(h), Memory: m.cfg.ArgonMemoryKiB, Time: m.cfg.ArgonTime, Version: 1}, nil
}

// Initialize may only be called by the installation/administration CLI or the
// guarded setup route. There are no fixed credentials or first-request wins.
func (m *Manager) Initialize(password string) error {
	p, err := m.hashPassword(password)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ok, err := m.Initialized()
	if err != nil {
		return err
	}
	if ok {
		return ErrInitialized
	}
	return m.put("admin", p)
}

// ResetPassword is for an explicitly invoked local administrator CLI. It
// revokes every web session and OAuth token before replacing the password.
func (m *Manager) ResetPassword(password string) error {
	p, err := m.hashPassword(password)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, prefix := range []string{"web/", "code/", "access/", "refresh/", "family/"} {
		rows, err := m.store.List(prefix)
		if err != nil {
			return err
		}
		for key := range rows {
			if err := m.store.Delete(key); err != nil {
				return err
			}
		}
	}
	return m.put("admin", p)
}

func (m *Manager) verifyPassword(password string) (bool, error) {
	if len(password) > 1024 {
		return false, nil
	}
	select {
	case m.hashSlot <- struct{}{}:
		defer func() { <-m.hashSlot }()
	default:
		return false, errors.New("authentication_busy")
	}
	var p passwordRecord
	ok, err := m.get("admin", &p)
	if err != nil || !ok {
		return false, err
	}
	if p.Version != 1 || p.Memory < 8192 || p.Memory > 262144 || p.Time < 2 || p.Time > 10 {
		return false, errors.New("invalid password hash parameters")
	}
	salt, err := base64.RawStdEncoding.DecodeString(p.Salt)
	if err != nil || len(salt) != 16 {
		return false, errors.New("invalid password salt")
	}
	want, err := base64.RawStdEncoding.DecodeString(p.Hash)
	if err != nil || len(want) != 32 {
		return false, errors.New("invalid password hash")
	}
	got := argon2.IDKey([]byte(password), salt, p.Time, p.Memory, 1, 32)
	return subtle.ConstantTimeCompare(want, got) == 1, nil
}

// rate is bounded independently of attacker-controlled source addresses. It
// intentionally trusts only RemoteAddr, never X-Forwarded-For.
func (m *Manager) rate(r *http.Request, category string, max int) bool {
	ip := remoteIP(r)
	key := category + ":" + ip
	now := m.cfg.Now()
	m.rateMu.Lock()
	defer m.rateMu.Unlock()
	if len(m.rates) >= 1024 {
		for k, v := range m.rates {
			if now.Sub(v.Start) > time.Minute {
				delete(m.rates, k)
			}
		}
	}
	b, exists := m.rates[key]
	if !exists && len(m.rates) >= 1024 {
		return false
	}
	if b.Start.IsZero() || now.Sub(b.Start) >= time.Minute {
		b = rateBucket{Start: now}
	}
	b.Count++
	m.rates[key] = b
	return b.Count <= max
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (m *Manager) audit(r *http.Request, action, actor, client, result string) {
	if m.cfg.Audit != nil {
		e := AuditEvent{Action: action, Actor: actor, ClientID: client, Result: result}
		if r != nil {
			e.RemoteIP = remoteIP(r)
		}
		m.cfg.Audit(e)
	}
}

func (m *Manager) sameOrigin(r *http.Request, required bool) bool {
	if o := r.Header.Get("Origin"); o != "" {
		return constantEqual(o, m.origin)
	}
	if ref := r.Header.Get("Referer"); ref != "" {
		u, err := url.Parse(ref)
		return err == nil && u.User == nil && u.Scheme+"://"+u.Host == m.origin
	}
	return !required
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func apiError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]any{"error": code, "code": code})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	d := json.NewDecoder(r.Body)
	if err := d.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return errors.New("request must contain one JSON object")
	}
	return nil
}

func (m *Manager) janitor() {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			_ = m.Cleanup()
		case <-m.stop:
			return
		}
	}
}

func (m *Manager) Cleanup() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.cfg.Now().Unix()
	for _, prefix := range []string{"web/", "code/", "access/", "refresh/", "family/"} {
		rows, err := m.store.List(prefix)
		if err != nil {
			return err
		}
		for key, data := range rows {
			var record struct {
				Expires int64 `json:"expires"`
			}
			if err := json.Unmarshal(data, &record); err != nil {
				return err
			}
			if record.Expires <= now {
				if err := m.store.Delete(key); err != nil {
					return err
				}
			}
		}
	}
	clients, err := m.store.List("client/")
	if err != nil {
		return err
	}
	for key, data := range clients {
		var c storedClient
		if err := json.Unmarshal(data, &c); err != nil {
			return err
		}
		if c.Dynamic && !c.Approved && c.CreatedAt < now-7*24*3600 {
			if err := m.store.Delete(key); err != nil {
				return err
			}
		}
	}
	return nil
}

func sortedClients(rows map[string][]byte) ([]Client, error) {
	clients := make([]Client, 0, len(rows))
	for _, data := range rows {
		var c storedClient
		if err := json.Unmarshal(data, &c); err != nil {
			return nil, err
		}
		clients = append(clients, c.Client)
	}
	sort.Slice(clients, func(i, j int) bool { return clients[i].CreatedAt > clients[j].CreatedAt })
	return clients, nil
}
