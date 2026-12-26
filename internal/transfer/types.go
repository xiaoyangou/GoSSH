// Package transfer implements independent, bounded-memory HTTPS/SFTP data channels.
package transfer

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/pkg/sftp"
)

type Remote func(context.Context, string) (*sftp.Client, func(), error)
type Persistence interface {
	Put(string, string, any) error
	List(string) ([]json.RawMessage, error)
	Delete(string, string) error
}
type Config struct {
	PublicURL    string
	MaxBytes     int64
	Concurrent   int
	Bandwidth    int64
	Retention    time.Duration
	AllowDomains []string
	Audit        func(owner, action, host, result string)
	OwnerActive  func(owner string) bool
	OwnerAllowed func(owner, scope, host string) bool
}
type Ticket struct {
	ID             string    `json:"id"`
	Owner          string    `json:"owner"`
	Operation      string    `json:"operation"`
	HostID         string    `json:"host_id"`
	Path           string    `json:"path"`
	SourceHost     string    `json:"source_host,omitempty"`
	SourcePath     string    `json:"source_path,omitempty"`
	Size           int64     `json:"size"`
	Offset         int64     `json:"offset"`
	SHA256         string    `json:"sha256,omitempty"`
	ReceivedSHA256 string    `json:"received_sha256,omitempty"`
	TargetSHA256   string    `json:"target_sha256,omitempty"`
	SourceVersion  string    `json:"source_version,omitempty"`
	State          string    `json:"state"`
	Error          string    `json:"error,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
	ExpiresAt      time.Time `json:"expires_at"`
	BytesPerSecond int64     `json:"bytes_per_second"`
	Remaining      int64     `json:"remaining_bytes"`
	SpaceChecked   bool      `json:"space_checked"`
	Mode           uint32    `json:"mode,omitempty"`
	SecretHash     string    `json:"-"`
	TempPath       string    `json:"-"`
	URL            string    `json:"url,omitempty"` // only issuance replies; never persisted
	Method         string    `json:"method,omitempty"`
	TicketID       string    `json:"ticket_id,omitempty"`
}
type diskTicket struct {
	Ticket
	Hash string `json:"secret_hash"`
	Temp string `json:"temp_path"`
}
type active struct {
	cancel context.CancelFunc
	done   chan struct{}
}
type Manager struct {
	cfg     Config
	remote  Remote
	store   Persistence
	mu      sync.Mutex
	tickets map[string]*Ticket
	running map[string]active
	slots   chan struct{}
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	closed  bool
}
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string           { return e.Code + ": " + e.Message }
func problem(code, message string) error { return &Error{code, message} }
func randomID(n int) string {
	b := make([]byte, n)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return hex.EncodeToString(b)
}
func New(cfg Config, remote Remote, store Persistence) (*Manager, error) {
	if cfg.Concurrent < 1 {
		cfg.Concurrent = 1
	}
	if cfg.MaxBytes < 1 {
		cfg.MaxBytes = 64 << 30
	}
	if cfg.Retention < time.Hour {
		cfg.Retention = 24 * time.Hour
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{cfg: cfg, remote: remote, store: store, tickets: map[string]*Ticket{}, running: map[string]active{}, slots: make(chan struct{}, cfg.Concurrent), ctx: ctx, cancel: cancel}
	if store != nil {
		rs, e := store.List("transfer")
		if e != nil {
			cancel()
			return nil, e
		}
		for _, b := range rs {
			var d diskTicket
			if e = json.Unmarshal(b, &d); e != nil {
				cancel()
				return nil, fmt.Errorf("transfer metadata: %w", e)
			}
			t := d.Ticket
			t.SecretHash = d.Hash
			t.TempPath = d.Temp
			t.URL = ""
			if t.State == "running" || t.State == "verifying" {
				t.State = "paused"
				t.Error = "gateway restarted; verify source and explicitly resume"
			}
			if t.State == "committing" {
				t.State = "unknown"
				t.Error = "gateway restarted during atomic commit; inspect destination SHA256 before retry; no automatic replay"
			}
			m.tickets[t.ID] = &t
		}
	}
	m.wg.Add(1)
	go m.reaper()
	return m, nil
}
func (m *Manager) saveLocked(t *Ticket) error {
	t.UpdatedAt = time.Now().UTC()
	t.Remaining = t.Size - t.Offset
	if t.Remaining < 0 {
		t.Remaining = 0
	}
	if m.store != nil {
		return m.store.Put("transfer", t.ID, diskTicket{Ticket: *t, Hash: t.SecretHash, Temp: t.TempPath})
	}
	return nil
}
func (m *Manager) Get(id, owner string, admin bool) (Ticket, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tickets[id]
	if !ok {
		return Ticket{}, problem("NOT_FOUND", "transfer not found")
	}
	if !admin && t.Owner != owner {
		return Ticket{}, problem("FORBIDDEN", "transfer belongs to another principal")
	}
	r := *t
	r.URL = ""
	return r, nil
}
func (m *Manager) List(owner string, admin bool) []Ticket {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Ticket{}
	for _, t := range m.tickets {
		if admin || t.Owner == owner {
			c := *t
			c.URL = ""
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}
func (m *Manager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	m.cancel()
	for _, a := range m.running {
		a.cancel()
	}
	m.mu.Unlock()
	m.wg.Wait()
	return nil
}
func (m *Manager) reaper() {
	defer m.wg.Done()
	tick := time.NewTicker(5 * time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case now := <-tick.C:
			m.prune(now)
		}
	}
}
func (m *Manager) prune(now time.Time) {
	m.mu.Lock()
	var old []Ticket
	for id, t := range m.tickets {
		if _, busy := m.running[id]; busy {
			continue
		}
		if (now.Sub(t.UpdatedAt) > m.cfg.Retention || t.State == "removing") && now.After(t.ExpiresAt) {
			old = append(old, *t)
		}
	}
	m.mu.Unlock()
	for _, t := range old {
		ctx, cancel := context.WithTimeout(m.ctx, 10*time.Second)
		e := m.Remove(ctx, t.ID, t.Owner, true)
		cancel()
		if e != nil {
			m.mu.Lock()
			if p := m.tickets[t.ID]; p != nil {
				p.Error = "partial cleanup pending: " + safeError(e)
				_ = m.saveLocked(p)
			}
			m.mu.Unlock()
		}
	}
}
