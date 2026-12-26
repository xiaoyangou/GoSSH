// Package sshcore owns SSH connections, persistent terminals and detached jobs.
// It never knows an HTTP request, browser, OAuth token or plaintext database.
package sshcore

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

type Host struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Address     string   `json:"address"`
	Port        int      `json:"port"`
	Username    string   `json:"username"`
	Password    string   `json:"-"`
	PrivateKey  string   `json:"-"`
	Passphrase  string   `json:"-"`
	Fingerprint string   `json:"fingerprint"`
	JumpIDs     []string `json:"jump_ids,omitempty"`
}
type HostProvider func(context.Context, string) (Host, error)
type Persistence interface {
	Put(kind, id string, value any) error
	List(kind string) ([]json.RawMessage, error)
	Delete(kind, id string) error
}
type Config struct {
	DataDir           string
	MaxConnections    int
	MaxSessions       int
	MaxShellRecords   int // Independent admission limit for retained terminal metadata.
	MaxJobs           int
	MaxQueuedJobs     int
	MaxTunnels        int
	RingBytes         int
	HistoryBytes      int64
	JobHistoryBytes   int64
	DisableHistory    bool
	IdleTimeout       time.Duration
	KeepAlive         time.Duration
	ConnectTimeout    time.Duration
	AuthTimeout       time.Duration
	LeaseDuration     time.Duration
	ReconnectAttempts int
	Audit             func(action, hostID, resourceID, owner, result string)
	// AllowForward is called for every remote destination, including SOCKS requests.
	// If nil, forwarding rejects wildcard/public listeners and metadata endpoints.
	AllowForward func(hostID, kind, address string) bool
}
type Error struct {
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Details map[string]any `json:"details,omitempty"`
}

func (e *Error) Error() string           { return e.Code + ": " + e.Message }
func problem(code, message string) error { return &Error{Code: code, Message: message} }
func wrapped(code string, err error) error {
	if err == nil {
		return nil
	}
	return &Error{Code: code, Message: err.Error()}
}

type HostKeyInfo struct {
	HostID        string `json:"host_id"`
	Address       string `json:"address"`
	Algorithm     string `json:"algorithm"`
	Fingerprint   string `json:"fingerprint"`
	AuthorizedKey string `json:"authorized_key"`
}
type ConnectionInfo struct {
	HostID      string    `json:"host_id"`
	State       string    `json:"state"`
	Error       string    `json:"error,omitempty"`
	ConnectedAt time.Time `json:"connected_at,omitempty"`
}
type AuthChallenge struct {
	ID          string    `json:"id"`
	HostID      string    `json:"host_id"`
	Name        string    `json:"name"`
	Instruction string    `json:"instruction"`
	Questions   []string  `json:"questions"`
	Echos       []bool    `json:"echos"`
	ExpiresAt   time.Time `json:"expires_at"`
}
type ShellOptions struct {
	HostID    string `json:"host_id"`
	Owner     string `json:"owner"`
	Name      string `json:"name,omitempty"`
	Cols      int    `json:"cols,omitempty"`
	Rows      int    `json:"rows,omitempty"`
	Tmux      bool   `json:"tmux,omitempty"`
	SessionID string `json:"session_id,omitempty"` // Existing recoverable session only.
}
type ShellInfo struct {
	ID           string    `json:"session_id"`
	HostID       string    `json:"host_id"`
	Name         string    `json:"name"`
	State        string    `json:"state"`
	Tmux         bool      `json:"tmux"`
	TmuxName     string    `json:"tmux_name,omitempty"`
	Cols         int       `json:"cols"`
	Rows         int       `json:"rows"`
	Owner        string    `json:"owner,omitempty"`
	LeaseUntil   time.Time `json:"lease_until,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
	Error        string    `json:"error,omitempty"`
	ExitCode     *int      `json:"exit_code,omitempty"`
	Cursor       int64     `json:"cursor"`
	HistoryStart int64     `json:"history_start"`
	LogError     string    `json:"log_error,omitempty"`
}
type ReadResult struct {
	// Data carries exact UTF-8/ANSI bytes (base64 in JSON); Text is for AI display.
	// Use Data in terminal renderers, preserving decoder state across reads.
	Data        []byte `json:"data,omitempty"`
	Text        string `json:"text"`
	Cursor      int64  `json:"cursor"`
	NextCursor  int64  `json:"next_cursor"`
	UTF8Pending bool   `json:"utf8_pending,omitempty"`
	StartCursor int64  `json:"start_cursor"`
	EndCursor   int64  `json:"end_cursor"`
	Truncated   bool   `json:"truncated"`
	Gap         bool   `json:"gap"`
	State       string `json:"state,omitempty"`
	LogError    string `json:"log_error,omitempty"`
}
type ExecOptions struct {
	HostID         string            `json:"host_id"`
	Owner          string            `json:"owner"`
	Command        string            `json:"command"`
	Cwd            string            `json:"cwd,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	Stdin          string            `json:"stdin,omitempty"`
	Timeout        time.Duration     `json:"-"`
	PreviousJobID  string            `json:"previous_job_id,omitempty"`
	IdempotencyKey string            `json:"idempotency_key,omitempty"`
}
type JobInfo struct {
	// Submission metadata only. Never persist or expose it as a permanent job property.
	PreviousJobID   string    `json:"previous_job_id,omitempty"`
	QueueMS         int64     `json:"queue_ms"`
	ElapsedMS       int64     `json:"elapsed_ms"`
	Deduplicated    bool      `json:"-"`
	ID              string    `json:"job_id"`
	HostID          string    `json:"host_id"`
	Owner           string    `json:"owner"`
	State           string    `json:"state"`
	CreatedAt       time.Time `json:"created_at"`
	StartedAt       time.Time `json:"started_at,omitempty"`
	FinishedAt      time.Time `json:"finished_at,omitempty"`
	DurationMS      int64     `json:"duration_ms"`
	ExitCode        *int      `json:"exit_code,omitempty"`
	Error           string    `json:"error,omitempty"`
	StdoutCursor    int64     `json:"stdout_cursor"`
	StderrCursor    int64     `json:"stderr_cursor"`
	StdoutStart     int64     `json:"stdout_start,omitempty"`
	StderrStart     int64     `json:"stderr_start,omitempty"`
	StdoutLogError  string    `json:"stdout_log_error,omitempty"`
	StderrLogError  string    `json:"stderr_log_error,omitempty"`
	CancelVerified  bool      `json:"cancel_verified"`
	IdempotencyHash string    `json:"idempotency_hash,omitempty"`
	// Command, environment and stdin are deliberately never persisted as audit data.
}
type TunnelOptions struct {
	HostID      string   `json:"host_id"`
	Owner       string   `json:"owner"`
	Kind        string   `json:"kind"` // local, remote, dynamic
	Listen      string   `json:"listen"`
	Target      string   `json:"target,omitempty"`
	AllowPublic bool     `json:"allow_public,omitempty"` // Requires AllowForward approval too.
	SourceCIDRs []string `json:"source_cidrs,omitempty"`
}
type TunnelInfo struct {
	ID          string    `json:"id"`
	HostID      string    `json:"host_id"`
	Owner       string    `json:"owner"`
	Kind        string    `json:"kind"`
	Listen      string    `json:"listen"`
	Target      string    `json:"target,omitempty"`
	State       string    `json:"state"`
	Location    string    `json:"location"`
	CreatedAt   time.Time `json:"created_at"`
	Error       string    `json:"error,omitempty"`
	SourceCIDRs []string  `json:"source_cidrs,omitempty"`
}

func validSize(cols, rows int) (int, int, error) {
	if cols == 0 {
		cols = 100
	}
	if rows == 0 {
		rows = 30
	}
	if cols < 2 || cols > 1000 || rows < 1 || rows > 1000 {
		return 0, 0, problem("INVALID_ARGUMENT", "terminal dimensions out of range")
	}
	return cols, rows, nil
}
func quote(s string) string { return "'" + replaceSingleQuote(s) + "'" }
func (h Host) addr() string {
	p := h.Port
	if p == 0 {
		p = 22
	}
	return joinHostPort(h.Address, fmt.Sprint(p))
}
