// Package auth implements the single-administrator web session and separately
// scoped OAuth authorization server used by GoSSH. It never exposes SSH keys.
package auth

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// Store must durably commit each Put/Delete before returning. Get returns nil,
// nil for a missing key. The owner must not share a namespace with another
// Manager or run multiple service processes against one data directory.
type Store interface {
	Get(key string) ([]byte, error)
	Put(key string, value []byte) error
	// PutBatch applies every record atomically or leaves them all unchanged.
	PutBatch(map[string][]byte) error
	Delete(key string) error
	List(prefix string) (map[string][]byte, error)
}

type HostChoice struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type AuditEvent struct {
	Action   string `json:"action"`
	Actor    string `json:"actor"`
	ClientID string `json:"client_id,omitempty"`
	Result   string `json:"result"`
	RemoteIP string `json:"remote_ip,omitempty"`
}

type Config struct {
	PublicURL             string
	AllowInsecureLoopback bool
	// SetupToken enables optional browser initialization. Leave empty for the
	// default CLI-only initialization. Generate it securely outside this package,
	// keep it in a mode-0600 file, and remove it after initialization.
	SetupToken     string
	SessionTTL     time.Duration
	AccessTTL      time.Duration
	RefreshTTL     time.Duration
	ArgonMemoryKiB uint32
	ArgonTime      uint32
	Hosts          func() []HostChoice
	Audit          func(AuditEvent)
	Now            func() time.Time
}

// KnownScopes is intentionally a capabilities list, not a command blacklist.
// Granting exec or shell gives the SSH account's full remote command authority.
var KnownScopes = []string{"hosts:read", "exec", "shell", "files:read", "files:write", "jobs", "tunnels", "offline_access"}

var (
	ErrDenied          = errors.New("permission_denied")
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrInitialized     = errors.New("administrator_already_initialized")
)

type Principal struct {
	ID       string   `json:"id"`
	ClientID string   `json:"client_id,omitempty"`
	Admin    bool     `json:"admin"`
	Scopes   []string `json:"scopes,omitempty"`
	Hosts    []string `json:"hosts,omitempty"`
	FamilyID string   `json:"-"`
}

// CapabilityOwner binds independently issued file capabilities to the token
// family that created them. Shell/job ownership intentionally remains p.ID so
// an authorized client can resume its independent work after reauthentication.
func CapabilityOwner(p Principal) string {
	if p.Admin {
		return p.ID
	}
	// A missing family fails closed in OwnerAllowed, rather than weakening the
	// capability to a client-wide owner. Real bearer authentication always sets it.
	return p.ID + ":family:" + p.FamilyID
}

func (p Principal) Check(scope, host string) error {
	if p.Admin {
		return nil
	}
	if p.ID == "" || !contains(p.Scopes, scope) {
		return ErrDenied
	}
	if host != "" && !contains(p.Hosts, host) && !contains(p.Hosts, "*") {
		return ErrDenied
	}
	return nil
}

type principalKey struct{}

func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok
}

func CurrentPrincipal(ctx context.Context) (Principal, bool) { return PrincipalFromContext(ctx) }

func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

type Client struct {
	ID                      string   `json:"id"`
	Name                    string   `json:"name"`
	RedirectURIs            []string `json:"redirect_uris"`
	Scopes                  []string `json:"scopes"`
	Hosts                   []string `json:"hosts"`
	Approved                bool     `json:"approved"`
	Revoked                 bool     `json:"revoked"`
	CreatedAt               int64    `json:"created_at"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	Dynamic                 bool     `json:"dynamic"`
	SecretHash              string   `json:"-"`
}

type storedClient struct {
	Client
	SecretDigest string `json:"secret_digest,omitempty"`
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if x == v {
			return true
		}
	}
	return false
}

func intersection(a, b []string) []string {
	out := make([]string, 0, len(a))
	for _, s := range a {
		if contains(b, s) && !contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func effectiveHosts(token, grant []string) []string {
	if contains(grant, "*") {
		return append([]string{}, token...)
	}
	if contains(token, "*") {
		return append([]string{}, grant...)
	}
	return intersection(token, grant)
}

func safeMethod(r *http.Request) bool {
	return r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions
}
