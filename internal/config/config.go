package config

import (
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Config struct {
	Listen                 string   `json:"listen"`
	PublicURL              string   `json:"public_url"`
	WebSessionHours        int      `json:"web_session_hours,omitempty"`
	DataDir                string   `json:"data_dir"`
	MasterKey              string   `json:"master_key"`
	TLSCert                string   `json:"tls_cert"`
	TLSKey                 string   `json:"tls_key"`
	AllowInsecureLoopback  bool     `json:"allow_insecure_loopback"`
	TrustedProxies         []string `json:"trusted_proxies"`
	MaxSessions            int      `json:"max_sessions"`
	MaxJobs                int      `json:"max_jobs"`
	MaxQueuedJobs          int      `json:"max_queued_jobs"`
	MaxTransfers           int      `json:"max_transfers"`
	MaxHosts               int      `json:"max_hosts"`
	MaxFileBytes           int64    `json:"max_file_bytes"`
	LogBytes               int64    `json:"log_bytes"`
	TerminalLogBytes       int64    `json:"terminal_log_bytes"`
	HistoryEnabled         bool     `json:"history_enabled"`
	AuditEnabled           bool     `json:"audit_enabled"`
	AuditDays              int      `json:"audit_days"`
	BandwidthBytes         int64    `json:"bandwidth_bytes_per_second"`
	TransferRetentionHours int      `json:"transfer_retention_hours"`
	SSHKeepaliveSeconds    int      `json:"ssh_keepalive_seconds"`
	AllowPublicTunnels     bool     `json:"allow_public_tunnels"`
	URLAllowDomains        []string `json:"url_allow_domains"`
	GOMEMLimitMiB          int      `json:"gomemlimit_mib"`
}

func Default() Config {
	return Config{Listen: "127.0.0.1:8443", PublicURL: "https://localhost:8443", DataDir: "/var/lib/cloudssh", MasterKey: "/etc/cloudssh/master.key", MaxSessions: 8, MaxJobs: 4, MaxQueuedJobs: 256, MaxTransfers: 1, MaxHosts: 200, MaxFileBytes: 64 << 30, LogBytes: 4 << 20, TerminalLogBytes: 8 << 20, HistoryEnabled: true, AuditEnabled: true, AuditDays: 30, TransferRetentionHours: 24, SSHKeepaliveSeconds: 30, GOMEMLimitMiB: 24}
}
func Load(path string) (Config, error) {
	c := Default()
	b, e := os.ReadFile(path)
	if e != nil {
		return c, e
	}
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	if e = d.Decode(&c); e != nil {
		return c, e
	}
	return c, c.Validate()
}

// WebSessionTTL applies only to new browser sessions. OAuth lifetimes are independent.
// A zero setting preserves existing config files and chooses the protocol default.
func (c Config) WebSessionTTL() time.Duration {
	if c.WebSessionHours != 0 {
		return time.Duration(c.WebSessionHours) * time.Hour
	}
	if u, err := url.Parse(c.PublicURL); err == nil && u.Scheme == "https" {
		return 90 * 24 * time.Hour
	}
	return 12 * time.Hour
}

func (c Config) Validate() error {
	if c.GOMEMLimitMiB < 12 || c.GOMEMLimitMiB > 1024 {
		return errors.New("gomemlimit_mib must be 12..1024")
	}
	if c.AuditDays < 1 || c.AuditDays > 3650 || c.SSHKeepaliveSeconds < 5 || c.SSHKeepaliveSeconds > 3600 || c.BandwidthBytes < 0 {
		return errors.New("invalid retention/keepalive/bandwidth limits")
	}
	u, e := url.Parse(c.PublicURL)
	if e != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return errors.New("public_url must be an origin without path, query or user info")
	}
	host, _, e := net.SplitHostPort(c.Listen)
	if e != nil {
		return errors.New("listen must be host:port")
	}
	loop := host == "localhost" || net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback()
	if u.Scheme != "https" && !(u.Scheme == "http" && c.AllowInsecureLoopback && loop) {
		return errors.New("HTTPS required (HTTP allowed only for explicit loopback development)")
	}
	if c.WebSessionHours < 0 || c.WebSessionHours > 90*24 || (u.Scheme != "https" && c.WebSessionHours > 12) {
		return errors.New("web_session_hours must be 0 (auto) or 1..2160 (maximum 12 for loopback HTTP)")
	}
	if c.TLSCert == "" && !loop && len(c.TrustedProxies) == 0 {
		return errors.New("non-loopback HTTP listener requires explicit trusted_proxies and TLS reverse proxy")
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return errors.New("tls_cert and tls_key must both be supplied")
	}
	if !filepath.IsAbs(c.DataDir) || !filepath.IsAbs(c.MasterKey) {
		return errors.New("data_dir/master_key must be absolute")
	}
	if c.MaxQueuedJobs < 1 || c.MaxQueuedJobs > 2048 {
		return errors.New("max_queued_jobs must be 1..2048")
	}
	if c.MaxSessions < 1 || c.MaxSessions > 128 || c.MaxJobs < 1 || c.MaxJobs > 64 || c.MaxTransfers < 1 || c.MaxTransfers > 8 || c.MaxHosts < 1 || c.MaxHosts > 10000 {
		return errors.New("resource limits out of range")
	}
	if c.MaxFileBytes < 1 || c.LogBytes < 65536 || c.TerminalLogBytes < 65536 || c.TransferRetentionHours < 1 {
		return errors.New("invalid quota")
	}
	for _, p := range c.TrustedProxies {
		if net.ParseIP(p) == nil {
			if _, _, e = net.ParseCIDR(p); e != nil {
				return errors.New("trusted_proxies requires IP/CIDR values")
			}
		}
	}
	return nil
}
