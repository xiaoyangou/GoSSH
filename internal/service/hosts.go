package service

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"cloudssh/internal/sshcore"
)

type Credential struct {
	Type       string `json:"type"`
	Password   string `json:"password,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
	Passphrase string `json:"passphrase,omitempty"`
}
type Host struct {
	ID            string      `json:"id"`
	Name          string      `json:"name"`
	Address       string      `json:"address"`
	Port          int         `json:"port"`
	User          string      `json:"user"`
	Group         string      `json:"group"`
	Tags          []string    `json:"tags"`
	Notes         string      `json:"notes"`
	Favorite      bool        `json:"favorite"`
	JumpHosts     []string    `json:"jump_hosts"`
	Fingerprint   string      `json:"fingerprint"`
	Auth          *Credential `json:"auth,omitempty"`
	HasCredential bool        `json:"has_credential"`
	AuthType      string      `json:"auth_type"`
	LastUsed      time.Time   `json:"last_used,omitempty"`
	State         string      `json:"state,omitempty"`
	Encrypted     string      `json:"encrypted_credentials,omitempty"`
}

func newID() string {
	b := make([]byte, 16)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return hex.EncodeToString(b)
}
func (a *App) hostRaw(id string) (Host, error) {
	var h Host
	e := a.DB.Get("hosts", id, &h)
	return h, e
}
func (a *App) Hosts() ([]Host, error) {
	rows, e := a.DB.List("hosts")
	if e != nil {
		return nil, e
	}
	out := make([]Host, 0, len(rows))
	for _, b := range rows {
		var h Host
		if e = json.Unmarshal(b, &h); e != nil {
			return nil, e
		}
		h.HasCredential = h.Encrypted != ""
		h.Encrypted = ""
		h.Auth = nil
		h.State = "disconnected"
		out = append(out, h)
	}
	if a.SSH != nil {
		states := a.SSH.Connections()
		for i := range out {
			for _, c := range states {
				if c.HostID == out[i].ID {
					out[i].State = c.State
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Favorite != out[j].Favorite {
			return out[i].Favorite
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// readCredential binds decryption to the requested host. Its caller chooses
// the concrete destination so a web view need only decode one field.
func (a *App) readCredential(id string, h Host, dst any) error {
	if id == "" || h.ID != id {
		return errors.New("host record mismatch")
	}
	if h.Encrypted == "" {
		return nil
	}
	b, err := a.Vault.Open(id, h.Encrypted)
	if err != nil {
		return errors.New("credential decryption failed; check master key")
	}
	defer clear(b)
	if json.Unmarshal(b, dst) != nil {
		return errors.New("invalid credential record")
	}
	return nil
}

func (a *App) sshHost(ctx context.Context, id string) (sshcore.Host, error) {
	h, e := a.hostRaw(id)
	if e != nil {
		return sshcore.Host{}, e
	}
	out := sshcore.Host{ID: h.ID, Name: h.Name, Address: h.Address, Port: h.Port, Username: h.User, Fingerprint: h.Fingerprint, JumpIDs: h.JumpHosts}
	var c Credential
	if e = a.readCredential(id, h, &c); e != nil {
		return out, e
	}
	out.Password = c.Password
	out.PrivateKey = c.PrivateKey
	out.Passphrase = c.Passphrase
	return out, nil
}
func validateHost(h *Host) error {
	h.Name = strings.TrimSpace(h.Name)
	h.Address = strings.TrimSpace(h.Address)
	h.User = strings.TrimSpace(h.User)
	if h.Port == 0 {
		h.Port = 22
	}
	if h.Name == "" || h.Address == "" || h.User == "" || len(h.Name) > 128 || len(h.Address) > 253 || len(h.User) > 128 || h.Port < 1 || h.Port > 65535 {
		return errors.New("name, address, user and valid port are required")
	}
	if strings.ContainsAny(h.Address, " /\\\x00\r\n\t") {
		return errors.New("invalid hostname")
	}
	if strings.Contains(h.Address, ":") && net.ParseIP(h.Address) == nil {
		return errors.New("IPv6 must be a literal address without brackets")
	}
	if len(h.Group) > 128 {
		return errors.New("group exceeds 128 bytes")
	}
	for _, tag := range h.Tags {
		if len(tag) > 64 {
			return errors.New("tag exceeds 64 bytes")
		}
	}
	if len(h.Notes) > 8192 || len(h.Tags) > 20 || len(h.JumpHosts) > 8 {
		return errors.New("host metadata exceeds limit")
	}
	if h.Auth != nil {
		if len(h.Auth.PrivateKey) > 64<<10 || len(h.Auth.Password) > 4096 || len(h.Auth.Passphrase) > 4096 {
			return errors.New("credential too large")
		}
		switch h.Auth.Type {
		case "", "password", "key", "private_key", "keyboard-interactive":
		default:
			return errors.New("unsupported authentication type")
		}
	}
	return nil
}
func (a *App) SaveHost(h Host, update bool) (Host, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if e := validateHost(&h); e != nil {
		return h, e
	}
	if update {
		old, e := a.hostRaw(h.ID)
		if e != nil {
			return h, e
		}
		h.Encrypted = old.Encrypted
		h.LastUsed = old.LastUsed
		h.AuthType = old.AuthType
		identityChanged := h.Address != old.Address || h.Port != old.Port || h.User != old.User || strings.Join(h.JumpHosts, ",") != strings.Join(old.JumpHosts, ",")
		if identityChanged {
			if a.SSH != nil {
				for _, session := range a.SSH.Shells() {
					if session.HostID == h.ID && session.State == "connected" {
						return h, errors.New("host has active sessions; explicitly disconnect before changing connection identity")
					}
				}
			}
			h.Fingerprint = ""
		} else {
			h.Fingerprint = old.Fingerprint
		}
		if a.SSH != nil && identityChanged {
			_ = a.SSH.Disconnect(h.ID)
		}
	} else {
		if a.DB.Count("hosts") >= a.Config.MaxHosts {
			return h, errors.New("host quota reached")
		}
		h.ID = newID()
		h.Encrypted = ""
		h.Fingerprint = ""
	}
	for _, id := range h.JumpHosts {
		if id == h.ID {
			return h, errors.New("host cannot jump through itself")
		}
		if _, e := a.hostRaw(id); e != nil {
			return h, errors.New("unknown jump host")
		}
	}
	if h.Auth != nil {
		b, e := json.Marshal(h.Auth)
		if e != nil {
			return h, e
		}
		h.Encrypted, e = a.Vault.Seal(h.ID, b)
		for i := range b {
			b[i] = 0
		}
		if e != nil {
			return h, e
		}
		h.AuthType = h.Auth.Type
	}
	h.Auth = nil
	h.State = ""
	if e := a.DB.Put("hosts", h.ID, h); e != nil {
		return h, e
	}
	h.HasCredential = h.Encrypted != ""
	h.Encrypted = ""
	return h, nil
}
func (a *App) TrustHost(ctx context.Context, id, fp string) error {
	if fp == "" {
		return errors.New("fingerprint is required")
	}
	before, e := a.hostRaw(id)
	if e != nil {
		return e
	}
	actual, e := a.SSH.Probe(ctx, id)
	if e != nil {
		return e
	}
	if actual.Fingerprint != fp {
		return errors.New("fingerprint changed since review; trust was not saved")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	h, e := a.hostRaw(id)
	if e != nil {
		return e
	}
	if h.Address != before.Address || h.Port != before.Port || h.User != before.User || strings.Join(h.JumpHosts, ",") != strings.Join(before.JumpHosts, ",") {
		return errors.New("host identity changed while reviewing fingerprint; probe again")
	}
	h.Fingerprint = fp
	return a.DB.Put("hosts", id, h)
}
func (a *App) DeleteHost(id string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	hosts, e := a.Hosts()
	if e != nil {
		return e
	}
	for _, h := range hosts {
		if contains(h.JumpHosts, id) {
			return errors.New("host is referenced by a jump chain")
		}
	}
	for _, s := range a.SSH.Shells() {
		if s.HostID == id && s.State == "connected" {
			return errors.New("explicitly close active sessions before deleting host")
		}
	}
	_ = a.SSH.Disconnect(id)
	return a.DB.Delete("hosts", id)
}
func (a *App) ImportHosts(text, format string) ([]Host, []string, error) {
	if len(text) > 1<<20 {
		return nil, nil, errors.New("import exceeds 1 MiB")
	}
	var input []Host
	warnings := []string{}
	if format == "openssh" || format == "ssh_config" {
		scan := bufio.NewScanner(strings.NewReader(text))
		var current *Host
		for scan.Scan() {
			line := strings.TrimSpace(strings.SplitN(scan.Text(), "#", 2)[0])
			parts := strings.Fields(strings.Replace(line, "=", " ", 1))
			if len(parts) < 2 {
				continue
			}
			key, val := strings.ToLower(parts[0]), strings.Trim(strings.Join(parts[1:], " "), `"`)
			if key == "host" {
				if strings.ContainsAny(val, "*?! ") {
					current = nil
					warnings = append(warnings, "wildcard/multiple Host pattern ignored: "+val)
					continue
				}
				input = append(input, Host{Name: val, Address: val, Port: 22, User: "root"})
				current = &input[len(input)-1]
				continue
			}
			if current == nil {
				continue
			}
			switch key {
			case "hostname":
				current.Address = val
			case "port":
				current.Port, _ = strconv.Atoi(val)
			case "user":
				current.User = val
			case "identityfile", "proxycommand", "proxyjump", "include", "match":
				warnings = append(warnings, fmt.Sprintf("%s for %s must be configured explicitly; local files/commands are not evaluated", key, current.Name))
			}
		}
		if e := scan.Err(); e != nil {
			return nil, warnings, e
		}
	} else {
		if e := json.Unmarshal([]byte(text), &input); e != nil {
			var envelope struct {
				Hosts []Host `json:"hosts"`
			}
			if e = json.Unmarshal([]byte(text), &envelope); e != nil {
				return nil, warnings, e
			}
			input = envelope.Hosts
		}
	}
	if len(input) > a.Config.MaxHosts {
		return nil, warnings, errors.New("too many imported hosts")
	}
	out := []Host{}
	for _, h := range input {
		h.ID = ""
		saved, e := a.SaveHost(h, false)
		if e != nil {
			return out, warnings, e
		}
		out = append(out, saved)
	}
	return out, warnings, nil
}

func (a *App) touchHost(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	h, e := a.hostRaw(id)
	if e == nil {
		h.LastUsed = time.Now().UTC()
		_ = a.DB.Put("hosts", id, h)
	}
}
