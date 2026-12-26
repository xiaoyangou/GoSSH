package service

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"cloudssh/internal/auth"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

type KnownHostsMatch struct {
	HostID      string `json:"host_id"`
	Name        string `json:"name"`
	Address     string `json:"address"`
	Fingerprint string `json:"fingerprint"`
	Changed     bool   `json:"changed"`
}
type KnownHostsImport struct {
	Matches  []KnownHostsMatch `json:"matches"`
	Warnings []string          `json:"warnings"`
	Entries  int               `json:"entries"`
	Probed   int               `json:"probed"`
	Skipped  int               `json:"skipped"`
}

// ImportKnownHosts is a Web administrator's explicit trust action. Imported
// public keys are matched against a fresh unauthenticated SSH key-exchange probe.
// The imported text never supplies shell commands, credentials or new hosts.
func (a *App) ImportKnownHosts(ctx context.Context, text string) (any, error) {
	p, e := principal(ctx)
	if e != nil {
		return nil, e
	}
	if !p.Admin {
		return nil, auth.ErrDenied
	}
	if len(text) == 0 || len(text) > 1<<20 {
		return nil, errors.New("known_hosts import must contain between one byte and 1 MiB")
	}
	result := KnownHostsImport{Matches: []KnownHostsMatch{}, Warnings: []string{}}
	var clean strings.Builder
	scan := bufio.NewScanner(strings.NewReader(text))
	scan.Buffer(make([]byte, 4096), 64<<10)
	lineNo := 0
	for scan.Scan() {
		lineNo++
		line := strings.TrimSpace(scan.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		marker, _, _, _, _, err := ssh.ParseKnownHosts([]byte(line))
		if err != nil {
			result.Warnings = append(result.Warnings, fmt.Sprintf("line %d: invalid known_hosts entry ignored", lineNo))
			continue
		}
		if marker != "" && marker != "revoked" && marker != "cert-authority" {
			result.Warnings = append(result.Warnings, fmt.Sprintf("line %d: unsupported marker ignored", lineNo))
			continue
		}
		if marker == "cert-authority" {
			result.Warnings = append(result.Warnings, fmt.Sprintf("line %d: CA-only records do not create a leaf-key candidate; certificate rotation is not imported as a permanent CA policy", lineNo))
		}
		clean.WriteString(line)
		clean.WriteByte('\n')
		result.Entries++
		if result.Entries > 4096 {
			return result, errors.New("known_hosts import exceeds 4096 entries")
		}
	}
	if e = scan.Err(); e != nil {
		return result, errors.New("known_hosts entry exceeds 64 KiB")
	}
	if result.Entries == 0 {
		return result, errors.New("no valid known_hosts entries")
	}
	file, e := os.CreateTemp(a.Config.DataDir, "known-hosts-import-*.tmp")
	if e != nil {
		return result, e
	}
	name := file.Name()
	defer os.Remove(name)
	if e = file.Chmod(0600); e != nil {
		file.Close()
		return result, e
	}
	if _, e = file.WriteString(clean.String()); e != nil {
		file.Close()
		return result, e
	}
	if e = file.Close(); e != nil {
		return result, e
	}
	check, e := knownhosts.New(name)
	if e != nil {
		return result, errors.New("known_hosts parser rejected imported entries")
	}
	dummy, e := ssh.NewPublicKey(ed25519.PublicKey(make([]byte, ed25519.PublicKeySize)))
	if e != nil {
		return result, e
	}
	hosts, e := a.Hosts()
	if e != nil {
		return result, e
	}
	if len(hosts) > a.Config.MaxHosts {
		return result, errors.New("stored host count exceeds configured import budget")
	}
	// Trust direct/jump hosts before hosts requiring them, without dialing any host
	// absent from the explicitly imported file (hashed names are matched too).
	sort.SliceStable(hosts, func(i, j int) bool { return len(hosts[i].JumpHosts) < len(hosts[j].JumpHosts) })
	for _, h := range hosts {
		if e = ctx.Err(); e != nil {
			return result, e
		}
		address := net.JoinHostPort(h.Address, strconv.Itoa(h.Port))
		remote := &net.TCPAddr{IP: net.IPv4(0, 0, 0, 0), Port: h.Port}
		possible := check(address, remote, dummy)
		var ke *knownhosts.KeyError
		if possible != nil && (!errors.As(possible, &ke) || len(ke.Want) == 0) {
			result.Skipped++
			continue
		}
		result.Probed++
		probeCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		actual, probeErr := a.SSH.Probe(probeCtx, h.ID)
		cancel()
		if probeErr != nil {
			result.Warnings = append(result.Warnings, fmt.Sprintf("%s: host-key probe failed; fingerprint unchanged", h.Name))
			continue
		}
		actualKey, _, _, _, parseErr := ssh.ParseAuthorizedKey([]byte(actual.AuthorizedKey))
		if parseErr != nil {
			result.Warnings = append(result.Warnings, fmt.Sprintf("%s: invalid probed public key; fingerprint unchanged", h.Name))
			continue
		}
		if verifyErr := check(address, remote, actualKey); verifyErr != nil {
			result.Warnings = append(result.Warnings, fmt.Sprintf("%s: observed key is absent, changed or revoked in imported known_hosts; refused", h.Name))
			continue
		}
		a.mu.Lock()
		current, getErr := a.hostRaw(h.ID)
		if getErr != nil || current.Address != h.Address || current.Port != h.Port || current.User != h.User || strings.Join(current.JumpHosts, "\x00") != strings.Join(h.JumpHosts, "\x00") {
			a.mu.Unlock()
			result.Warnings = append(result.Warnings, fmt.Sprintf("%s: connection identity changed during import; refused", h.Name))
			continue
		}
		changed := current.Fingerprint != "" && current.Fingerprint != actual.Fingerprint
		if changed {
			active := false
			for _, session := range a.SSH.Shells() {
				if session.HostID == h.ID && session.State == "connected" {
					active = true
					break
				}
			}
			if active {
				a.mu.Unlock()
				result.Warnings = append(result.Warnings, fmt.Sprintf("%s: close active terminals before replacing an existing fingerprint", h.Name))
				continue
			}
		}
		current.Fingerprint = actual.Fingerprint
		saveErr := a.DB.Put("hosts", h.ID, current)
		a.mu.Unlock()
		if saveErr != nil {
			return result, saveErr
		}
		if changed {
			_ = a.SSH.Disconnect(h.ID)
		}
		result.Matches = append(result.Matches, KnownHostsMatch{HostID: h.ID, Name: h.Name, Address: address, Fingerprint: actual.Fingerprint, Changed: changed})
		a.audit(p.ID, "host.known_hosts_trust", h.ID, "matched")
	}
	if len(result.Matches) == 0 {
		result.Warnings = append(result.Warnings, "No host fingerprint was saved. Only existing host addresses matched by the file are probed.")
	}
	return result, nil
}
