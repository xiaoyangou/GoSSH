package sshcore

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type tunnel struct {
	mu       sync.Mutex
	info     TunnelInfo
	listener net.Listener
	cancel   context.CancelFunc
	conns    map[net.Conn]struct{}
	slots    chan struct{}
	stopped  bool
}

func (t *tunnel) snapshot() TunnelInfo {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := t.info
	out.SourceCIDRs = append([]string(nil), t.info.SourceCIDRs...)
	return out
}
func (t *tunnel) stop() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.stopped = true
	if t.cancel != nil {
		t.cancel()
	}
	if t.listener != nil {
		_ = t.listener.Close()
	}
	for c := range t.conns {
		_ = c.Close()
	}
	t.info.State = "stopped"
}
func (m *Manager) Tunnels() []TunnelInfo {
	m.mu.Lock()
	tt := make([]*tunnel, 0, len(m.tunnels))
	for _, t := range m.tunnels {
		tt = append(tt, t)
	}
	m.mu.Unlock()
	out := make([]TunnelInfo, 0, len(tt))
	for _, t := range tt {
		out = append(out, t.snapshot())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}
func (m *Manager) OpenTunnel(ctx context.Context, opt TunnelOptions) (TunnelInfo, error) {
	if opt.HostID == "" || opt.Owner == "" {
		return TunnelInfo{}, problem("INVALID_ARGUMENT", "host_id and owner required")
	}
	if opt.Kind != "local" && opt.Kind != "remote" && opt.Kind != "dynamic" {
		return TunnelInfo{}, problem("INVALID_ARGUMENT", "tunnel kind must be local, remote or dynamic")
	}
	if opt.AllowPublic && len(opt.SourceCIDRs) == 0 {
		return TunnelInfo{}, problem("FORBIDDEN", "public forwarding requires a nonempty source IP/CIDR access list")
	}
	acl, canonical, aclErr := parseSourceACL(opt.SourceCIDRs)
	if aclErr != nil {
		return TunnelInfo{}, aclErr
	}
	opt.SourceCIDRs = canonical
	if opt.Listen == "" {
		opt.Listen = "127.0.0.1:0"
	}
	host, port, err := net.SplitHostPort(opt.Listen)
	if err != nil {
		return TunnelInfo{}, problem("INVALID_ARGUMENT", "listen must be host:port")
	}
	p, e := strconv.Atoi(port)
	if e != nil || p < 0 || p > 65535 {
		return TunnelInfo{}, problem("INVALID_ARGUMENT", "invalid listen port")
	}
	ip := net.ParseIP(host)
	loop := host == "localhost" || ip != nil && ip.IsLoopback()
	if !loop && (!opt.AllowPublic || m.cfg.AllowForward == nil) {
		return TunnelInfo{}, problem("FORBIDDEN", "public/wildcard forwarding listener requires explicit administrator policy")
	}
	if m.cfg.AllowForward != nil && !m.cfg.AllowForward(opt.HostID, opt.Kind+"-listen", opt.Listen) {
		return TunnelInfo{}, problem("FORBIDDEN", "forwarding listener rejected by policy")
	}
	if opt.Kind != "dynamic" {
		if !m.allowTarget(opt.HostID, opt.Kind, opt.Target) {
			return TunnelInfo{}, problem("FORBIDDEN", "forward destination rejected by policy")
		}
	}
	c, err := m.client(ctx, opt.HostID)
	if err != nil {
		return TunnelInfo{}, err
	}
	var l net.Listener
	if opt.Kind == "remote" {
		l, err = c.Listen("tcp", opt.Listen)
	} else {
		l, err = net.Listen("tcp", opt.Listen)
	}
	if err != nil {
		return TunnelInfo{}, wrapped("LISTEN_FAILED", err)
	}
	id := randomID()
	location := "gateway"
	if opt.Kind == "remote" {
		location = "SSH target " + opt.HostID
	}
	runctx, cancel := context.WithCancel(m.ctx)
	t := &tunnel{info: TunnelInfo{ID: id, HostID: opt.HostID, Owner: opt.Owner, Kind: opt.Kind, Listen: l.Addr().String(), Target: opt.Target, State: "running", Location: location, CreatedAt: time.Now().UTC(), SourceCIDRs: append([]string(nil), canonical...)}, listener: l, cancel: cancel, conns: make(map[net.Conn]struct{}), slots: make(chan struct{}, 16)}
	m.mu.Lock()
	if m.closed || len(m.tunnels) >= m.cfg.MaxTunnels {
		m.mu.Unlock()
		cancel()
		l.Close()
		return TunnelInfo{}, problem("RESOURCE_LIMIT", "tunnel limit reached")
	}
	m.tunnels[id] = t
	m.wg.Add(1)
	m.mu.Unlock()
	if err = m.save("tunnels", id, t.info); err != nil {
		t.stop()
		m.mu.Lock()
		delete(m.tunnels, id)
		m.mu.Unlock()
		m.wg.Done()
		return TunnelInfo{}, err
	}
	go func() {
		defer m.wg.Done()
		defer t.stop()
		for {
			conn, e := l.Accept()
			if e != nil {
				t.mu.Lock()
				if !t.stopped && runctx.Err() == nil {
					t.info.State = "failed"
					t.info.Error = "forwarding listener closed"
				}
				info := t.info
				t.mu.Unlock()
				_ = m.save("tunnels", id, info)
				return
			}
			if !sourceAllowed(acl, conn.RemoteAddr()) {
				conn.Close()
				continue
			}
			select {
			case t.slots <- struct{}{}:
			default:
				conn.Close()
				continue
			}
			t.mu.Lock()
			if t.stopped {
				t.mu.Unlock()
				conn.Close()
				<-t.slots
				return
			}
			t.conns[conn] = struct{}{}
			t.mu.Unlock()
			go func(in net.Conn) {
				defer func() { in.Close(); t.mu.Lock(); delete(t.conns, in); t.mu.Unlock(); <-t.slots }()
				target := opt.Target
				if opt.Kind == "dynamic" {
					var e error
					target, e = readSOCKS(in)
					if e != nil {
						return
					}
				}
				resolved, resolveErr := m.resolveTarget(runctx, opt.HostID, opt.Kind, target)
				if resolveErr != nil {
					if opt.Kind == "dynamic" {
						_, _ = in.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0})
					}
					return
				}
				var out net.Conn
				var e error
				if opt.Kind == "remote" {
					d := net.Dialer{Timeout: m.cfg.ConnectTimeout}
					out, e = d.DialContext(runctx, "tcp", resolved)
				} else {
					out, e = c.DialContext(runctx, "tcp", resolved)
				}
				if e != nil {
					if opt.Kind == "dynamic" {
						_, _ = in.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
					}
					return
				}
				defer out.Close()
				if opt.Kind == "dynamic" {
					if _, e = in.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); e != nil {
						return
					}
					_ = in.SetDeadline(time.Time{})
				}
				t.mu.Lock()
				t.conns[out] = struct{}{}
				t.mu.Unlock()
				defer func() { t.mu.Lock(); delete(t.conns, out); t.mu.Unlock() }()
				bridge(in, out)
			}(conn)
		}
	}()
	m.audit("tunnel_open", opt.HostID, id, opt.Owner, "running")
	return t.snapshot(), nil
}
func (m *Manager) allowTarget(hostID, kind, address string) bool {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return false
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return false
	}
	lower := strings.ToLower(strings.TrimSuffix(host, "."))
	ip := net.ParseIP(host)
	if lower == "metadata.google.internal" || lower == "metadata.google" || lower == "instance-data" || lower == "metadata.azure.internal" {
		return false
	}
	if ip != nil && (ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.String() == "fd00:ec2::254") {
		return false
	}
	if m.cfg.AllowForward != nil {
		return m.cfg.AllowForward(hostID, kind, address)
	}
	// Reverse forwarding reaches the gateway network, unlike normal SSH local
	// forwarding. Default reverse targets are loopback only, and privileged ports
	// are blocked unless the administrator supplies an explicit policy.
	if kind == "remote" {
		return p >= 1024 && (lower == "localhost" || ip != nil && ip.IsLoopback())
	}
	return true
}

func parseSourceACL(values []string) ([]netip.Prefix, []string, error) {
	if len(values) > 64 {
		return nil, nil, problem("INVALID_ARGUMENT", "at most 64 forwarding source ranges allowed")
	}
	prefixes := make([]netip.Prefix, 0, len(values))
	canonical := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		p, err := netip.ParsePrefix(value)
		if err != nil {
			ip, e := netip.ParseAddr(value)
			if e != nil || ip.Zone() != "" {
				return nil, nil, problem("INVALID_ARGUMENT", "source access entries must be literal IP addresses or CIDRs")
			}
			ip = ip.Unmap()
			p = netip.PrefixFrom(ip, ip.BitLen())
		}
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				return nil, nil, problem("INVALID_ARGUMENT", "ambiguous IPv4-mapped source prefix")
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		p = p.Masked()
		if p.Bits() == 0 {
			return nil, nil, problem("FORBIDDEN", "unrestricted 0/0 source ranges are not allowed")
		}
		prefixes = append(prefixes, p)
		canonical = append(canonical, p.String())
	}
	return prefixes, canonical, nil
}
func sourceAllowed(prefixes []netip.Prefix, remote net.Addr) bool {
	if len(prefixes) == 0 {
		return true
	}
	host, _, err := net.SplitHostPort(remote.String())
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// DNS is resolved and validated once at the gateway and an IP literal is sent
// to SSH. This prevents a hostname rebinding between policy checks and connect.
// Target-private DNS names therefore need an explicit IP address in the rule.
func (m *Manager) resolveTarget(ctx context.Context, hostID, kind, address string) (string, error) {
	if !m.allowTarget(hostID, kind, address) {
		return "", problem("FORBIDDEN", "forward target denied")
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", err
	}
	if net.ParseIP(host) != nil {
		return address, nil
	}
	ctx, cancel := context.WithTimeout(ctx, m.cfg.ConnectTimeout)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return "", problem("CONNECT_FAILED", "forward target DNS resolution failed")
	}
	if len(ips) == 0 || len(ips) > 64 {
		return "", problem("FORBIDDEN", "invalid forward target address set")
	}
	chosen := ""
	for _, ip := range ips {
		candidate := net.JoinHostPort(ip.IP.String(), port)
		if !m.allowTarget(hostID, kind, candidate) {
			return "", problem("FORBIDDEN", "resolved forwarding destination rejected")
		}
		if chosen == "" || ip.IP.To4() != nil {
			chosen = candidate
		}
	}
	return chosen, nil
}
func bridge(a, b net.Conn) {
	done := make(chan struct{}, 1)
	go func() {
		buf := make([]byte, 32<<10)
		_, _ = io.CopyBuffer(a, b, buf)
		if c, ok := a.(interface{ CloseWrite() error }); ok {
			_ = c.CloseWrite()
		}
		done <- struct{}{}
	}()
	buf := make([]byte, 32<<10)
	_, _ = io.CopyBuffer(b, a, buf)
	if c, ok := b.(interface{ CloseWrite() error }); ok {
		_ = c.CloseWrite()
	}
	a.Close()
	b.Close()
	<-done
}
func readSOCKS(c net.Conn) (string, error) {
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	header := make([]byte, 2)
	if _, e := io.ReadFull(c, header); e != nil {
		return "", e
	}
	if header[0] != 5 || header[1] == 0 {
		return "", errors.New("invalid SOCKS version")
	}
	methods := make([]byte, int(header[1]))
	if _, e := io.ReadFull(c, methods); e != nil {
		return "", e
	}
	anonymous := false
	for _, v := range methods {
		if v == 0 {
			anonymous = true
		}
	}
	if !anonymous {
		_, _ = c.Write([]byte{5, 255})
		return "", errors.New("SOCKS authentication method unsupported")
	}
	if _, e := c.Write([]byte{5, 0}); e != nil {
		return "", e
	}
	req := make([]byte, 4)
	if _, e := io.ReadFull(c, req); e != nil {
		return "", e
	}
	if req[0] != 5 || req[1] != 1 || req[2] != 0 {
		return "", errors.New("SOCKS only supports CONNECT")
	}
	var host string
	switch req[3] {
	case 1:
		b := make([]byte, 4)
		if _, e := io.ReadFull(c, b); e != nil {
			return "", e
		}
		host = net.IP(b).String()
	case 4:
		b := make([]byte, 16)
		if _, e := io.ReadFull(c, b); e != nil {
			return "", e
		}
		host = net.IP(b).String()
	case 3:
		b := make([]byte, 1)
		if _, e := io.ReadFull(c, b); e != nil {
			return "", e
		}
		if b[0] == 0 {
			return "", errors.New("empty SOCKS host")
		}
		b = make([]byte, int(b[0]))
		if _, e := io.ReadFull(c, b); e != nil {
			return "", e
		}
		host = string(b)
	default:
		return "", errors.New("unknown SOCKS address type")
	}
	pb := make([]byte, 2)
	if _, e := io.ReadFull(c, pb); e != nil {
		return "", e
	}
	return net.JoinHostPort(host, fmt.Sprint(binary.BigEndian.Uint16(pb))), nil
}
func (m *Manager) StopTunnel(id string) (TunnelInfo, error) {
	m.mu.Lock()
	t := m.tunnels[id]
	m.mu.Unlock()
	if t == nil {
		return TunnelInfo{}, problem("NOT_FOUND", "tunnel not found")
	}
	t.stop()
	info := t.snapshot()
	err := m.save("tunnels", id, info)
	m.audit("tunnel_stop", info.HostID, id, info.Owner, errorCode(err))
	return info, err
}
func (m *Manager) DeleteTunnel(id string) error {
	if _, e := m.StopTunnel(id); e != nil {
		return e
	}
	if m.store != nil {
		if e := m.store.Delete("tunnels", id); e != nil {
			return e
		}
	}
	m.mu.Lock()
	delete(m.tunnels, id)
	m.mu.Unlock()
	return nil
}
