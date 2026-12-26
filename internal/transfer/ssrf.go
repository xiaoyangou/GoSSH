package transfer

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

func validateURL(raw string, domains []string) (*url.URL, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || len(raw) > 16384 {
		return nil, problem("SSRF_BLOCKED", "only public HTTPS file URLs without userinfo or fragments are allowed")
	}
	if p := u.Port(); p != "" && p != "443" {
		return nil, problem("SSRF_BLOCKED", "external file URLs must use HTTPS port 443")
	}
	h := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") || strings.Contains(h, "metadata") {
		return nil, problem("SSRF_BLOCKED", "internal hosts are forbidden")
	}
	if ip, e := netip.ParseAddr(h); e == nil && !publicIP(ip) {
		return nil, problem("SSRF_BLOCKED", "non-public addresses forbidden")
	}
	if len(domains) > 0 {
		allowed := false
		for _, d := range domains {
			d = strings.ToLower(strings.TrimSpace(d))
			if h == d || strings.HasPrefix(d, "*.") && strings.HasSuffix(h, d[1:]) {
				allowed = true
			}
		}
		if !allowed {
			return nil, problem("SSRF_BLOCKED", "URL hostname is not in configured allowlist")
		}
	}
	return u, nil
}
func publicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "2001::/32", "2002::/16", "2001:db8::/32", "64:ff9b::/96", "64:ff9b:1::/48"} {
		if netip.MustParsePrefix(s).Contains(ip) {
			return false
		}
	}
	return true
}
func safeHTTPClient(domains []string) *http.Client {
	tr := &http.Transport{Proxy: nil, DisableCompression: true, MaxIdleConns: 1, MaxIdleConnsPerHost: 1, IdleConnTimeout: 15 * time.Second, TLSHandshakeTimeout: 15 * time.Second, ResponseHeaderTimeout: 30 * time.Second, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, e := net.SplitHostPort(address)
		if e != nil {
			return nil, e
		}
		ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if e != nil {
			return nil, e
		}
		if len(ips) == 0 {
			return nil, problem("SSRF_BLOCKED", "hostname has no IP addresses")
		}
		for _, ip := range ips {
			if !publicIP(ip) {
				return nil, problem("SSRF_BLOCKED", "hostname resolves to a non-public address")
			}
		}
		d := net.Dialer{Timeout: 15 * time.Second}
		var last error
		for _, ip := range ips {
			c, e := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if e == nil {
				return c, nil
			}
			last = e
		}
		return nil, last
	}}
	return &http.Client{Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 3 {
			return problem("SSRF_BLOCKED", "redirect limit exceeded")
		}
		_, e := validateURL(req.URL.String(), domains)
		return e
	}}
}
func httpRequest(ctx context.Context, u string) (*http.Request, error) {
	r, e := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if e == nil {
		r.Header.Set("User-Agent", "GoSSH/1.0")
		r.Header.Set("Accept-Encoding", "identity")
	}
	return r, e
}
