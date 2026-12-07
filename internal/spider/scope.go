package spider

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// ErrOutOfScope is returned for URLs outside the configured scope.
var ErrOutOfScope = errors.New("out of scope")

// ErrBlockedDestination is returned when a connection targets a forbidden
// network address.
var ErrBlockedDestination = errors.New("destination address blocked by network policy")

// Scope decides which URLs may be requested. Host checks happen when links
// are extracted; IP checks happen at connect time (see NetGuard), so DNS
// rebinding cannot bypass them.
//
// Host rules:
//   - the target host is allowed on its own port and on 80/443
//   - "example.com" allows that host on any port
//   - "example.com:8443" allows that host on that port only
//   - "*.example.com" allows example.com and all its subdomains, any port
type Scope struct {
	hosts    map[string]map[string]bool // host -> allowed ports ("*" = any)
	suffixes []string                   // ".example.com" for *.example.com
	include  []*regexp.Regexp
	exclude  []*regexp.Regexp
}

func (s *Scope) allow(host, port string) {
	if s.hosts[host] == nil {
		s.hosts[host] = map[string]bool{}
	}
	s.hosts[host][port] = true
}

// NewScope builds a scope from the target and explicit allowed hosts.
func NewScope(target *url.URL, allowed []string, include, exclude []string) (*Scope, error) {
	s := &Scope{hosts: map[string]map[string]bool{}}
	th := strings.ToLower(target.Hostname())
	s.allow(th, effectivePort(target))
	s.allow(th, "80")
	s.allow(th, "443")
	for _, h := range allowed {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		if strings.Contains(h, "://") {
			if u, err := url.Parse(h); err == nil {
				h = u.Host
			}
		}
		if strings.HasPrefix(h, "*.") {
			base := strings.TrimSuffix(strings.TrimPrefix(h, "*."), ".")
			if !strings.Contains(base, ".") || strings.ContainsAny(base, "*/: ") {
				return nil, fmt.Errorf("wildcard %q is too broad or invalid", h)
			}
			s.suffixes = append(s.suffixes, "."+base)
			s.allow(base, "*")
			continue
		}
		host, port := h, "*"
		if hh, pp, err := net.SplitHostPort(h); err == nil {
			host, port = hh, pp
		}
		host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
		if host == "" || strings.ContainsAny(host, "*/ ") {
			return nil, fmt.Errorf("invalid allowed host %q", h)
		}
		s.allow(host, port)
	}
	for _, p := range include {
		s.include = append(s.include, regexp.MustCompile(p))
	}
	for _, p := range exclude {
		s.exclude = append(s.exclude, regexp.MustCompile(p))
	}
	return s, nil
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch u.Scheme {
	case "https", "wss":
		return "443"
	default:
		return "80"
	}
}

// Allowed reports whether the URL's host and port are in scope.
func (s *Scope) Allowed(u *url.URL) bool {
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	port := effectivePort(u)
	if ports, ok := s.hosts[host]; ok && (ports["*"] || ports[port]) {
		return true
	}
	for _, suf := range s.suffixes {
		if strings.HasSuffix(host, suf) {
			return true
		}
	}
	return false
}

// Check validates scheme, host and port of u.
func (s *Scope) Check(u *url.URL) error {
	switch u.Scheme {
	case "http", "https", "ws", "wss":
	default:
		return fmt.Errorf("%w: scheme %q", ErrOutOfScope, u.Scheme)
	}
	if !s.Allowed(u) {
		return fmt.Errorf("%w: %q", ErrOutOfScope, u.Host)
	}
	return nil
}

// Crawlable applies include/exclude patterns. Patterns restrict which
// in-scope URLs are fetched; they never widen the scope.
func (s *Scope) Crawlable(raw string) bool {
	for _, re := range s.exclude {
		if re.MatchString(raw) {
			return false
		}
	}
	if len(s.include) == 0 {
		return true
	}
	for _, re := range s.include {
		if re.MatchString(raw) {
			return true
		}
	}
	return false
}

// NetGuard enforces destination IP policy for outbound connections.
type NetGuard struct {
	AllowPrivate bool
}

var (
	// Always blocked: link-local (incl. 169.254.169.254 cloud metadata),
	// unspecified, multicast, broadcast and known metadata addresses.
	alwaysBlocked = mustPrefixes(
		"0.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
		"100.100.100.200/32", // Alibaba Cloud metadata
		"::/128", "fe80::/10", "ff00::/8", "fd00:ec2::254/128",
	)
	// Blocked unless private networks are explicitly allowed.
	privateBlocked = mustPrefixes(
		"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
		"198.18.0.0/15", "::1/128", "fc00::/7",
	)
)

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// CheckIP returns an error if ip may not be contacted.
func (g NetGuard) CheckIP(ip netip.Addr) error {
	ip = ip.Unmap()
	for _, p := range alwaysBlocked {
		if p.Contains(ip) {
			return fmt.Errorf("%w: %s is a reserved/metadata address", ErrBlockedDestination, ip)
		}
	}
	if !g.AllowPrivate {
		for _, p := range privateBlocked {
			if p.Contains(ip) {
				return fmt.Errorf("%w: %s is a private/loopback address (private network scanning must be allowed on the server and enabled for the scan)", ErrBlockedDestination, ip)
			}
		}
	}
	return nil
}

// CheckHostLiteral rejects URLs whose host is an IP literal that is blocked
// or is a well-known local name, before any connection is attempted.
func (g NetGuard) CheckHostLiteral(host string) error {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if ip, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
		return g.CheckIP(ip)
	}
	if h == "metadata.google.internal" || h == "metadata" {
		return fmt.Errorf("%w: %s is a cloud metadata host", ErrBlockedDestination, h)
	}
	if !g.AllowPrivate && (h == "localhost" || strings.HasSuffix(h, ".localhost")) {
		return fmt.Errorf("%w: %s resolves to loopback", ErrBlockedDestination, h)
	}
	return nil
}

// Control is a net.Dialer Control hook: it runs after DNS resolution for
// every connection attempt (including those made after redirects), so the
// IP that is actually contacted is the one validated.
func (g NetGuard) Control(network, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("%w: unparseable address %q", ErrBlockedDestination, host)
	}
	return g.CheckIP(ip)
}

// IsPrivateTarget reports whether host is a private/loopback destination:
// an IP literal or localhost name in a private range, or a hostname whose
// DNS records include such an address. Reserved/metadata addresses are not
// "private" here; they stay blocked regardless.
func IsPrivateTarget(ctx context.Context, host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSuffix(host, "."), "[]"))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(h); err == nil {
		addrs = []netip.Addr{ip}
	} else {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		addrs, _ = net.DefaultResolver.LookupNetIP(ctx, "ip", h)
	}
	for _, a := range addrs {
		if (NetGuard{}).CheckIP(a) != nil && (NetGuard{AllowPrivate: true}).CheckIP(a) == nil {
			return true
		}
	}
	return false
}
