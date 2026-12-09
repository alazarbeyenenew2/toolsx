// Package netmap maps networks: it discovers live hosts with unprivileged TCP
// probes, scans their TCP ports, grabs banners and TLS certificates, and
// stores the results per project.
package netmap

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Limits keep a single scan bounded.
const (
	MaxHosts       = 4096
	MaxProbes      = 2_000_000 // hosts × ports
	MaxConcurrency = 1000
	MaxTimeout     = 10 * time.Second
)

var (
	ErrInvalid    = errors.New("invalid network scan request")
	ErrNotFound   = errors.New("network scan not found")
	ErrNotRunning = errors.New("network scan is not running")
	ErrTooMany    = errors.New("too many network scans running")
)

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Target is one address to scan, with the name it was given as (if any).
type Target struct {
	IP   netip.Addr
	Name string
}

// Resolver looks up hostnames; net.DefaultResolver satisfies it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// splitSpec splits on commas, whitespace and newlines.
func splitSpec(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\r' || r == '\t' })
}

// ParseTargets expands IPs, CIDRs, dash ranges and hostnames into a
// de-duplicated, sorted list of addresses.
func ParseTargets(ctx context.Context, spec string, res Resolver) ([]Target, error) {
	seen := map[netip.Addr]int{}
	var out []Target
	add := func(ip netip.Addr, name string) error {
		ip = ip.Unmap()
		if i, ok := seen[ip]; ok {
			if out[i].Name == "" {
				out[i].Name = name
			}
			return nil
		}
		if len(out) >= MaxHosts {
			return invalid("more than %d hosts; split the scan into smaller ranges", MaxHosts)
		}
		seen[ip] = len(out)
		out = append(out, Target{IP: ip, Name: name})
		return nil
	}
	items := splitSpec(spec)
	if len(items) == 0 {
		return nil, invalid("enter at least one target (IP, CIDR, range or hostname)")
	}
	for _, it := range items {
		switch {
		case strings.Contains(it, "/"):
			p, err := netip.ParsePrefix(it)
			if err != nil {
				return nil, invalid("bad CIDR %q", it)
			}
			p = p.Masked()
			bits := p.Addr().BitLen() - p.Bits()
			if bits > 16 {
				return nil, invalid("%s is too large (max /16 for IPv4, /112 for IPv6)", it)
			}
			n := 1 << bits
			a := p.Addr()
			for i := 0; i < n; i++ {
				// Skip the network and broadcast addresses of IPv4 subnets.
				if a.Is4() && bits >= 2 && (i == 0 || i == n-1) {
					a = a.Next()
					continue
				}
				if err := add(a, ""); err != nil {
					return nil, err
				}
				a = a.Next()
			}
		case strings.Count(it, "-") == 1 && !strings.ContainsAny(it, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_"):
			lo, hi, err := parseRange(it)
			if err != nil {
				return nil, err
			}
			for a := lo; ; a = a.Next() {
				if err := add(a, ""); err != nil {
					return nil, err
				}
				if a == hi {
					break
				}
			}
		default:
			if ip, err := netip.ParseAddr(strings.Trim(it, "[]")); err == nil {
				if err := add(ip, ""); err != nil {
					return nil, err
				}
				continue
			}
			host := strings.ToLower(strings.TrimSuffix(it, "."))
			if !validHostname(host) {
				return nil, invalid("%q is not an IP, CIDR, range or hostname", it)
			}
			lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			addrs, err := res.LookupNetIP(lctx, "ip", host)
			cancel()
			if err != nil || len(addrs) == 0 {
				return nil, invalid("cannot resolve %s", host)
			}
			for _, a := range addrs {
				if err := add(a, host); err != nil {
					return nil, err
				}
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].IP.Less(out[j].IP) })
	return out, nil
}

// parseRange accepts 10.0.0.1-50 and 10.0.0.1-10.0.0.50.
func parseRange(s string) (netip.Addr, netip.Addr, error) {
	a, b, _ := strings.Cut(s, "-")
	lo, err := netip.ParseAddr(a)
	if err != nil {
		return lo, lo, invalid("bad range %q", s)
	}
	var hi netip.Addr
	if n, err := strconv.Atoi(b); err == nil && lo.Is4() {
		if n < 0 || n > 255 {
			return lo, lo, invalid("bad range %q", s)
		}
		o := lo.As4()
		o[3] = byte(n)
		hi = netip.AddrFrom4(o)
	} else if hi, err = netip.ParseAddr(b); err != nil {
		return lo, lo, invalid("bad range %q", s)
	}
	if hi.Less(lo) || lo.Is4() != hi.Is4() {
		return lo, lo, invalid("bad range %q (end before start)", s)
	}
	return lo, hi, nil
}

func validHostname(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if l == "" || len(l) > 63 {
			return false
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

// PortPresets are the named port lists offered in the UI.
var PortPresets = map[string][]int{
	"top20": {21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080},
	"top100": {
		7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139, 143, 144, 179, 199,
		389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025,
		1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306,
		3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6379,
		6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9200, 9999, 10000, 27017, 32768, 49152, 49153,
		49154,
	},
	"web": {80, 81, 443, 591, 593, 3000, 4443, 5000, 5601, 7001, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000, 9090, 9200, 9443},
}

// ParsePorts accepts a preset name ("top100", "all") or a list such as
// "22,80,8000-8100".
func ParsePorts(spec string) ([]int, error) {
	spec = strings.TrimSpace(strings.ToLower(spec))
	if spec == "" {
		spec = "top100"
	}
	if p, ok := PortPresets[spec]; ok {
		return append([]int(nil), p...), nil
	}
	if spec == "all" {
		spec = "1-65535"
	}
	seen := map[int]bool{}
	var out []int
	for _, it := range splitSpec(spec) {
		if p, ok := PortPresets[it]; ok {
			for _, n := range p {
				if !seen[n] {
					seen[n] = true
					out = append(out, n)
				}
			}
			continue
		}
		a, b, isRange := strings.Cut(it, "-")
		lo, err1 := strconv.Atoi(a)
		hi := lo
		var err2 error
		if isRange {
			hi, err2 = strconv.Atoi(b)
		}
		if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || hi < lo {
			return nil, invalid("bad port %q", it)
		}
		for n := lo; n <= hi; n++ {
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	if len(out) == 0 {
		return nil, invalid("no ports to scan")
	}
	sort.Ints(out)
	return out, nil
}

// discoveryPorts are tried to tell whether a host is up: an accepted or a
// refused connection both prove the host answered.
var discoveryPorts = []int{80, 443, 22, 445, 3389, 139, 135, 8080, 53, 21, 25, 5900, 8443, 111, 23}

// hostPort formats ip:port for dialing.
func hostPort(ip netip.Addr, port int) string {
	return net.JoinHostPort(ip.String(), strconv.Itoa(port))
}
