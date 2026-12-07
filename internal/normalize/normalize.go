// Package normalize implements URL canonicalisation used for deduplication
// and endpoint identity. It is shared by the spider and (later) the proxy.
package normalize

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
)

// QueryStrategy controls how query strings participate in URL identity.
type QueryStrategy string

const (
	// QueryPreserve keeps parameters in their original order.
	QueryPreserve QueryStrategy = "preserve"
	// QuerySort sorts parameters by key (stable for identical keys). Order of
	// parameters very rarely changes semantics, so this is the default.
	QuerySort QueryStrategy = "sort"
	// QueryIgnoreValues keeps parameter names but drops their values. Useful
	// for crawling sites that generate unbounded URL variants (calendars,
	// pagination tokens) at the cost of treating them as one resource.
	QueryIgnoreValues QueryStrategy = "ignore_values"
)

// Options configure normalisation.
type Options struct {
	Strategy QueryStrategy
	// DropParams lists parameter names (case-insensitive) removed before
	// comparison, e.g. tracking parameters. A trailing '*' matches a prefix.
	DropParams []string
}

// DefaultOptions returns the conservative default: sort parameters, drop none.
func DefaultOptions() Options { return Options{Strategy: QuerySort} }

var ErrUnsupportedScheme = errors.New("unsupported URL scheme")

// Result is a normalised URL broken into its components.
type Result struct {
	URL    *url.URL
	String string
	Scheme string
	Host   string // host[:port] with default port removed, lower-case
	Path   string
	Query  string
}

// Resolve resolves ref against base and normalises it.
func Resolve(base *url.URL, ref string, opts Options) (Result, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return Result{}, errors.New("empty reference")
	}
	lower := strings.ToLower(ref)
	for _, p := range []string{"javascript:", "mailto:", "tel:", "data:", "blob:", "about:", "#"} {
		if strings.HasPrefix(lower, p) {
			return Result{}, ErrUnsupportedScheme
		}
	}
	u, err := url.Parse(ref)
	if err != nil {
		return Result{}, err
	}
	if base != nil {
		u = base.ResolveReference(u)
	}
	return Normalize(u, opts)
}

// Parse parses and normalises an absolute URL string.
func Parse(raw string, opts Options) (Result, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return Result{}, err
	}
	return Normalize(u, opts)
}

// Normalize returns a canonical form of u. The input is not modified.
func Normalize(in *url.URL, opts Options) (Result, error) {
	u := *in
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "ws" && u.Scheme != "wss" {
		return Result{}, fmt.Errorf("%w: %q", ErrUnsupportedScheme, u.Scheme)
	}
	if u.Host == "" {
		return Result{}, errors.New("URL has no host")
	}
	u.User = nil
	u.Fragment = ""
	u.RawFragment = ""

	host := strings.ToLower(u.Hostname())
	host = strings.TrimSuffix(host, ".")
	port := u.Port()
	if (u.Scheme == "http" || u.Scheme == "ws") && port == "80" ||
		(u.Scheme == "https" || u.Scheme == "wss") && port == "443" {
		port = ""
	}
	if port != "" {
		u.Host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		u.Host = "[" + host + "]"
	} else {
		u.Host = host
	}

	u.Path, u.RawPath = normalizePath(u.EscapedPath())
	u.RawQuery = normalizeQuery(u.RawQuery, opts)
	u.ForceQuery = false

	return Result{
		URL:    &u,
		String: u.String(),
		Scheme: u.Scheme,
		Host:   u.Host,
		Path:   u.EscapedPath(),
		Query:  u.RawQuery,
	}, nil
}

// normalizePath removes dot segments, collapses duplicate slashes and
// normalises percent-encoding, preserving a trailing slash because
// /a and /a/ are frequently different resources.
func normalizePath(escaped string) (decoded, raw string) {
	if escaped == "" {
		return "/", ""
	}
	trailing := strings.HasSuffix(escaped, "/")
	segs := strings.Split(escaped, "/")
	out := make([]string, 0, len(segs))
	for _, s := range segs {
		switch s {
		case "", ".":
			continue
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		default:
			out = append(out, normalizeEscapes(s))
		}
	}
	p := "/" + strings.Join(out, "/")
	if trailing && p != "/" {
		p += "/"
	}
	dec, err := url.PathUnescape(p)
	if err != nil {
		return p, ""
	}
	// Only keep RawPath when decoding would be lossy (e.g. %2F).
	if (&url.URL{Path: dec}).EscapedPath() == p {
		return dec, ""
	}
	return dec, p
}

// normalizeEscapes uppercases percent-escapes and decodes escapes of
// unreserved characters (RFC 3986 §6.2.2).
func normalizeEscapes(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			c := unhex(s[i+1])<<4 | unhex(s[i+2])
			if isUnreserved(c) {
				b.WriteByte(c)
			} else {
				b.WriteByte('%')
				b.WriteString(strings.ToUpper(s[i+1 : i+3]))
			}
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func normalizeQuery(raw string, opts Options) string {
	if raw == "" {
		return ""
	}
	type kv struct{ k, v, rawK, rawV string }
	var pairs []kv
	for _, part := range strings.Split(raw, "&") {
		if part == "" {
			continue
		}
		rk, rv, hasEq := strings.Cut(part, "=")
		k, err := url.QueryUnescape(rk)
		if err != nil {
			k = rk
		}
		v, err := url.QueryUnescape(rv)
		if err != nil {
			v = rv
		}
		if dropped(k, opts.DropParams) {
			continue
		}
		p := kv{k: k, v: v, rawK: url.QueryEscape(k)}
		if hasEq {
			p.rawV = "=" + url.QueryEscape(v)
		}
		if opts.Strategy == QueryIgnoreValues {
			p.v, p.rawV = "", ""
		}
		pairs = append(pairs, p)
	}
	if opts.Strategy != QueryPreserve {
		sort.SliceStable(pairs, func(i, j int) bool { return pairs[i].k < pairs[j].k })
	}
	if opts.Strategy == QueryIgnoreValues {
		// Collapse repeated names once values are discarded.
		seen := map[string]bool{}
		dedup := pairs[:0]
		for _, p := range pairs {
			if !seen[p.k] {
				seen[p.k] = true
				dedup = append(dedup, p)
			}
		}
		pairs = dedup
	}
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = p.rawK + p.rawV
	}
	return strings.Join(parts, "&")
}

func dropped(name string, list []string) bool {
	n := strings.ToLower(name)
	for _, d := range list {
		d = strings.ToLower(d)
		if strings.HasSuffix(d, "*") {
			if strings.HasPrefix(n, strings.TrimSuffix(d, "*")) {
				return true
			}
		} else if n == d {
			return true
		}
	}
	return false
}

// QueryParamNames returns the parameter names of a raw query string.
func QueryParamNames(raw string) []string {
	vals, err := url.ParseQuery(raw)
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(vals))
	for k := range vals {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case '0' <= c && c <= '9':
		return c - '0'
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

func isUnreserved(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
		c == '-' || c == '.' || c == '_' || c == '~'
}
