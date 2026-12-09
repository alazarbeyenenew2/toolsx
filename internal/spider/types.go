// Package spider implements the concurrent, queue-based crawler. It depends
// only on small interfaces (Store, Publisher, Doer) so it can be tested
// without a database or HTTP server layer.
package spider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"wsw/internal/classifier"
	"wsw/internal/event"
	"wsw/internal/extractor"
	"wsw/internal/normalize"
)

// AuthConfig configures credentials sent with every in-scope request.
type AuthConfig struct {
	Type        string `json:"type"` // none, basic, bearer, header
	Username    string `json:"username,omitempty"`
	Password    string `json:"password,omitempty"`
	Token       string `json:"token,omitempty"`
	HeaderName  string `json:"header_name,omitempty"`
	HeaderValue string `json:"header_value,omitempty"`
}

// Config is the per-scan crawler configuration.
type Config struct {
	TargetURL            string            `json:"target_url"`
	AllowedHosts         []string          `json:"allowed_hosts"`
	MaxDepth             int               `json:"max_depth"`
	MaxURLs              int               `json:"max_urls"`
	Workers              int               `json:"workers"`
	RequestsPerSecond    float64           `json:"requests_per_second"`
	TimeoutSeconds       int               `json:"timeout_seconds"`
	MaxResponseBytes     int64             `json:"max_response_bytes"`
	BodyRetentionBytes   int               `json:"body_retention_bytes"`
	Headers              map[string]string `json:"headers"`
	Cookies              string            `json:"cookies"`
	UserAgent            string            `json:"user_agent"`
	Auth                 AuthConfig        `json:"auth"`
	FollowRedirects      bool              `json:"follow_redirects"`
	Include              []string          `json:"include"`
	Exclude              []string          `json:"exclude"`
	RespectRobots        bool              `json:"respect_robots"`
	FetchSitemap         bool              `json:"fetch_sitemap"`
	VerifyJSEndpoints    bool              `json:"verify_js_endpoints"`
	AllowPrivateNetworks bool              `json:"allow_private_networks"`
	QueryStrategy        string            `json:"query_strategy"`
	DropParams           []string          `json:"drop_params"`
	MaxQueryVariants     int               `json:"max_query_variants"`
	// Content discovery: paths from an imported wordlist are requested
	// (GET only) relative to the target directory. Misses are not stored.
	WordlistID         string   `json:"wordlist_id,omitempty"`
	WordlistName       string   `json:"wordlist_name,omitempty"`
	WordlistEntries    int      `json:"wordlist_entries,omitempty"`
	WordlistExtensions []string `json:"wordlist_extensions,omitempty"`
	Wordlist           []string `json:"-"`
}

// DefaultConfig returns conservative defaults.
func DefaultConfig() Config {
	return Config{
		MaxDepth:           5,
		MaxURLs:            2000,
		Workers:            8,
		RequestsPerSecond:  10,
		TimeoutSeconds:     15,
		MaxResponseBytes:   5 << 20,
		BodyRetentionBytes: 64 << 10,
		UserAgent:          "ToolsX-Spider/0.1 (+authorized security testing)",
		FollowRedirects:    true,
		RespectRobots:      true,
		FetchSitemap:       true,
		VerifyJSEndpoints:  true,
		QueryStrategy:      string(normalize.QuerySort),
		MaxQueryVariants:   50,
	}
}

// Limits enforced on user-supplied configuration.
const (
	MaxWorkersLimit = 64
	MaxURLsLimit    = 200000
	MaxDepthLimit   = 50
	MaxRPSLimit     = 500
)

// Validate fills defaults and checks bounds. It returns the parsed target.
func (c *Config) Validate() (*url.URL, error) {
	d := DefaultConfig()
	if c.MaxDepth <= 0 {
		c.MaxDepth = d.MaxDepth
	}
	if c.MaxURLs <= 0 {
		c.MaxURLs = d.MaxURLs
	}
	if c.Workers <= 0 {
		c.Workers = d.Workers
	}
	if c.TimeoutSeconds <= 0 {
		c.TimeoutSeconds = d.TimeoutSeconds
	}
	if c.MaxResponseBytes <= 0 {
		c.MaxResponseBytes = d.MaxResponseBytes
	}
	if c.BodyRetentionBytes < 0 {
		c.BodyRetentionBytes = 0
	}
	if c.UserAgent == "" {
		c.UserAgent = d.UserAgent
	}
	if c.QueryStrategy == "" {
		c.QueryStrategy = d.QueryStrategy
	}
	if c.MaxQueryVariants <= 0 {
		c.MaxQueryVariants = d.MaxQueryVariants
	}
	switch normalize.QueryStrategy(c.QueryStrategy) {
	case normalize.QueryPreserve, normalize.QuerySort, normalize.QueryIgnoreValues:
	default:
		return nil, fmt.Errorf("invalid query_strategy %q", c.QueryStrategy)
	}
	if c.Workers > MaxWorkersLimit || c.MaxURLs > MaxURLsLimit || c.MaxDepth > MaxDepthLimit || c.RequestsPerSecond > MaxRPSLimit || c.RequestsPerSecond < 0 {
		return nil, fmt.Errorf("limits exceeded (workers<=%d, max_urls<=%d, max_depth<=%d, 0<=rps<=%d)", MaxWorkersLimit, MaxURLsLimit, MaxDepthLimit, MaxRPSLimit)
	}
	for _, p := range append(append([]string{}, c.Include...), c.Exclude...) {
		if _, err := regexp.Compile(p); err != nil {
			return nil, fmt.Errorf("invalid pattern %q: %w", p, err)
		}
	}
	for k := range c.Headers {
		if !validHeaderName(k) {
			return nil, fmt.Errorf("invalid header name %q", k)
		}
	}
	switch c.Auth.Type {
	case "", "none", "basic", "bearer":
	case "header":
		if !validHeaderName(c.Auth.HeaderName) {
			return nil, errors.New("auth header_name is invalid")
		}
	default:
		return nil, fmt.Errorf("unsupported auth type %q", c.Auth.Type)
	}
	if len(c.WordlistExtensions) > 20 {
		return nil, errors.New("at most 20 wordlist extensions")
	}
	for i, e := range c.WordlistExtensions {
		e = "." + strings.TrimLeft(strings.TrimSpace(e), ".")
		if len(e) < 2 || len(e) > 16 || !extRe.MatchString(e) {
			return nil, fmt.Errorf("invalid wordlist extension %q", c.WordlistExtensions[i])
		}
		c.WordlistExtensions[i] = e
	}
	u, err := url.Parse(strings.TrimSpace(c.TargetURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("target_url must be an absolute http(s) URL")
	}
	return u, nil
}

var extRe = regexp.MustCompile(`^\.[A-Za-z0-9_.~-]+$`)

func validHeaderName(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", r)) {
			return false
		}
	}
	return true
}

// Redacted returns a copy safe to persist or return over the API.
func (c Config) Redacted() Config {
	r := c
	const mask = "********"
	if r.Auth.Password != "" {
		r.Auth.Password = mask
	}
	if r.Auth.Token != "" {
		r.Auth.Token = mask
	}
	if r.Auth.HeaderValue != "" {
		r.Auth.HeaderValue = mask
	}
	if r.Cookies != "" {
		r.Cookies = mask
	}
	if len(r.Headers) > 0 {
		h := make(map[string]string, len(r.Headers))
		for k, v := range r.Headers {
			lk := strings.ToLower(k)
			if lk == "authorization" || lk == "cookie" || strings.Contains(lk, "token") || strings.Contains(lk, "key") || strings.Contains(lk, "secret") {
				v = mask
			}
			h[k] = v
		}
		r.Headers = h
	}
	return r
}

func (c Config) normalizeOptions() normalize.Options {
	return normalize.Options{Strategy: normalize.QueryStrategy(c.QueryStrategy), DropParams: c.DropParams}
}

// Discovery describes an endpoint reference to persist.
type Discovery struct {
	Method    string
	Inferred  bool
	URL       normalize.Result
	HasBody   bool
	Class     classifier.Result
	Source    string
	SourceURL string
	Detail    string
	Params    []extractor.Param
}

// Observation is one HTTP request/response exchange.
type Observation struct {
	Method          string
	URL             string
	StatusCode      int // 0 when no response was received
	ContentType     string
	RequestSize     int64
	ResponseSize    int64
	Duration        time.Duration
	RedirectURL     string
	Error           string
	RequestHeaders  map[string]string
	ResponseHeaders map[string]string
	Body            []byte
	BodyTruncated   bool
	AuthContext     string
	AuthStatus      string
	Class           classifier.Result
}

// Store persists crawl results. Implementations must be safe for
// concurrent use.
type Store interface {
	RecordDiscovery(ctx context.Context, scanID uuid.UUID, d Discovery) (endpointID uuid.UUID, created bool, err error)
	RecordObservation(ctx context.Context, scanID, endpointID uuid.UUID, o Observation) error
	RecordForm(ctx context.Context, endpointID uuid.UUID, pageURL string, f extractor.Form) error
}

// Publisher receives real-time events.
type Publisher interface {
	Publish(e event.Event)
}

// Doer executes HTTP requests (satisfied by *http.Client).
type Doer interface {
	Do(*http.Request) (*http.Response, error)
}

// job is one unit of crawl work.
type job struct {
	url       normalize.Result
	depth     int
	source    string
	sourceURL string
	endpoint  uuid.UUID
	kind      jobKind
}

type jobKind int

const (
	kindPage jobKind = iota
	kindRobots
	kindSitemap
	kindWordlist // speculative path from a wordlist; recorded only if found
)
