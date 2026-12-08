package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"wsw/internal/event"
	"wsw/internal/spider"
)

// Settings control proxy behaviour. They can be changed while running.
type Settings struct {
	ProjectID uuid.UUID `json:"project_id"`
	// InspectHTTPS decrypts CONNECT tunnels with leaf certificates signed
	// by the local CA. Without it (or without a CA) HTTPS is tunnelled
	// blindly and only the host is recorded.
	InspectHTTPS bool `json:"inspect_https"`
	// InventoryScope decides which exchanges are added to the endpoint
	// inventory: "in_scope" (project scope + scanned targets) or "all".
	InventoryScope string `json:"inventory_scope"`
	// HistoryScope decides which exchanges are kept in HTTP history.
	HistoryScope         string `json:"history_scope"`
	InterceptRequests    bool   `json:"intercept_requests"`
	InterceptResponses   bool   `json:"intercept_responses"`
	InterceptInScopeOnly bool   `json:"intercept_in_scope_only"`
	InterceptSkipStatic  bool   `json:"intercept_skip_static"`
	// VerifyUpstreamTLS validates upstream certificates. Off by default
	// because test targets often use self-signed certificates.
	VerifyUpstreamTLS bool `json:"verify_upstream_tls"`
}

func DefaultSettings() Settings {
	return Settings{InspectHTTPS: true, InventoryScope: "in_scope", HistoryScope: "all",
		InterceptInScopeOnly: true, InterceptSkipStatic: true}
}

func (s *Settings) normalize() error {
	switch s.InventoryScope {
	case "", "in_scope":
		s.InventoryScope = "in_scope"
	case "all":
	default:
		return errors.New("inventory_scope must be in_scope or all")
	}
	switch s.HistoryScope {
	case "", "all":
		s.HistoryScope = "all"
	case "in_scope":
	default:
		return errors.New("history_scope must be all or in_scope")
	}
	return nil
}

// Exchange is one proxied request/response.
type Exchange struct {
	ID                    uuid.UUID     `json:"id"`
	ProjectID             uuid.UUID     `json:"project_id"`
	EndpointID            *uuid.UUID    `json:"endpoint_id"`
	EndpointNew           bool          `json:"endpoint_new"`
	Source                string        `json:"source"` // proxy | replay
	Method                string        `json:"method"`
	URL                   string        `json:"url"`
	Host                  string        `json:"host"`
	TLS                   bool          `json:"tls"`
	Tunneled              bool          `json:"tunneled"`
	InScope               bool          `json:"in_scope"`
	Intercepted           bool          `json:"intercepted"`
	Modified              bool          `json:"modified"`
	RequestHeaders        http.Header   `json:"request_headers"`
	RequestBody           []byte        `json:"-"`
	RequestBodyTruncated  bool          `json:"request_body_truncated"`
	RequestSize           int64         `json:"request_size"`
	Status                int           `json:"status"`
	ResponseHeaders       http.Header   `json:"response_headers"`
	ResponseBody          []byte        `json:"-"`
	ResponseBodyTruncated bool          `json:"response_body_truncated"`
	ResponseSize          int64         `json:"response_size"`
	ContentType           string        `json:"content_type"`
	Duration              time.Duration `json:"-"`
	Error                 string        `json:"error"`
	CreatedAt             time.Time     `json:"created_at"`
	// Set by Send.
	Redirects int    `json:"redirects,omitempty"`
	FinalURL  string `json:"final_url,omitempty"`
	// SkipHistory keeps the exchange out of HTTP history (Repeater).
	SkipHistory bool `json:"-"`
	// SkipRecord skips history, the endpoint inventory and all per-request
	// events (Intruder): nothing is written or published for the exchange.
	SkipRecord bool `json:"-"`
}

// Recorder persists exchanges (HTTP history).
type Recorder interface {
	SaveExchange(ctx context.Context, ex *Exchange) error
}

// Inventory adds an exchange to the endpoint inventory and returns the
// endpoint id and whether the endpoint is new.
type Inventory interface {
	RecordExchange(ctx context.Context, ex *Exchange) (uuid.UUID, bool, error)
}

// ScopeProvider returns the scope matcher for a project.
type ScopeProvider func(ctx context.Context, projectID uuid.UUID) (*HostMatcher, error)

// RuleStore loads a project's persisted match/replace rules.
type RuleStore interface {
	LoadRules(ctx context.Context, projectID uuid.UUID) ([]MatchRule, error)
}

// Publisher receives real-time events.
type Publisher interface{ Publish(event.Event) }

// Options configure a Proxy.
type Options struct {
	CA                   *CA
	Recorder             Recorder
	Inventory            Inventory
	Scope                ScopeProvider
	Publisher            Publisher
	Rules                RuleStore
	Log                  *zap.Logger
	AllowPrivateNetworks bool
	// SelfPorts are local ports (API, proxy) the proxy must never connect
	// to, preventing request loops and access to the API through it.
	SelfPorts []int
	// BodyRetention bounds the bytes of each body kept in history.
	BodyRetention int
}

const (
	maxRequestBody  = 32 << 20
	maxBufferedBody = 32 << 20
	defaultRetain   = 256 << 10
)

// Proxy is an intercepting HTTP/HTTPS forward proxy.
type Proxy struct {
	opts      Options
	log       *zap.Logger
	guard     spider.NetGuard
	icpt      *Interceptor
	selfPorts map[int]bool

	mu        sync.RWMutex
	settings  Settings
	scope     *HostMatcher
	srv       *http.Server
	ln        net.Listener
	startedAt time.Time
	transport *http.Transport
	verifyTLS bool
	rules     []compiledRule

	requests atomic.Int64
	errors   atomic.Int64
}

var (
	ErrRunning    = errors.New("proxy is already running")
	ErrNotRunning = errors.New("proxy is not running")
	ErrNoProject  = errors.New("a project is required")
)

func New(o Options) *Proxy {
	if o.Log == nil {
		o.Log = zap.NewNop()
	}
	if o.BodyRetention <= 0 {
		o.BodyRetention = defaultRetain
	}
	p := &Proxy{opts: o, log: o.Log, guard: spider.NetGuard{AllowPrivate: o.AllowPrivateNetworks}, selfPorts: map[int]bool{}, settings: DefaultSettings()}
	for _, port := range o.SelfPorts {
		p.selfPorts[port] = true
	}
	p.icpt = NewInterceptor(func(evt string, pd *Pending) {
		p.emit(evt, map[string]any{"id": pd.ID, "kind": pd.Kind, "method": pd.Method, "url": pd.URL, "pending": p.icpt.Len()})
	})
	p.transport = p.newTransport(false)
	return p
}

func (p *Proxy) Interceptor() *Interceptor { return p.icpt }

func (p *Proxy) emit(t string, data any) {
	if p.opts.Publisher == nil {
		return
	}
	p.mu.RLock()
	pid := p.settings.ProjectID
	p.mu.RUnlock()
	e := event.Event{Type: t, Data: data, Time: time.Now().UTC()}
	if pid != uuid.Nil {
		e.ProjectID = pid.String()
	}
	p.opts.Publisher.Publish(e)
}

// newTransport builds the upstream transport. Every connection is checked
// against the destination policy at connect time.
func (p *Proxy) newTransport(verify bool) *http.Transport {
	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second, Control: p.control}
	return &http.Transport{
		Proxy:                 nil,
		DialContext:           d.DialContext,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: !verify, MinVersion: tls.VersionTLS10}, //nolint:gosec // configurable for test targets
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		IdleConnTimeout:       60 * time.Second,
		MaxIdleConns:          512,
		MaxIdleConnsPerHost:   64, // keep-alive reuse for Intruder's high concurrency
		ForceAttemptHTTP2:     true,
	}
}

// control enforces the destination policy for every outbound connection:
// NetGuard rules plus a ban on the workbench's own ports on local
// addresses (no loops, no reaching the API through the proxy).
func (p *Proxy) control(network, address string, c syscall.RawConn) error {
	if err := p.guard.Control(network, address, c); err != nil {
		return err
	}
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	port, _ := strconv.Atoi(portStr)
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return err
	}
	if p.selfPorts[port] && (ip.IsLoopback() || ip.IsUnspecified() || isLocalAddr(ip)) {
		return fmt.Errorf("%w: %s is the workbench itself", spider.ErrBlockedDestination, address)
	}
	return nil
}

func isLocalAddr(ip netip.Addr) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if pfx, err := netip.ParsePrefix(a.String()); err == nil && pfx.Addr().Unmap() == ip.Unmap() {
			return true
		}
	}
	return false
}

// Status describes the proxy for the API.
type Status struct {
	Implemented bool      `json:"implemented"`
	Running     bool      `json:"running"`
	Listen      string    `json:"listen"`
	StartedAt   time.Time `json:"started_at,omitzero"`
	Settings    Settings  `json:"settings"`
	ScopeHosts  []string  `json:"scope_hosts"`
	Pending     int       `json:"pending"`
	Requests    int64     `json:"requests"`
	Errors      int64     `json:"errors"`
	CA          CAInfo    `json:"ca"`
}

func (p *Proxy) Status() Status {
	p.mu.RLock()
	defer p.mu.RUnlock()
	st := Status{Implemented: true, Running: p.ln != nil, Settings: p.settings, StartedAt: p.startedAt,
		Pending: p.icpt.Len(), Requests: p.requests.Load(), Errors: p.errors.Load(), CA: p.opts.CA.Info()}
	if p.ln != nil {
		st.Listen = p.ln.Addr().String()
	}
	if p.scope != nil {
		st.ScopeHosts = p.scope.Entries()
	}
	return st
}

// Start begins listening on addr with the given settings.
func (p *Proxy) Start(ctx context.Context, addr string, s Settings) error {
	if s.ProjectID == uuid.Nil {
		return ErrNoProject
	}
	if err := s.normalize(); err != nil {
		return err
	}
	scope, err := p.opts.Scope(ctx, s.ProjectID)
	if err != nil {
		return err
	}
	var rules []MatchRule
	if p.opts.Rules != nil {
		if rules, err = p.opts.Rules.LoadRules(ctx, s.ProjectID); err != nil {
			return fmt.Errorf("loading match/replace rules: %w", err)
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ln != nil {
		return ErrRunning
	}
	p.rules = compileRules(rules)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", addr, err)
	}
	if _, port, err := net.SplitHostPort(ln.Addr().String()); err == nil {
		n, _ := strconv.Atoi(port)
		p.selfPorts[n] = true
	}
	p.settings, p.scope, p.ln, p.startedAt = s, scope, ln, time.Now().UTC()
	if s.VerifyUpstreamTLS != p.verifyTLS {
		p.transport, p.verifyTLS = p.newTransport(s.VerifyUpstreamTLS), s.VerifyUpstreamTLS
	}
	p.srv = &http.Server{Handler: p, ReadHeaderTimeout: 30 * time.Second, ErrorLog: nil}
	go func(srv *http.Server, ln net.Listener) {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			p.log.Error("proxy serve", zap.Error(err))
		}
	}(p.srv, ln)
	p.log.Info("proxy started", zap.String("addr", ln.Addr().String()), zap.String("project_id", s.ProjectID.String()))
	go p.emit("proxy.status", map[string]any{"running": true})
	return nil
}

// Stop closes the listener, releases intercepted messages and closes
// active connections.
func (p *Proxy) Stop(ctx context.Context) error {
	p.mu.Lock()
	srv := p.srv
	if srv == nil {
		p.mu.Unlock()
		return ErrNotRunning
	}
	p.srv, p.ln = nil, nil
	p.mu.Unlock()
	p.icpt.ReleaseAll()
	sctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		_ = srv.Close()
	}
	p.transport.CloseIdleConnections()
	p.emit("proxy.status", map[string]any{"running": false})
	return nil
}

// UpdateSettings changes settings at runtime (interception toggles etc.).
// Turning request/response interception off releases held messages.
func (p *Proxy) UpdateSettings(ctx context.Context, s Settings) (Settings, error) {
	if err := s.normalize(); err != nil {
		return Settings{}, err
	}
	p.mu.RLock()
	cur := p.settings
	p.mu.RUnlock()
	if s.ProjectID == uuid.Nil {
		s.ProjectID = cur.ProjectID
	}
	var scope *HostMatcher
	if s.ProjectID != uuid.Nil {
		var err error
		if scope, err = p.opts.Scope(ctx, s.ProjectID); err != nil {
			return Settings{}, err
		}
	}
	p.mu.Lock()
	p.settings = s
	if scope != nil {
		p.scope = scope
	}
	if s.VerifyUpstreamTLS != p.verifyTLS {
		p.transport, p.verifyTLS = p.newTransport(s.VerifyUpstreamTLS), s.VerifyUpstreamTLS
	}
	p.mu.Unlock()
	if (cur.InterceptRequests && !s.InterceptRequests) || (cur.InterceptResponses && !s.InterceptResponses) {
		p.icpt.ReleaseAll()
	}
	p.emit("proxy.status", map[string]any{"settings": s})
	return s, nil
}

// SetRules replaces the live match/replace rules when projectID is the
// project the proxy is recording into (rules of other projects are loaded
// when the proxy is started for them).
func (p *Proxy) SetRules(projectID uuid.UUID, rules []MatchRule) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.settings.ProjectID == projectID {
		p.rules = compileRules(rules)
	}
}

func (p *Proxy) liveRules() []compiledRule {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.rules
}

func (p *Proxy) snapshot() (Settings, *HostMatcher, *http.Transport) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.settings, p.scope, p.transport
}

// ServeHTTP is the proxy entry point.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	if !r.URL.IsAbs() {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintln(w, "This is the Web Security Workbench proxy. Configure your browser to use it as an HTTP/HTTPS proxy.")
		return
	}
	p.handleHTTP(w, r, false, "")
}

// HostMatcher decides whether a URL is in scope.
type HostMatcher struct {
	exact    map[string]map[string]bool // host -> ports ("*" any)
	suffixes []string
	entries  []string
}

// NewHostMatcher builds a matcher from entries: "host", "host:port" or
// "*.domain".
func NewHostMatcher(entries []string) *HostMatcher {
	m := &HostMatcher{exact: map[string]map[string]bool{}}
	for _, e := range entries {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" {
			continue
		}
		m.entries = append(m.entries, e)
		if strings.HasPrefix(e, "*.") {
			base := strings.TrimPrefix(e, "*.")
			m.suffixes = append(m.suffixes, "."+base)
			m.add(base, "*")
			continue
		}
		host, port := e, "*"
		if h, pt, err := net.SplitHostPort(e); err == nil {
			host, port = h, pt
		}
		m.add(strings.Trim(host, "[]"), port)
	}
	return m
}

func (m *HostMatcher) add(h, port string) {
	if m.exact[h] == nil {
		m.exact[h] = map[string]bool{}
	}
	m.exact[h][port] = true
}

func (m *HostMatcher) Entries() []string {
	if m == nil {
		return nil
	}
	return append([]string(nil), m.entries...)
}

// Match reports whether u is in scope.
func (m *HostMatcher) Match(u *url.URL) bool {
	if m == nil || u == nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		port = map[string]string{"https": "443", "wss": "443"}[u.Scheme]
		if port == "" {
			port = "80"
		}
	}
	if ports, ok := m.exact[host]; ok && (ports["*"] || ports[port]) {
		return true
	}
	for _, s := range m.suffixes {
		if strings.HasSuffix(host, s) {
			return true
		}
	}
	return false
}
