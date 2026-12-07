package spider

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"wsw/internal/classifier"
	"wsw/internal/event"
	"wsw/internal/extractor"
	"wsw/internal/normalize"
)

// Crawler runs one scan. Create it with New and call Run once.
type Crawler struct {
	scanID    uuid.UUID
	projectID uuid.UUID
	cfg       Config
	target    *url.URL
	scope     *Scope
	guard     NetGuard
	client    Doer
	store     Store
	pub       Publisher
	log       *zap.Logger
	queue     *Queue
	dedup     *Dedup
	sched     *Scheduler
	stats     *stats
	robots    atomic.Pointer[extractor.Robots]
	nopts     normalize.Options
	authCtx   string

	baseline notFoundBaseline

	progressEvery time.Duration
	onProgress    func(Statistics)
	running       atomic.Bool
}

// Option customises a Crawler.
type Option func(*Crawler)

// WithClient replaces the HTTP client (tests). The client must still
// refuse to follow redirects automatically.
func WithClient(d Doer) Option { return func(c *Crawler) { c.client = d } }

// WithProgress registers a callback invoked on every progress tick.
func WithProgress(every time.Duration, fn func(Statistics)) Option {
	return func(c *Crawler) { c.progressEvery, c.onProgress = every, fn }
}

// New validates cfg and prepares a crawler.
func New(scanID, projectID uuid.UUID, cfg Config, store Store, pub Publisher, log *zap.Logger, opts ...Option) (*Crawler, error) {
	target, err := cfg.Validate()
	if err != nil {
		return nil, err
	}
	scope, err := NewScope(target, cfg.AllowedHosts, cfg.Include, cfg.Exclude)
	if err != nil {
		return nil, err
	}
	if log == nil {
		log = zap.NewNop()
	}
	if pub == nil {
		pub = event.Func(func(event.Event) {})
	}
	c := &Crawler{
		scanID: scanID, projectID: projectID, cfg: cfg, target: target, scope: scope,
		guard: NetGuard{AllowPrivate: cfg.AllowPrivateNetworks},
		store: store, pub: pub, log: log.With(zap.String("scan_id", scanID.String())),
		queue: NewQueue(), dedup: NewDedup(cfg.MaxURLs, cfg.MaxQueryVariants),
		sched: NewScheduler(cfg.RequestsPerSecond), stats: newStats(cfg.Workers),
		nopts: cfg.normalizeOptions(), progressEvery: time.Second,
	}
	if err := c.guard.CheckHostLiteral(target.Hostname()); err != nil {
		return nil, err
	}
	c.client = NewHTTPClient(cfg, c.guard)
	c.authCtx = "anonymous"
	if (cfg.Auth.Type != "" && cfg.Auth.Type != "none") || cfg.Cookies != "" {
		c.authCtx = "authenticated"
	}
	for _, o := range opts {
		o(c)
	}
	return c, nil
}

// NewHTTPClient builds a client that validates every destination IP at
// connect time, never uses environment proxies and never follows
// redirects on its own (redirects are re-validated by the crawler).
func NewHTTPClient(cfg Config, guard NetGuard) *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second, Control: guard.Control}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: time.Duration(cfg.TimeoutSeconds) * time.Second,
		MaxIdleConnsPerHost:   cfg.Workers,
		IdleConnTimeout:       60 * time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:     true,
	}
	return &http.Client{
		Transport:     tr,
		Timeout:       time.Duration(cfg.TimeoutSeconds) * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Pause stops workers from starting new requests.
func (c *Crawler) Pause() bool {
	if c.sched.gate.Pause() {
		c.emit(event.ScanPaused, nil)
		return true
	}
	return false
}

// Resume continues a paused crawl.
func (c *Crawler) Resume() bool {
	if c.sched.gate.Resume() {
		c.emit(event.ScanResumed, nil)
		return true
	}
	return false
}

func (c *Crawler) Paused() bool { return c.sched.gate.Paused() }

// Stats returns a live snapshot.
func (c *Crawler) Stats() Statistics { return c.stats.snapshot(c.queue.Len(), c.queue.Total()) }

func (c *Crawler) emit(t string, data any) {
	c.pub.Publish(event.Event{Type: t, ScanID: c.scanID.String(), ProjectID: c.projectID.String(), Data: data, Time: time.Now().UTC()})
}

// Run crawls until the queue drains, limits are reached or ctx is
// cancelled. It returns ctx.Err() on cancellation.
func (c *Crawler) Run(ctx context.Context) error {
	if !c.running.CompareAndSwap(false, true) {
		return errors.New("crawler already started")
	}
	c.stats.mu.Lock()
	c.stats.started = time.Now().UTC()
	c.stats.mu.Unlock()
	c.emit(event.ScanStarted, map[string]any{"target_url": c.target.String(), "config": c.cfg.Redacted()})

	// robots.txt is fetched synchronously first so its rules apply to
	// every subsequent request.
	origin := &url.URL{Scheme: c.target.Scheme, Host: c.target.Host}
	if c.cfg.RespectRobots || c.cfg.FetchSitemap {
		if j, ok := c.prepare(ctx, extractor.Link{URL: "/robots.txt", Source: "seed:robots"}, origin, 0); ok {
			j.kind = kindRobots
			c.handle(ctx, j)
		}
	}
	c.discover(ctx, extractor.Link{URL: c.target.String(), Source: "seed"}, nil, 0, "")
	if len(c.cfg.Wordlist) > 0 {
		c.seedWordlist(ctx)
	}
	if c.cfg.FetchSitemap {
		c.discover(ctx, extractor.Link{URL: "/sitemap.xml", Source: "seed:sitemap"}, origin, 1, "")
	}
	if c.queue.Total() == 0 {
		c.queue.Close()
	}

	tickCtx, stopTick := context.WithCancel(ctx)
	var tickWG sync.WaitGroup
	tickWG.Add(1)
	go func() { defer tickWG.Done(); c.progressLoop(tickCtx) }()

	var wg sync.WaitGroup
	for i := 0; i < c.cfg.Workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			c.worker(ctx, id)
		}(i)
	}
	wg.Wait()
	stopTick()
	tickWG.Wait()
	c.publishProgress()
	if err := ctx.Err(); err != nil {
		c.queue.Close()
		return err
	}
	return nil
}

func (c *Crawler) progressLoop(ctx context.Context) {
	t := time.NewTicker(c.progressEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.publishProgress()
		}
	}
}

func (c *Crawler) publishProgress() {
	st := c.Stats()
	c.emit(event.ScanProgress, st)
	c.emit(event.QueueUpdated, map[string]any{"pending": st.Pending, "total": st.Queued, "accepted_urls": c.dedup.Len(), "max_urls": c.cfg.MaxURLs})
	c.emit(event.WorkerUpdated, map[string]any{"active": st.ActiveWorkers, "total": st.Workers, "paused": c.Paused()})
	if c.onProgress != nil {
		c.onProgress(st)
	}
}

// discover persists a reference and enqueues it when eligible. depth is
// the depth the target would be crawled at.
func (c *Crawler) discover(ctx context.Context, l extractor.Link, base *url.URL, depth int, sourceURL string) (uuid.UUID, bool) {
	return c.discoverX(ctx, l, base, depth, sourceURL, true)
}

// discoverX records a reference; when enqueue is false it is never fetched.
func (c *Crawler) discoverX(ctx context.Context, l extractor.Link, base *url.URL, depth int, sourceURL string, enqueue bool) (uuid.UUID, bool) {
	r, err := normalize.Resolve(base, l.URL, c.nopts)
	if err != nil {
		return uuid.Nil, false
	}
	if err := c.scope.Check(r.URL); err != nil {
		c.stats.add(&c.stats.oos, 1)
		return uuid.Nil, false
	}
	method := l.Method
	if method == "" {
		method = http.MethodGet
	}
	hasBody := method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch
	cls := classifier.Classify(classifier.Signals{Path: r.Path, Query: r.Query, Method: method, Source: l.Source})
	id, created, err := c.store.RecordDiscovery(ctx, c.scanID, Discovery{
		Method: method, Inferred: l.Inferred, URL: r, HasBody: hasBody, Class: cls,
		Source: l.Source, SourceURL: sourceURL, Detail: l.Detail, Params: l.Params,
	})
	if err != nil {
		if ctx.Err() == nil {
			c.log.Warn("record discovery failed", zap.String("url", r.String), zap.Error(err))
		}
		return uuid.Nil, false
	}
	if c.stats.endpointIfAbsent(id, cls.Class) || created {
		c.emit(event.EndpointDiscovered, map[string]any{
			"endpoint_id": id, "url": r.String, "method": method, "type": cls.Class,
			"confidence": cls.Confidence, "source": l.Source, "new": created, "inferred": l.Inferred,
		})
	}

	// Only safe GET requests are ever sent automatically.
	if !enqueue || method != http.MethodGet || l.Templated || (r.Scheme != "http" && r.Scheme != "https") {
		return id, true
	}
	if isJSSource(l.Source) && !c.cfg.VerifyJSEndpoints {
		return id, true
	}
	if j, ok := c.prepareResolved(r, l.Source, depth, sourceURL, id); ok {
		c.queue.Push(j)
	}
	return id, true
}

// prepare resolves and validates a link for immediate fetching.
func (c *Crawler) prepare(ctx context.Context, l extractor.Link, base *url.URL, depth int) (job, bool) {
	id, ok := c.discoverNoQueue(ctx, l, base)
	if !ok {
		return job{}, false
	}
	r, _ := normalize.Resolve(base, l.URL, c.nopts)
	return c.prepareResolved(r, l.Source, depth, "", id)
}

func (c *Crawler) discoverNoQueue(ctx context.Context, l extractor.Link, base *url.URL) (uuid.UUID, bool) {
	r, err := normalize.Resolve(base, l.URL, c.nopts)
	if err != nil || c.scope.Check(r.URL) != nil {
		return uuid.Nil, false
	}
	cls := classifier.Classify(classifier.Signals{Path: r.Path, Method: http.MethodGet, Source: l.Source})
	id, _, err := c.store.RecordDiscovery(ctx, c.scanID, Discovery{Method: http.MethodGet, URL: r, Class: cls, Source: l.Source})
	if err != nil {
		return uuid.Nil, false
	}
	c.stats.endpointIfAbsent(id, cls.Class)
	return id, true
}

func (c *Crawler) prepareResolved(r normalize.Result, source string, depth int, sourceURL string, id uuid.UUID) (job, bool) {
	if depth > c.cfg.MaxDepth {
		c.stats.add(&c.stats.limit, 1)
		return job{}, false
	}
	if !c.scope.Crawlable(r.String) {
		return job{}, false
	}
	if rb := c.robots.Load(); rb != nil && c.cfg.RespectRobots && r.Host == c.target.Host {
		pq := r.Path
		if r.Query != "" {
			pq += "?" + r.Query
		}
		if !rb.Allowed(pq) {
			c.stats.add(&c.stats.robots, 1)
			return job{}, false
		}
	}
	if err := c.guard.CheckHostLiteral(r.URL.Hostname()); err != nil {
		c.stats.add(&c.stats.blocked, 1)
		return job{}, false
	}
	switch c.dedup.Add(http.MethodGet, r) {
	case Accepted:
	case LimitReached, TooManyVariants:
		c.stats.add(&c.stats.limit, 1)
		return job{}, false
	default:
		return job{}, false
	}
	return job{url: r, depth: depth, source: source, sourceURL: sourceURL, endpoint: id}, true
}

func isJSSource(s string) bool { return len(s) > 11 && s[:11] == "javascript:" }

func (c *Crawler) worker(ctx context.Context, id int) {
	for {
		j, ok := c.queue.Pop(ctx)
		if !ok {
			return
		}
		c.stats.add(&c.stats.active, 1)
		c.handle(ctx, j)
		c.stats.add(&c.stats.active, -1)
		c.queue.Done()
	}
}

// requestError converts transport errors into short, categorised messages.
func requestError(err error) string {
	var cve *tls.CertificateVerificationError
	var rhe tls.RecordHeaderError
	var ne net.Error
	switch {
	case errors.Is(err, ErrBlockedDestination):
		return "blocked: " + unwrapMsg(err)
	case errors.As(err, &cve):
		return "tls: certificate verification failed: " + cve.Err.Error()
	case errors.As(err, &rhe):
		return "tls: " + rhe.Error()
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout():
		return "timeout: " + unwrapMsg(err)
	default:
		return "connection: " + unwrapMsg(err)
	}
}

func unwrapMsg(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err.Error()
	}
	return err.Error()
}
