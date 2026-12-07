package spider

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"wsw/internal/event"
	"wsw/internal/extractor"
)

// memStore is an in-memory Store for tests.
type memStore struct {
	mu        sync.Mutex
	ids       map[string]uuid.UUID
	endpoints map[uuid.UUID]Discovery
	sources   map[uuid.UUID][]string
	obs       map[uuid.UUID][]Observation
	forms     map[uuid.UUID][]extractor.Form
}

func newMemStore() *memStore {
	return &memStore{ids: map[string]uuid.UUID{}, endpoints: map[uuid.UUID]Discovery{}, sources: map[uuid.UUID][]string{},
		obs: map[uuid.UUID][]Observation{}, forms: map[uuid.UUID][]extractor.Form{}}
}

func (m *memStore) RecordDiscovery(_ context.Context, _ uuid.UUID, d Discovery) (uuid.UUID, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := d.Method + " " + d.URL.String
	id, ok := m.ids[key]
	if !ok {
		id = uuid.New()
		m.ids[key] = id
		m.endpoints[id] = d
	}
	m.sources[id] = append(m.sources[id], d.Source)
	return id, !ok, nil
}

func (m *memStore) RecordObservation(_ context.Context, _, id uuid.UUID, o Observation) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.obs[id] = append(m.obs[id], o)
	return nil
}

func (m *memStore) RecordForm(_ context.Context, id uuid.UUID, _ string, f extractor.Form) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.forms[id] = append(m.forms[id], f)
	return nil
}

func (m *memStore) has(method, u string) (uuid.UUID, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.ids[method+" "+u]
	return id, ok
}

func (m *memStore) observations(method, u string) []Observation {
	id, ok := m.has(method, u)
	if !ok {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Observation(nil), m.obs[id]...)
}

// site builds a fixture website and counts hits per path.
type site struct {
	*httptest.Server
	mu   sync.Mutex
	hits map[string]int
}

func (s *site) count(p string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hits[p]
}

func newSite(t *testing.T, routes map[string]http.HandlerFunc) *site {
	s := &site{hits: map[string]int{}}
	mux := http.NewServeMux()
	for p, h := range routes {
		mux.HandleFunc(p, h)
	}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		key := r.Method + " " + r.URL.Path
		if r.URL.RawQuery != "" {
			key += "?" + r.URL.RawQuery
		}
		s.hits[key]++
		s.mu.Unlock()
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

func html(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, body)
	}
}

func testConfig(target string) Config {
	c := DefaultConfig()
	c.TargetURL = target
	c.AllowPrivateNetworks = true // httptest listens on loopback
	c.RequestsPerSecond = 0
	c.Workers = 4
	c.FetchSitemap = false
	c.RespectRobots = false
	return c
}

func runCrawl(t *testing.T, cfg Config, opts ...Option) (*memStore, *Crawler) {
	t.Helper()
	store := newMemStore()
	c, err := New(uuid.New(), uuid.New(), cfg, store, nil, nil, opts...)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	return store, c
}

func TestCrawlFixtureSite(t *testing.T) {
	var s *site
	s = newSite(t, map[string]http.HandlerFunc{
		"/": func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" {
				http.NotFound(w, r)
				return
			}
			html(`<html><head><script src="/static/app.js"></script><link rel="stylesheet" href="/static/site.css"></head>
<body><a href="/about">About</a><a href="about">dup relative</a><a href="/about#team">dup fragment</a>
<a href="https://evil.example.net/x">offsite</a><a href="/old">old</a>
<form action="/login" method="post"><input name="user" required><input type="password" name="pass"></form>
<form action="/search"><input name="q"></form></body></html>`)(w, r)
		},
		"/about": html(`<a href="/">home</a><a href="/team/">team</a>`),
		"/team/": html(`<p>team</p>`),
		"/static/app.js": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `fetch("/api/v1/users").then(r=>r.json()); axios.post("/api/v1/orders", {});`)
		},
		"/static/site.css": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/css")
			fmt.Fprint(w, `body{background:url("/img/bg.png")}`)
		},
		"/img/bg.png": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "image/png")
			w.Write([]byte("\x89PNG...."))
		},
		"/api/v1/users": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(401)
			fmt.Fprint(w, `{"error":"auth"}`)
		},
		"/old": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/team/", http.StatusMovedPermanently)
		},
		"/search": html(`<p>results</p>`),
		"/login": func(w http.ResponseWriter, r *http.Request) {
			t.Errorf("POST form must not be submitted (got %s)", r.Method)
		},
	})

	store, c := runCrawl(t, testConfig(s.URL+"/"))
	base := s.URL

	// HTML links, relative resolution and dedup
	if n := s.count("GET /about"); n != 1 {
		t.Errorf("/about fetched %d times, want 1", n)
	}
	for _, p := range []string{"/", "/team/", "/static/app.js", "/static/site.css", "/img/bg.png", "/api/v1/users", "/old", "/search"} {
		if len(store.observations("GET", base+p)) == 0 {
			t.Errorf("no observation for %s", p)
		}
	}
	// JS-discovered POST is recorded but never sent
	if _, ok := store.has("POST", base+"/api/v1/orders"); !ok {
		t.Errorf("POST /api/v1/orders not recorded")
	}
	if s.count("POST /api/v1/orders") != 0 || s.count("GET /api/v1/orders") != 0 {
		t.Errorf("inferred POST endpoint was requested")
	}
	// Forms recorded, POST not submitted
	if id, ok := store.has("POST", base+"/login"); !ok || len(store.forms[id]) != 1 || len(store.forms[id][0].Fields) != 2 {
		t.Errorf("login form not recorded correctly")
	}
	// Out of scope link not recorded
	if _, ok := store.has("GET", "https://evil.example.net/x"); ok {
		t.Errorf("out-of-scope URL recorded")
	}
	// Redirect recorded as observation
	obs := store.observations("GET", base+"/old")
	if len(obs) != 1 || obs[0].StatusCode != 301 || obs[0].RedirectURL != base+"/team/" {
		t.Errorf("redirect observation: %+v", obs)
	}
	// 401 is preserved and classified as API
	u := store.observations("GET", base+"/api/v1/users")
	if len(u) != 1 || u[0].StatusCode != 401 || u[0].AuthStatus != "auth_required" || u[0].Class.Class != "api" {
		t.Errorf("api observation: %+v", u)
	}
	st := c.Stats()
	if st.Completed == 0 || st.TotalEndpoints == 0 || st.APIEndpoints < 2 || st.Status4xx != 1 || st.Status3xx != 1 {
		t.Errorf("stats: %+v", st)
	}
	if st.OutOfScope == 0 {
		t.Errorf("out-of-scope count not recorded")
	}
}

func TestOutOfScopeRedirectNotFollowed(t *testing.T) {
	other := newSite(t, map[string]http.HandlerFunc{"/": html("other")})
	s := newSite(t, map[string]http.HandlerFunc{
		"/": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+"/landing", http.StatusFound)
		},
	})
	store, _ := runCrawl(t, testConfig(s.URL+"/"))
	if other.count("GET /landing") != 0 {
		t.Fatal("followed out-of-scope redirect (different port)")
	}
	obs := store.observations("GET", s.URL+"/")
	if len(obs) != 1 || obs[0].RedirectURL != other.URL+"/landing" {
		t.Fatalf("redirect should still be observed: %+v", obs)
	}
}

func TestAllowedHostsWidenScope(t *testing.T) {
	other := newSite(t, map[string]http.HandlerFunc{"/landing": html("other")})
	s := newSite(t, map[string]http.HandlerFunc{
		"/": html(`<a href="` + other.URL + `/landing">x</a>`),
	})
	cfg := testConfig(s.URL + "/")
	ou, _ := url.Parse(other.URL)
	cfg.AllowedHosts = []string{ou.Host}
	runCrawl(t, cfg)
	if other.count("GET /landing") != 1 {
		t.Fatal("explicitly allowed host was not crawled")
	}
}

func TestDepthAndURLLimits(t *testing.T) {
	s := newSite(t, map[string]http.HandlerFunc{
		"/": func(w http.ResponseWriter, r *http.Request) {
			var n int
			fmt.Sscanf(r.URL.Query().Get("n"), "%d", &n)
			html(fmt.Sprintf(`<a href="/?n=%d">next</a>`, n+1))(w, r)
		},
	})
	cfg := testConfig(s.URL + "/")
	cfg.MaxDepth = 3
	runCrawl(t, cfg)
	// depth 0 (/), 1 (?n=1), 2, 3 => 4 requests
	total := 0
	s.mu.Lock()
	for k, v := range s.hits {
		if strings.HasPrefix(k, "GET /") {
			total += v
		}
	}
	s.mu.Unlock()
	if total != 4 {
		t.Fatalf("depth limit: %d requests", total)
	}

	cfg.MaxDepth = 50
	cfg.MaxURLs = 7
	s.mu.Lock()
	s.hits = map[string]int{}
	s.mu.Unlock()
	runCrawl(t, cfg)
	total = 0
	s.mu.Lock()
	for _, v := range s.hits {
		total += v
	}
	s.mu.Unlock()
	if total != 7 {
		t.Fatalf("max urls: %d requests", total)
	}
}

func TestQueryVariantLimitStopsInfiniteSpace(t *testing.T) {
	s := newSite(t, map[string]http.HandlerFunc{
		"/cal": func(w http.ResponseWriter, r *http.Request) {
			var d int
			fmt.Sscanf(r.URL.Query().Get("day"), "%d", &d)
			html(fmt.Sprintf(`<a href="/cal?day=%d">next</a>`, d+1))(w, r)
		},
	})
	cfg := testConfig(s.URL + "/cal")
	cfg.MaxDepth = 50
	cfg.MaxQueryVariants = 5
	runCrawl(t, cfg)
	total := 0
	s.mu.Lock()
	for _, v := range s.hits {
		total += v
	}
	s.mu.Unlock()
	if total != 6 { // /cal + 5 variants
		t.Fatalf("variants: %d requests", total)
	}
}

func TestResponseSizeLimit(t *testing.T) {
	big := strings.Repeat("A", 100_000)
	s := newSite(t, map[string]http.HandlerFunc{
		"/": html(`<html><body>` + big + `<a href="/hidden">x</a></body></html>`),
	})
	cfg := testConfig(s.URL + "/")
	cfg.MaxResponseBytes = 1024
	cfg.BodyRetentionBytes = 100
	store, _ := runCrawl(t, cfg)
	obs := store.observations("GET", s.URL+"/")
	if len(obs) != 1 || !obs[0].BodyTruncated || len(obs[0].Body) != 100 {
		t.Fatalf("truncation: truncated=%v len=%d", obs[0].BodyTruncated, len(obs[0].Body))
	}
	if s.count("GET /hidden") != 0 {
		t.Fatal("link beyond size limit should not be seen")
	}
}

func TestRobotsRespected(t *testing.T) {
	s := newSite(t, map[string]http.HandlerFunc{
		"/robots.txt": func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, "User-agent: *\nDisallow: /private\n")
		},
		"/":         html(`<a href="/private/data">p</a><a href="/public">p</a>`),
		"/public":   html("ok"),
		"/private/": html("secret"),
	})
	cfg := testConfig(s.URL + "/")
	cfg.RespectRobots = true
	store, c := runCrawl(t, cfg)
	if s.count("GET /private/data") != 0 || s.count("GET /private") != 0 {
		t.Fatal("robots disallow ignored")
	}
	if s.count("GET /public") != 1 {
		t.Fatal("allowed page not crawled")
	}
	if _, ok := store.has("GET", s.URL+"/private"); !ok {
		t.Fatal("robots path should be recorded as discovered endpoint")
	}
	if c.Stats().RobotsBlocked == 0 {
		t.Fatal("robots_blocked stat missing")
	}
}

func TestSitemapCrawled(t *testing.T) {
	var base string
	s := newSite(t, map[string]http.HandlerFunc{
		"/": html("home"),
		"/sitemap.xml": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprintf(w, `<sitemapindex><sitemap><loc>%s/sm2.xml</loc></sitemap></sitemapindex>`, base)
		},
		"/sm2.xml": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprintf(w, `<urlset><url><loc>%s/from-sitemap</loc></url></urlset>`, base)
		},
		"/from-sitemap": html("x"),
	})
	base = s.URL
	cfg := testConfig(s.URL + "/")
	cfg.FetchSitemap = true
	runCrawl(t, cfg)
	if s.count("GET /from-sitemap") != 1 {
		t.Fatal("sitemap URL not crawled")
	}
}

func TestConcurrentWorkers(t *testing.T) {
	var inflight, maxInflight int32
	links := ""
	for i := 0; i < 20; i++ {
		links += fmt.Sprintf(`<a href="/p%d">x</a>`, i)
	}
	s := newSite(t, map[string]http.HandlerFunc{
		"/": func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/" {
				html(links)(w, r)
				return
			}
			n := atomic.AddInt32(&inflight, 1)
			for {
				m := atomic.LoadInt32(&maxInflight)
				if n <= m || atomic.CompareAndSwapInt32(&maxInflight, m, n) {
					break
				}
			}
			time.Sleep(30 * time.Millisecond)
			atomic.AddInt32(&inflight, -1)
			html("leaf")(w, r)
		},
	})
	cfg := testConfig(s.URL + "/")
	cfg.Workers = 5
	_, c := runCrawl(t, cfg)
	if maxInflight < 2 || maxInflight > 5 {
		t.Fatalf("max concurrent requests %d, want 2..5", maxInflight)
	}
	if c.Stats().Completed != 21 {
		t.Fatalf("completed %d", c.Stats().Completed)
	}
}

func TestCancellation(t *testing.T) {
	s := newSite(t, map[string]http.HandlerFunc{
		"/": func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(50 * time.Millisecond)
			html(fmt.Sprintf(`<a href="/x%d">x</a><a href="/y%d">y</a>`, time.Now().UnixNano(), time.Now().UnixNano()))(w, r)
		},
	})
	cfg := testConfig(s.URL + "/")
	cfg.MaxDepth = 50
	c, err := New(uuid.New(), uuid.New(), cfg, newMemStore(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	time.Sleep(200 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != context.Canceled {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("crawler did not stop after cancellation")
	}
}

func TestPauseResume(t *testing.T) {
	links := ""
	for i := 0; i < 30; i++ {
		links += fmt.Sprintf(`<a href="/p%d">x</a>`, i)
	}
	s := newSite(t, map[string]http.HandlerFunc{"/": func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			html(links)(w, r)
			return
		}
		html("leaf")(w, r)
	}})
	cfg := testConfig(s.URL + "/")
	cfg.Workers = 1
	cfg.RequestsPerSecond = 50
	var events []string
	var mu sync.Mutex
	pub := event.Func(func(e event.Event) {
		mu.Lock()
		events = append(events, e.Type)
		mu.Unlock()
	})
	c, err := New(uuid.New(), uuid.New(), cfg, newMemStore(), pub, nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- c.Run(context.Background()) }()
	time.Sleep(100 * time.Millisecond)
	if !c.Pause() {
		t.Fatal("pause failed")
	}
	time.Sleep(100 * time.Millisecond) // let in-flight request finish
	before := c.Stats().Completed
	time.Sleep(300 * time.Millisecond)
	if after := c.Stats().Completed; after != before {
		t.Fatalf("requests continued while paused: %d -> %d", before, after)
	}
	if !c.Resume() {
		t.Fatal("resume failed")
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("did not finish after resume")
	}
	if c.Stats().Completed != 31 {
		t.Fatalf("completed %d", c.Stats().Completed)
	}
	mu.Lock()
	defer mu.Unlock()
	joined := strings.Join(events, ",")
	if !strings.Contains(joined, event.ScanPaused) || !strings.Contains(joined, event.ScanResumed) {
		t.Fatalf("pause/resume events missing")
	}
}

func TestNetGuard(t *testing.T) {
	strict := NetGuard{}
	lax := NetGuard{AllowPrivate: true}
	for _, ip := range []string{"127.0.0.1", "10.1.2.3", "192.168.0.1", "172.16.5.5", "::1", "fd12::1", "100.64.0.1"} {
		a := netip.MustParseAddr(ip)
		if strict.CheckIP(a) == nil {
			t.Errorf("%s should be blocked by default", ip)
		}
		if lax.CheckIP(a) != nil {
			t.Errorf("%s should be allowed when private networks are enabled", ip)
		}
	}
	for _, ip := range []string{"169.254.169.254", "0.0.0.0", "fe80::1", "::ffff:169.254.169.254", "fd00:ec2::254"} {
		if lax.CheckIP(netip.MustParseAddr(ip)) == nil {
			t.Errorf("%s must always be blocked", ip)
		}
	}
	if strict.CheckIP(netip.MustParseAddr("93.184.216.34")) != nil {
		t.Error("public IP blocked")
	}
	if strict.CheckHostLiteral("localhost") == nil || lax.CheckHostLiteral("metadata.google.internal") == nil {
		t.Error("host literal checks")
	}
	// Control hook (used at connect time) applies the same policy.
	if strict.Control("tcp", "127.0.0.1:80", nil) == nil {
		t.Error("control should block loopback")
	}
}

func TestPrivateTargetRejectedByDefault(t *testing.T) {
	cfg := DefaultConfig()
	cfg.TargetURL = "http://127.0.0.1:9/"
	if _, err := New(uuid.New(), uuid.New(), cfg, newMemStore(), nil, nil); err == nil {
		t.Fatal("loopback target accepted without allow_private_networks")
	}
	cfg.TargetURL = "http://169.254.169.254/latest/meta-data/"
	cfg.AllowPrivateNetworks = true
	if _, err := New(uuid.New(), uuid.New(), cfg, newMemStore(), nil, nil); err == nil {
		t.Fatal("metadata target accepted")
	}
}

func TestConnectTimeGuardBlocksPrivateIP(t *testing.T) {
	// The HTTP client validates the resolved IP inside the dialer, so even a
	// hostname that resolves (or rebinds) to a private address is refused.
	// Here the request goes straight to the loopback listener, bypassing the
	// earlier literal-host check, to exercise the connect-time guard alone.
	s := newSite(t, map[string]http.HandlerFunc{"/": html("x")})
	cfg := DefaultConfig()
	cfg.TargetURL = s.URL
	client := NewHTTPClient(cfg, NetGuard{})
	req, _ := http.NewRequest(http.MethodGet, s.URL+"/", nil)
	_, err := client.Do(req)
	if err == nil || !strings.Contains(requestError(err), "blocked") {
		t.Fatalf("expected blocked error, got %v", err)
	}
	if s.count("GET /") != 0 {
		t.Fatal("request reached loopback")
	}
	// Same client with private networks allowed connects fine.
	ok := NewHTTPClient(cfg, NetGuard{AllowPrivate: true})
	resp, err := ok.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}

func TestScopeRules(t *testing.T) {
	target, _ := url.Parse("https://app.example.com/")
	s, err := NewScope(target, []string{"*.api.example.com", "cdn.example.org:8443"}, nil, []string{`/logout`})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]bool{
		"https://app.example.com/x":       true,
		"http://app.example.com/x":        true,
		"https://app.example.com:9000/x":  false,
		"https://v2.api.example.com/x":    true,
		"https://api.example.com/x":       true,
		"https://example.com/x":           false,
		"https://evilapi.example.com/x":   false,
		"https://cdn.example.org:8443/x":  true,
		"https://cdn.example.org/x":       false,
		"ftp://app.example.com/x":         false,
		"https://app.example.com.evil.io": false,
	}
	for raw, want := range cases {
		u, _ := url.Parse(raw)
		if got := s.Check(u) == nil; got != want {
			t.Errorf("%s: got %v want %v", raw, got, want)
		}
	}
	if s.Crawlable("https://app.example.com/logout") {
		t.Error("exclude pattern ignored")
	}
	if _, err := NewScope(target, []string{"*.com"}, nil, nil); err == nil {
		t.Error("too-broad wildcard accepted")
	}
}

func TestQueueDrainsAndCloses(t *testing.T) {
	q := NewQueue()
	q.Push(job{depth: 0})
	ctx := context.Background()
	j, ok := q.Pop(ctx)
	if !ok || j.depth != 0 {
		t.Fatal("pop")
	}
	q.Push(job{depth: 1}) // child pushed before Done
	q.Done()
	if _, ok := q.Pop(ctx); !ok {
		t.Fatal("child lost")
	}
	q.Done()
	if _, ok := q.Pop(ctx); ok {
		t.Fatal("queue should be closed once drained")
	}
}

func TestConfigValidationAndRedaction(t *testing.T) {
	c := DefaultConfig()
	c.TargetURL = "ftp://x"
	if _, err := c.Validate(); err == nil {
		t.Error("ftp target accepted")
	}
	c.TargetURL = "https://example.com"
	c.Workers = 1000
	if _, err := c.Validate(); err == nil {
		t.Error("worker limit not enforced")
	}
	c.Workers = 4
	c.Auth = AuthConfig{Type: "bearer", Token: "secret"}
	c.Cookies = "sid=1"
	c.Headers = map[string]string{"X-Api-Key": "k", "X-Trace": "t"}
	r := c.Redacted()
	if r.Auth.Token == "secret" || r.Cookies == "sid=1" || r.Headers["X-Api-Key"] == "k" || r.Headers["X-Trace"] != "t" {
		t.Errorf("redaction: %+v", r)
	}
	if c.Auth.Token != "secret" {
		t.Error("redaction mutated original")
	}
}

func TestIsPrivateTarget(t *testing.T) {
	ctx := context.Background()
	for host, want := range map[string]bool{
		"192.168.1.7": true, "10.0.0.5": true, "127.0.0.1": true, "localhost": true, "[::1]": true,
		"8.8.8.8": false, "169.254.169.254": false, "example.invalid": false,
	} {
		if got := IsPrivateTarget(ctx, host); got != want {
			t.Errorf("%s: got %v want %v", host, got, want)
		}
	}
}

func TestWordlistDiscovery(t *testing.T) {
	s := newSite(t, map[string]http.HandlerFunc{
		"/app/":            html(`<p>home</p>`),
		"/app/admin/":      html(`<a href="/app/admin/users">users</a>`),
		"/app/admin/users": html(`users`),
		"/app/backup.zip": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/zip")
			w.Write([]byte("PK"))
		},
		"/app/secret":   func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", http.StatusForbidden) },
		"/app/private/": html(`private`),
		"/robots.txt": func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, "User-agent: *\nDisallow: /app/private/\n")
		},
	})
	cfg := testConfig(s.URL + "/app/")
	cfg.RespectRobots = true
	cfg.Wordlist = []string{"admin/", "backup", "secret", "nothing-here", "private/"}
	cfg.WordlistExtensions = []string{".zip"}
	store, c := runCrawl(t, cfg)

	for _, p := range []string{"/app/admin/", "/app/backup.zip", "/app/secret"} {
		if len(store.observations("GET", s.URL+p)) != 1 {
			t.Errorf("wordlist hit %s not recorded", p)
		}
	}
	// Links found on wordlist hits are crawled further.
	if s.count("GET /app/admin/users") != 1 {
		t.Error("links from wordlist hit not followed")
	}
	// Misses are requested but not stored.
	if s.count("GET /app/nothing-here") != 1 {
		t.Error("miss not probed")
	}
	if _, ok := store.has("GET", s.URL+"/app/nothing-here"); ok {
		t.Error("404 miss was stored as an endpoint")
	}
	// Directory entries get no extensions; robots.txt is respected.
	if s.count("GET /app/admin/.zip") != 0 || s.count("GET /app/private/") != 0 {
		t.Error("extension applied to directory or robots ignored")
	}
	st := c.Stats()
	if st.WordlistFound != 3 || st.WordlistTested < 6 {
		t.Errorf("wordlist stats: found=%d tested=%d", st.WordlistFound, st.WordlistTested)
	}
	if st.Status4xx != 1 { // only the 403 hit, not the 404 misses
		t.Errorf("misses leaked into status distribution: 4xx=%d", st.Status4xx)
	}
}

func TestWordlistSoft404(t *testing.T) {
	// Every unknown path returns 200 with the same "not found" page.
	soft := strings.Repeat("Sorry, page not found. ", 20)
	s := newSite(t, map[string]http.HandlerFunc{
		"/": func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/":
				html("home")(w, r)
			case "/real":
				html(strings.Repeat("real content ", 200))(w, r)
			default:
				html(soft+r.URL.Path)(w, r)
			}
		},
	})
	cfg := testConfig(s.URL + "/")
	cfg.Wordlist = []string{"real", "fake1", "fake2"}
	store, c := runCrawl(t, cfg)
	if _, ok := store.has("GET", s.URL+"/real"); !ok {
		t.Error("real page not recorded")
	}
	if _, ok := store.has("GET", s.URL+"/fake1"); ok {
		t.Error("soft-404 recorded as found")
	}
	if c.Stats().WordlistFound != 1 {
		t.Errorf("found=%d", c.Stats().WordlistFound)
	}
}

func TestWordlistRespectsLimitsAndValidation(t *testing.T) {
	s := newSite(t, map[string]http.HandlerFunc{"/": html("x")})
	cfg := testConfig(s.URL + "/")
	cfg.MaxURLs = 5
	for i := 0; i < 50; i++ {
		cfg.Wordlist = append(cfg.Wordlist, fmt.Sprintf("w%d", i))
	}
	runCrawl(t, cfg)
	total := 0
	s.mu.Lock()
	for k, v := range s.hits {
		if strings.HasPrefix(k, "GET /w") && !strings.HasPrefix(k, "GET /wsw-") {
			total += v
		}
	}
	s.mu.Unlock()
	if total > 4 { // target + 4 candidates = 5 URLs
		t.Fatalf("max_urls not enforced for wordlist: %d", total)
	}

	bad := DefaultConfig()
	bad.TargetURL = "https://example.com/"
	bad.WordlistExtensions = []string{"php", ".bak", "a/b"}
	if _, err := bad.Validate(); err == nil {
		t.Fatal("invalid extension accepted")
	}
	bad.WordlistExtensions = []string{"php", ".bak"}
	if _, err := bad.Validate(); err != nil || bad.WordlistExtensions[0] != ".php" {
		t.Fatalf("extension normalisation: %v %v", err, bad.WordlistExtensions)
	}
}
