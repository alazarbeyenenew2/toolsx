package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

type memRec struct {
	mu  sync.Mutex
	exs []*Exchange
	inv []*Exchange
}

func (m *memRec) SaveExchange(_ context.Context, ex *Exchange) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.exs = append(m.exs, ex)
	return nil
}

func (m *memRec) RecordExchange(_ context.Context, ex *Exchange) (uuid.UUID, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.inv = append(m.inv, ex)
	return uuid.New(), true, nil
}

func (m *memRec) history() []*Exchange {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]*Exchange(nil), m.exs...)
}

func (m *memRec) inventory() []*Exchange {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]*Exchange(nil), m.inv...)
}

type fixture struct {
	p      *Proxy
	rec    *memRec
	ca     *CA
	client *http.Client
	addr   string
}

func newFixture(t *testing.T, scope []string, allowPrivate bool, mut func(*Settings), roots ...*x509.Certificate) *fixture {
	t.Helper()
	ca, _ := OpenCA(t.TempDir())
	if _, err := ca.Generate(false); err != nil {
		t.Fatal(err)
	}
	rec := &memRec{}
	p := New(Options{CA: ca, Recorder: rec, Inventory: rec, AllowPrivateNetworks: allowPrivate,
		Scope: func(context.Context, uuid.UUID) (*HostMatcher, error) { return NewHostMatcher(scope), nil }})
	s := DefaultSettings()
	s.ProjectID = uuid.New()
	if mut != nil {
		mut(&s)
	}
	if err := p.Start(context.Background(), "127.0.0.1:0", s); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Stop(context.Background()) })
	addr := p.Status().Listen
	pool := x509.NewCertPool()
	der, _ := ca.CertificateDER()
	root, _ := x509.ParseCertificate(der)
	pool.AddCert(root)
	for _, r := range roots {
		pool.AddCert(r)
	}
	pu, _ := url.Parse("http://" + addr)
	client := &http.Client{
		Timeout:       10 * time.Second,
		Transport:     &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: pool}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &fixture{p: p, rec: rec, ca: ca, client: client, addr: addr}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not met")
}

func hostOf(raw string) string { u, _ := url.Parse(raw); return u.Host }

func TestHTTPForwardingRecordsHistoryAndInventory(t *testing.T) {
	var gotHeaders http.Header
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeaders = r.Header.Clone()
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"path":%q,"body":%q}`, r.URL.Path, body)
	}))
	defer up.Close()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "other") }))
	defer other.Close()

	f := newFixture(t, []string{hostOf(up.URL)}, true, nil)
	req, _ := http.NewRequest(http.MethodPost, up.URL+"/api/items?x=1", strings.NewReader("hello"))
	req.Header.Set("Proxy-Authorization", "Basic secret")
	req.Header.Set("X-Custom", "1")
	resp, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(b), `"body":"hello"`) {
		t.Fatalf("response %d %s", resp.StatusCode, b)
	}
	if gotHeaders.Get("Proxy-Authorization") != "" || gotHeaders.Get("X-Custom") != "1" {
		t.Errorf("hop-by-hop handling: %v", gotHeaders)
	}
	if _, err := f.client.Get(other.URL + "/x"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return len(f.rec.history()) == 2 })
	h := f.rec.history()[0]
	if h.Method != "POST" || h.Status != 200 || string(h.RequestBody) != "hello" || !h.InScope || h.EndpointID == nil {
		t.Errorf("exchange: %+v", h)
	}
	inv := f.rec.inventory()
	if len(inv) != 1 || !strings.HasSuffix(inv[0].URL, "/api/items?x=1") {
		t.Errorf("only in-scope traffic should reach the inventory: %d", len(inv))
	}
}

func TestHTTPSInspection(t *testing.T) {
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<p>secure %s</p>", r.URL.Path)
	}))
	defer up.Close()
	f := newFixture(t, []string{hostOf(up.URL)}, true, nil)
	resp, err := f.client.Get(up.URL + "/account")
	if err != nil {
		t.Fatalf("HTTPS via MITM failed: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "<p>secure /account</p>" {
		t.Fatalf("body %q", b)
	}
	// The browser saw our leaf certificate, not the upstream one.
	if resp.TLS == nil || !strings.HasPrefix(resp.TLS.PeerCertificates[0].Issuer.CommonName, "ToolsX Local Proxy CA") {
		t.Fatal("response not served with a ToolsX leaf certificate")
	}
	waitFor(t, func() bool { return len(f.rec.history()) == 1 })
	h := f.rec.history()[0]
	if !h.TLS || h.Tunneled || h.URL != up.URL+"/account" || string(h.ResponseBody) != "<p>secure /account</p>" {
		t.Errorf("exchange: %+v body=%q", h, h.ResponseBody)
	}
}

func TestHTTPSTunnelWhenInspectionDisabled(t *testing.T) {
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "tunnelled") }))
	defer up.Close()
	f := newFixture(t, []string{hostOf(up.URL)}, true, func(s *Settings) { s.InspectHTTPS = false }, up.Certificate())
	resp, err := f.client.Get(up.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	if resp.TLS.PeerCertificates[0].Issuer.CommonName != up.Certificate().Issuer.CommonName {
		t.Error("tunnel should expose the upstream certificate")
	}
	resp.Body.Close()
	f.client.CloseIdleConnections()
	waitFor(t, func() bool { return len(f.rec.history()) == 1 })
	h := f.rec.history()[0]
	if !h.Tunneled || h.Method != "CONNECT" || len(f.rec.inventory()) != 0 {
		t.Errorf("tunnel exchange: %+v", h)
	}
}

func TestRequestInterceptionModifyAndDrop(t *testing.T) {
	var mu sync.Mutex
	seen := []string{}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path+" "+r.Header.Get("X-Edited")+" "+string(b))
		mu.Unlock()
		fmt.Fprint(w, "ok")
	}))
	defer up.Close()
	f := newFixture(t, []string{hostOf(up.URL)}, true, func(s *Settings) { s.InterceptRequests = true })
	icpt := f.p.Interceptor()

	// Modify: change path, add header, change body.
	done := make(chan *http.Response, 1)
	go func() {
		resp, _ := f.client.Post(up.URL+"/orig", "text/plain", strings.NewReader("a=1"))
		done <- resp
	}()
	waitFor(t, func() bool { return icpt.Len() == 1 })
	pd := icpt.List()[0]
	if pd.Kind != KindRequest || !pd.Editable || !strings.HasPrefix(pd.Raw, "POST "+up.URL+"/orig HTTP/1.1") {
		t.Fatalf("pending: %+v", pd)
	}
	edited := strings.Replace(pd.Raw, "/orig", "/edited", 1)
	edited = strings.Replace(edited, "\r\n\r\n", "\r\nX-Edited: yes\r\n\r\n", 1)
	edited = strings.TrimSuffix(edited, "a=1") + "a=2&b=3"
	if err := icpt.Resolve(pd.ID, Decision{Action: ActionForward, Raw: edited}); err != nil {
		t.Fatal(err)
	}
	resp := <-done
	if resp == nil || resp.StatusCode != 200 {
		t.Fatalf("forwarded response: %v", resp)
	}
	resp.Body.Close()
	mu.Lock()
	if len(seen) != 1 || seen[0] != "POST /edited yes a=2&b=3" {
		t.Errorf("upstream saw %v", seen)
	}
	mu.Unlock()

	// Drop: upstream never sees it, client gets 502.
	go func() {
		resp, _ := f.client.Get(up.URL + "/dropme")
		done <- resp
	}()
	waitFor(t, func() bool { return icpt.Len() == 1 })
	if err := icpt.Resolve(icpt.List()[0].ID, Decision{Action: ActionDrop}); err != nil {
		t.Fatal(err)
	}
	resp = <-done
	if resp == nil || resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("drop response: %v", resp)
	}
	resp.Body.Close()
	mu.Lock()
	if len(seen) != 1 {
		t.Error("dropped request reached upstream")
	}
	mu.Unlock()
	waitFor(t, func() bool { return len(f.rec.history()) == 2 })
	h := f.rec.history()
	if !h[0].Modified || !h[0].Intercepted || h[1].Error != "dropped by user" {
		t.Errorf("history flags: %+v / %+v", h[0], h[1])
	}

	// Turning interception off releases held requests.
	go func() {
		resp, _ := f.client.Get(up.URL + "/held")
		done <- resp
	}()
	waitFor(t, func() bool { return icpt.Len() == 1 })
	s := f.p.Status().Settings
	s.InterceptRequests = false
	if _, err := f.p.UpdateSettings(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if resp := <-done; resp == nil || resp.StatusCode != 200 {
		t.Fatal("held request not released when interception was turned off")
	}
}

func TestResponseInterception(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "original")
	}))
	defer up.Close()
	f := newFixture(t, []string{hostOf(up.URL)}, true, func(s *Settings) { s.InterceptResponses = true })
	done := make(chan string, 1)
	go func() {
		resp, err := f.client.Get(up.URL + "/r")
		if err != nil {
			done <- err.Error()
			return
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		done <- fmt.Sprintf("%d %s %s", resp.StatusCode, resp.Header.Get("X-Injected"), b)
	}()
	icpt := f.p.Interceptor()
	waitFor(t, func() bool { return icpt.Len() == 1 })
	pd := icpt.List()[0]
	if pd.Kind != KindResponse || pd.Status != 200 {
		t.Fatalf("pending: %+v", pd)
	}
	raw := strings.Replace(pd.Raw, "HTTP/1.1 200 OK", "HTTP/1.1 418 I'm a teapot", 1)
	raw = strings.Replace(raw, "\r\n\r\n", "\r\nX-Injected: 1\r\n\r\n", 1)
	raw = strings.Replace(raw, "original", "modified!", 1)
	if err := icpt.Resolve(pd.ID, Decision{Action: ActionForward, Raw: raw}); err != nil {
		t.Fatal(err)
	}
	if got := <-done; got != "418 1 modified!" {
		t.Fatalf("client got %q", got)
	}
}

func TestStaticAndOutOfScopeNotIntercepted(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "x") }))
	defer up.Close()
	f := newFixture(t, []string{"in-scope.example"}, true, func(s *Settings) { s.InterceptRequests = true })
	// Out of scope: not held.
	if resp, err := f.client.Get(up.URL + "/page"); err != nil || resp.StatusCode != 200 {
		t.Fatalf("out-of-scope request was held or failed: %v", err)
	}
	if f.p.Interceptor().Len() != 0 {
		t.Fatal("unexpected pending item")
	}
}

func TestDestinationPolicy(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "x") }))
	defer up.Close()

	// Private networks not allowed: loopback upstream is refused.
	strict := newFixture(t, nil, false, nil)
	resp, err := strict.client.Get(up.URL + "/")
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for private destination, got %v %v", resp, err)
	}
	resp.Body.Close()

	// Metadata is blocked even when private networks are allowed.
	lax := newFixture(t, nil, true, nil)
	resp, err = lax.client.Get("http://169.254.169.254/latest/meta-data/")
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("metadata not blocked: %v %v", resp, err)
	}
	resp.Body.Close()

	// The proxy refuses to connect to itself (no loops).
	resp, err = lax.client.Get("http://" + lax.addr + "/")
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("self-loop not blocked: %v %v", resp, err)
	}
	resp.Body.Close()

	// Direct (non-proxy) requests get an explanation, not a forward.
	d, _ := http.Get("http://" + lax.addr + "/")
	b, _ := io.ReadAll(d.Body)
	d.Body.Close()
	if d.StatusCode != 400 || !strings.Contains(string(b), "ToolsX proxy") {
		t.Errorf("direct request: %d %s", d.StatusCode, b)
	}
}

func TestRawHTTPRoundTrip(t *testing.T) {
	h := http.Header{"Content-Type": {"application/json"}, "X-A": {"1", "2"}}
	raw := FormatRequest("POST", "https://e.test/p?q=1", h, []byte(`{"a":1}`))
	pr, err := ParseRequest(strings.ReplaceAll(raw, "\r\n", "\n")) // editors may use LF
	if err != nil {
		t.Fatal(err)
	}
	if pr.Method != "POST" || pr.URL.String() != "https://e.test/p?q=1" || string(pr.Body) != `{"a":1}` ||
		len(pr.Header.Values("X-A")) != 2 || pr.Header.Get("Content-Length") != "7" {
		t.Fatalf("parsed: %+v", pr)
	}
	for _, bad := range []string{"", "GET /relative HTTP/1.1\n\n", "G ET http://x/ HTTP/1.1\n\n", "GET ftp://x/ HTTP/1.1\n\n"} {
		if _, err := ParseRequest(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	code, rh, body, err := ParseResponse(FormatResponse(201, http.Header{"X": {"y"}}, []byte("done")))
	if err != nil || code != 201 || rh.Get("X") != "y" || string(body) != "done" {
		t.Fatalf("response parse: %d %v %q %v", code, rh, body, err)
	}
}

func TestHostMatcher(t *testing.T) {
	m := NewHostMatcher([]string{"app.test", "api.test:8443", "*.corp.test"})
	cases := map[string]bool{
		"http://app.test/x": true, "https://app.test:9999/": true, "https://api.test:8443/": true,
		"https://api.test/": false, "https://a.b.corp.test/": true, "https://corp.test/": true, "https://evilcorp.test/": false,
	}
	for raw, want := range cases {
		u, _ := url.Parse(raw)
		if m.Match(u) != want {
			t.Errorf("%s: want %v", raw, want)
		}
	}
}

func TestReplay(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%s %s %s", r.Method, r.URL.Path, b)
	}))
	defer up.Close()
	f := newFixture(t, []string{hostOf(up.URL)}, true, nil)
	ex, err := f.p.Replay(context.Background(), uuid.New(), FormatRequest("PUT", up.URL+"/again", http.Header{"X": {"1"}}, []byte("data")))
	if err != nil {
		t.Fatal(err)
	}
	if ex.Source != "replay" || ex.Status != 200 || string(ex.ResponseBody) != "PUT /again data" || !ex.InScope {
		t.Fatalf("replay: %+v %q", ex, ex.ResponseBody)
	}
	ex, _ = f.p.Replay(context.Background(), uuid.New(), FormatRequest("GET", "http://169.254.169.254/", nil, nil))
	if ex.Status != 0 || !strings.Contains(ex.Error, "blocked") {
		t.Fatalf("replay must respect destination policy: %+v", ex)
	}
}

func TestSendRedirectsAndHistorySkipping(t *testing.T) {
	var other *httptest.Server
	var otherCookie string
	other = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherCookie = r.Header.Get("Cookie")
		fmt.Fprint(w, "final on other origin")
	}))
	defer other.Close()
	var seen []string
	var mu sync.Mutex
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path+" cookie="+r.Header.Get("Cookie"))
		mu.Unlock()
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, "/step", http.StatusSeeOther) // POST -> GET
		case "/step":
			http.Redirect(w, r, other.URL+"/end", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		}
	}))
	defer up.Close()
	f := newFixture(t, []string{hostOf(up.URL)}, true, nil)
	raw := FormatRequest("POST", up.URL+"/start", http.Header{"Cookie": {"sid=1"}}, []byte("a=1"))

	// Without following: the 303 itself is returned.
	ex, err := f.p.Send(context.Background(), uuid.New(), raw, SendOptions{Source: "repeater", SkipHistory: true})
	if err != nil || ex.Status != http.StatusSeeOther || ex.Redirects != 0 {
		t.Fatalf("no-follow: %+v %v", ex, err)
	}

	ex, err = f.p.Send(context.Background(), uuid.New(), raw, SendOptions{Source: "repeater", FollowRedirects: true, SkipHistory: true})
	if err != nil || ex.Status != 200 || ex.Redirects != 2 || ex.FinalURL != other.URL+"/end" || string(ex.ResponseBody) != "final on other origin" {
		t.Fatalf("follow: %+v %v", ex, err)
	}
	mu.Lock()
	if len(seen) != 3 || seen[1] != "POST /start cookie=sid=1" || seen[2] != "GET /step cookie=sid=1" {
		t.Errorf("hops: %v", seen)
	}
	mu.Unlock()
	if otherCookie != "" {
		t.Error("cookie must not be sent to another origin after a redirect")
	}

	ex, _ = f.p.Send(context.Background(), uuid.New(), FormatRequest("GET", up.URL+"/loop", nil, nil), SendOptions{FollowRedirects: true, SkipHistory: true})
	if ex.Redirects != MaxRedirects || !strings.Contains(ex.Error, "redirects") {
		t.Errorf("redirect loop: %+v", ex)
	}

	// Repeater sends never reach HTTP history; replays do.
	if n := len(f.rec.history()); n != 0 {
		t.Fatalf("repeater sends recorded in history: %d", n)
	}
	if _, err := f.p.Replay(context.Background(), uuid.New(), FormatRequest("GET", other.URL+"/x", nil, nil)); err != nil {
		t.Fatal(err)
	}
	if len(f.rec.history()) != 1 {
		t.Fatal("replay should be recorded in history")
	}
	if _, err := f.p.Send(context.Background(), uuid.New(), "not http", SendOptions{}); err == nil {
		t.Fatal("invalid raw request accepted")
	}
}
