package history_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"wsw/internal/endpoint"
	"wsw/internal/history"
	"wsw/internal/project"
	"wsw/internal/proxy"
	"wsw/internal/storage"
)

func TestProxyTrafficFeedsInventoryAndHistory(t *testing.T) {
	dsn := os.Getenv("WSW_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("WSW_TEST_DATABASE_URL not set")
	}
	if err := storage.Migrate(dsn); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	pool, err := storage.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"path":%q}`, r.URL.Path)
	}))
	defer up.Close()
	upHost := up.Listener.Addr().String()

	projects := project.NewService(pool)
	p, err := projects.Create(ctx, project.CreateInput{Name: "proxy-" + uuid.NewString()[:8], Scopes: []project.ScopeInput{{Host: upHost}}})
	if err != nil {
		t.Fatal(err)
	}
	defer projects.Delete(context.Background(), p.ID)

	hist := history.NewService(pool)
	ca, _ := proxy.OpenCA(t.TempDir())
	px := proxy.New(proxy.Options{
		CA: ca, Recorder: hist, Inventory: storage.NewProxyInventory(pool), AllowPrivateNetworks: true,
		Scope: func(context.Context, uuid.UUID) (*proxy.HostMatcher, error) {
			return proxy.NewHostMatcher([]string{upHost}), nil
		},
	})
	s := proxy.DefaultSettings()
	s.ProjectID = p.ID
	if err := px.Start(ctx, "127.0.0.1:0", s); err != nil {
		t.Fatal(err)
	}
	defer px.Stop(context.Background())
	pu, _ := url.Parse("http://" + px.Status().Listen)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}, Timeout: 5 * time.Second}

	get := func(path string) {
		req, _ := http.NewRequest(http.MethodGet, up.URL+path, nil)
		req.Header.Set("Cookie", "session=secret")
		req.Header.Set("Referer", up.URL+"/home")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	get("/api/v1/users")
	get("/api/v1/users") // same URL again: no new endpoint, one more observation
	get("/api/v1/orders")

	svc := endpoint.NewService(pool)
	var page endpoint.Page
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		f, _ := endpoint.ParseFilter(p.ID, url.Values{"source": {"proxy"}, "sort": {"url"}, "order": {"asc"}})
		page, err = svc.List(ctx, f)
		if err == nil && page.Total == 2 && page.Items[1].ObservationCount == 2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if page.Total != 2 {
		t.Fatalf("expected 2 proxy endpoints, got %d", page.Total)
	}
	users := page.Items[1]
	if users.Path != "/api/v1/users" || users.ObservationCount != 2 || users.Type != "api" || *users.Status != 200 || users.Source != "proxy" {
		t.Fatalf("users endpoint: %+v", users)
	}
	d, err := svc.Get(ctx, users.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Sources) != 1 || d.Sources[0].SourceUrl != up.URL+"/home" {
		t.Fatalf("source should be recorded once with referer: %+v", d.Sources)
	}
	if string(d.LatestObservation.RequestHeaders) == "" || !strings.Contains(string(d.LatestObservation.RequestHeaders), "session=secret") {
		t.Fatal("proxy inventory observations must keep the full request headers, including the cookie")
	}

	// History has all three, with the raw cookie kept for replay.
	hp, err := hist.List(ctx, history.Filter{ProjectID: p.ID, Page: 1, Limit: 50})
	if err != nil || hp.Total != 3 {
		t.Fatalf("history: %v %d", err, hp.Total)
	}
	det, err := hist.Get(ctx, hp.Items[0].ID)
	if err != nil || det.ResponseBody.Encoding != "text" || det.RawRequest == "" || !strings.Contains(det.RawRequest, "session=secret") {
		t.Fatalf("history detail: %+v %v", det, err)
	}
	filtered, _ := hist.List(ctx, history.Filter{ProjectID: p.ID, Search: "orders", Page: 1, Limit: 50})
	if filtered.Total != 1 {
		t.Fatalf("search filter: %d", filtered.Total)
	}

	// Replay creates a new history entry with source=replay.
	pid, raw, err := hist.Request(ctx, hp.Items[0].ID)
	if err != nil || pid != p.ID {
		t.Fatal(err)
	}
	ex, err := px.Replay(ctx, pid, raw)
	if err != nil || ex.Status != 200 {
		t.Fatalf("replay: %v %+v", err, ex)
	}
	rp, _ := hist.List(ctx, history.Filter{ProjectID: p.ID, Flags: []string{"replay"}, Page: 1, Limit: 50})
	if rp.Total != 1 {
		t.Fatalf("replay entries: %d", rp.Total)
	}
}

func TestHistorySearchRequestAndResponse(t *testing.T) {
	dsn := os.Getenv("WSW_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("WSW_TEST_DATABASE_URL not set")
	}
	if err := storage.Migrate(dsn); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	pool, err := storage.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	projects := project.NewService(pool)
	p, err := projects.Create(ctx, project.CreateInput{Name: "search-" + uuid.NewString()[:8], Scopes: []project.ScopeInput{{Host: "t.example"}}})
	if err != nil {
		t.Fatal(err)
	}
	defer projects.Delete(context.Background(), p.ID)
	hist := history.NewService(pool)

	save := func(u string, reqH http.Header, reqBody string, respH http.Header, respBody []byte) uuid.UUID {
		ex := &proxy.Exchange{ID: uuid.New(), ProjectID: p.ID, Source: "proxy", Method: "POST", URL: u, Host: "t.example",
			RequestHeaders: reqH, RequestBody: []byte(reqBody), Status: 200, ResponseHeaders: respH, ResponseBody: respBody, CreatedAt: time.Now().UTC()}
		if err := hist.SaveExchange(ctx, ex); err != nil {
			t.Fatal(err)
		}
		return ex.ID
	}
	js := save("http://t.example/app.js", http.Header{}, "", http.Header{"Content-Type": {"application/javascript"}}, []byte(`console.log("Hello World")`))
	html := save("http://t.example/page", http.Header{"X-Note": {"hello world in a header"}}, "", http.Header{"Content-Type": {"text/html"}}, []byte(`<h1>nothing here</h1>`))
	form := save("http://t.example/login", http.Header{}, "user=admin&msg=hello+world", http.Header{"Set-Cookie": {"sid=abc123"}}, []byte("ok"))
	// Invalid UTF-8 must not break the query.
	save("http://t.example/bin", http.Header{}, "", http.Header{}, []byte{0xff, 0xfe, 0x00, 'h', 'e', 'l', 'l', 'o'})

	list := func(q string) map[uuid.UUID]history.Entry {
		t.Helper()
		v, _ := url.ParseQuery(q)
		f, err := history.ParseFilter(p.ID, v)
		if err != nil {
			t.Fatal(err)
		}
		pg, err := hist.List(ctx, f)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		out := map[uuid.UUID]history.Entry{}
		for _, e := range pg.Items {
			out[e.ID] = e
		}
		return out
	}

	if got := list("search=hello+world"); len(got) != 0 {
		t.Fatalf("url search matched bodies: %d", len(got))
	}
	got := list("search=hello+world&search_in=all")
	if len(got) != 2 || got[js].ID == uuid.Nil || got[html].ID == uuid.Nil {
		t.Fatalf("all: %v", got)
	}
	if e := got[js]; !*e.MatchResponse || *e.MatchRequest {
		t.Fatalf("js match flags: %+v", e)
	}
	if e := got[html]; !*e.MatchRequest || *e.MatchResponse {
		t.Fatalf("html match flags: %+v", e)
	}
	if got := list("search=hello+world&search_in=response"); len(got) != 1 || got[js].ID == uuid.Nil {
		t.Fatalf("response: %v", got)
	}
	if got := list("search=hello+world&search_in=all&search_case=true"); len(got) != 1 || got[html].ID == uuid.Nil {
		t.Fatalf("case-sensitive: %v", got)
	}
	if got := list("search=Set-Cookie:+sid%3D&search_in=response"); len(got) != 1 || got[form].ID == uuid.Nil {
		t.Fatalf("header line: %v", got)
	}
	if got := list("search=user%3D(admin|root)&search_in=request&search_regex=true"); len(got) != 1 || got[form].ID == uuid.Nil {
		t.Fatalf("regex: %v", got)
	}
	if got := list("search=50%25_off&search_in=all"); len(got) != 0 {
		t.Fatalf("LIKE wildcards not escaped: %v", got)
	}
	v, _ := url.ParseQuery("search=(&search_in=all&search_regex=true")
	f, _ := history.ParseFilter(p.ID, v)
	if _, err := hist.List(ctx, f); !errors.Is(err, history.ErrBadSearch) {
		t.Fatalf("bad regex: %v", err)
	}
}
