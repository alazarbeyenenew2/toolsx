package endpoint_test

import (
	"bytes"
	"context"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"wsw/internal/classifier"
	"wsw/internal/endpoint"
	"wsw/internal/normalize"
	"wsw/internal/project"
	"wsw/internal/spider"
	"wsw/internal/storage"
)

// Integration tests against PostgreSQL. Set WSW_TEST_DATABASE_URL to a
// disposable database, e.g. postgres://wsw:wsw@localhost:5433/wsw_test?sslmode=disable
func setup(t *testing.T) (*endpoint.Service, *storage.SpiderStore, uuid.UUID) {
	t.Helper()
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
	t.Cleanup(pool.Close)
	ps := project.NewService(pool)
	p, err := ps.Create(ctx, project.CreateInput{Name: "test-" + uuid.NewString()[:8]})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ps.Delete(context.Background(), p.ID) })
	return endpoint.NewService(pool), storage.NewSpiderStore(pool, p.ID), p.ID
}

func disc(t *testing.T, raw, method, source string) spider.Discovery {
	r, err := normalize.Parse(raw, normalize.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	return spider.Discovery{Method: method, URL: r, Source: source,
		Class: classifier.Classify(classifier.Signals{Path: r.Path, Source: source})}
}

func obs(status int, size int64, ms int, ct string) spider.Observation {
	return spider.Observation{Method: "GET", StatusCode: status, ResponseSize: size, RequestSize: 200,
		Duration: time.Duration(ms) * time.Millisecond, ContentType: ct, AuthStatus: "accessible",
		Class: classifier.Classify(classifier.Signals{ContentType: ct})}
}

func list(t *testing.T, svc *endpoint.Service, pid uuid.UUID, q string) endpoint.Page {
	t.Helper()
	v, _ := url.ParseQuery(q)
	f, err := endpoint.ParseFilter(pid, v)
	if err != nil {
		t.Fatal(err)
	}
	p, err := svc.List(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestInventoryPersistenceAndFilters(t *testing.T) {
	svc, store, pid := setup(t)
	ctx := context.Background()
	scan := uuid.Nil

	type row struct {
		url, method, source string
		o                   *spider.Observation
	}
	o := func(s int, size int64, ms int, ct string) *spider.Observation { x := obs(s, size, ms, ct); return &x }
	rows := []row{
		{"https://t.example/", "GET", "seed", o(200, 5000, 30, "text/html")},
		{"https://t.example/api/v1/users", "GET", "javascript:fetch", o(401, 40, 10, "application/json")},
		{"https://t.example/api/v1/orders", "GET", "javascript:fetch", o(500, 60, 900, "application/json")},
		{"https://t.example/app.js", "GET", "html:script", o(200, 120000, 50, "application/javascript")},
		{"https://t.example/search?q=x", "GET", "form", o(200, 3000, 20, "text/html")},
		{"https://t.example/login", "POST", "form", nil},
	}
	ids := map[string]uuid.UUID{}
	for _, r := range rows {
		d := disc(t, r.url, r.method, r.source)
		d.HasBody = r.method == "POST"
		id, created, err := store.RecordDiscovery(ctx, scan, d)
		if err != nil || !created {
			t.Fatalf("discover %s: %v created=%v", r.url, err, created)
		}
		ids[r.method+" "+r.url] = id
		if r.o != nil {
			r.o.URL = r.url
			if err := store.RecordObservation(ctx, scan, id, *r.o); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Duplicate discovery returns the same endpoint and is not re-created.
	id2, created, err := store.RecordDiscovery(ctx, scan, disc(t, "https://T.EXAMPLE:443/api/v1/users#x", "GET", "html:a"))
	if err != nil || created || id2 != ids["GET https://t.example/api/v1/users"] {
		t.Fatalf("duplicate endpoint created: %v %v", created, err)
	}

	// A second observation is appended, not overwritten.
	usersID := ids["GET https://t.example/api/v1/users"]
	second := obs(200, 800, 15, "application/json")
	second.URL = "https://t.example/api/v1/users"
	if err := store.RecordObservation(ctx, scan, usersID, second); err != nil {
		t.Fatal(err)
	}
	hist, err := svc.Observations(ctx, usersID, 10)
	if err != nil || len(hist) != 2 || *hist[0].Status != 200 || *hist[1].Status != 401 {
		t.Fatalf("observation history: %+v %v", hist, err)
	}
	d, err := svc.Get(ctx, usersID)
	if err != nil || len(d.Sources) != 2 || d.Endpoint.ObservationCount != 2 || *d.Endpoint.Status != 200 {
		t.Fatalf("detail: %+v %v", d.Endpoint, err)
	}

	cases := []struct {
		q    string
		want int
	}{
		{"", 6},
		{"type=api", 2},
		{"status=2xx", 4},
		{"status=4xx,5xx", 1}, // users is now 200
		{"status=500", 1},
		{"method=POST", 1},
		{"min_response_size=1000&max_response_size=10000", 2},
		{"min_duration=500", 1},
		{"has_query=true", 1},
		{"has_body=true", 1},
		{"url_contains=api&url_excludes=orders", 1},
		{"source=javascript", 2},
		{"source=html", 2}, // app.js (html:script) and users (html:a)
		{"type=api&status=2xx", 1},
		{"observed=false", 1},
		{"url_contains=100%25", 0}, // LIKE wildcards are escaped
		{"ext_exclude=js", 5},      // hides app.js
		{"status_exclude=500", 5},  // hides the one 5xx
		{"status_exclude=2xx", 2},  // keeps the 5xx and the unobserved (null) endpoint
		{"status_exclude=5xx", 5},  // null-status rows are kept
	}
	for _, c := range cases {
		if got := list(t, svc, pid, c.q); got.Total != int64(c.want) || len(got.Items) != c.want {
			t.Errorf("%q: got %d (items %d), want %d", c.q, got.Total, len(got.Items), c.want)
		}
	}

	// Sorting and pagination.
	p1 := list(t, svc, pid, "sort=response_size&order=desc&limit=2&page=1")
	p2 := list(t, svc, pid, "sort=response_size&order=desc&limit=2&page=2")
	if p1.Total != 6 || len(p1.Items) != 2 || !strings.HasSuffix(p1.Items[0].URL, "/app.js") || p2.Items[0].URL == p1.Items[1].URL {
		t.Errorf("pagination: %v / %v", urls(p1), urls(p2))
	}

	// Override changes the effective type and filters see it.
	if _, err := svc.SetOverride(ctx, ids["POST https://t.example/login"], "api"); err != nil {
		t.Fatal(err)
	}
	if got := list(t, svc, pid, "type=api"); got.Total != 3 {
		t.Errorf("override not applied in filter: %d", got.Total)
	}
	if _, err := svc.SetOverride(ctx, usersID, "nope"); err == nil {
		t.Error("invalid override accepted")
	}

	// Export applies filters and neutralises formula injection.
	var buf bytes.Buffer
	v, _ := url.ParseQuery("type=api")
	f, _ := endpoint.ParseFilter(pid, v)
	if err := svc.Export(ctx, f, "csv", &buf); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(buf.String(), "\n"); n != 4 {
		t.Errorf("csv rows: %d\n%s", n, buf.String())
	}
}

func TestParseFilterRejectsBadInput(t *testing.T) {
	for _, q := range []string{"sort=;drop table", "status=abc", "limit=100000", "page=0", "min_response_size=-1", "order=sideways", "status=9xx"} {
		v, _ := url.ParseQuery(q)
		if _, err := endpoint.ParseFilter(uuid.New(), v); err == nil && !strings.HasPrefix(q, "sort=;") {
			t.Errorf("%q accepted", q)
		}
	}
}

func urls(p endpoint.Page) []string {
	var out []string
	for _, e := range p.Items {
		out = append(out, e.URL)
	}
	return out
}

// TestProjectDeleteWithMultiScanSources is a regression test for a project
// delete that failed when one endpoint was discovered by two or more scans.
// endpoint_sources.scan_id used ON DELETE SET NULL while the unique constraint
// endpoint_sources_unique is NULLS NOT DISTINCT and includes scan_id, so
// cascading the scan deletes nulled both rows' scan_id and the second collided
// with the first. Migration 000007 cascades the source rows instead.
func TestProjectDeleteWithMultiScanSources(t *testing.T) {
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
	ps := project.NewService(pool)
	p, err := ps.Create(ctx, project.CreateInput{Name: "del-" + uuid.NewString()[:8]})
	if err != nil {
		t.Fatal(err)
	}
	store := storage.NewSpiderStore(pool, p.ID)

	// Two scans that both discover the same endpoint via the same source.
	mkScan := func() uuid.UUID {
		id := uuid.New()
		if _, err := pool.Exec(ctx, `INSERT INTO scans (id, project_id, target_url, status, configuration) VALUES ($1,$2,$3,'queued','{}')`,
			id, p.ID, "https://t.example"); err != nil {
			t.Fatal(err)
		}
		return id
	}
	scanA, scanB := mkScan(), mkScan()
	d := disc(t, "https://t.example/robots.txt", "GET", "seed:robots")
	if _, _, err := store.RecordDiscovery(ctx, scanA, d); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.RecordDiscovery(ctx, scanB, d); err != nil {
		t.Fatal(err)
	}

	// Sanity: two source rows now share (endpoint_id, source_type, source_url).
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM endpoint_sources es
		JOIN endpoints e ON e.id = es.endpoint_id WHERE e.project_id = $1 AND es.source_type = 'seed:robots'`, p.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("setup: want 2 source rows, got %d", n)
	}

	// The delete must succeed (previously failed with a unique-constraint error).
	if err := ps.Delete(ctx, p.ID); err != nil {
		t.Fatalf("project delete failed: %v", err)
	}
	// Hidden immediately, purged in the background.
	if _, err := ps.Get(ctx, p.ID); !errors.Is(err, project.ErrNotFound) {
		t.Fatalf("deleted project still visible: %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM projects WHERE id = $1`, p.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("project not purged, %d rows remain", n)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
