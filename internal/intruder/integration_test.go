package intruder_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"wsw/internal/intruder"
	"wsw/internal/project"
	"wsw/internal/proxy"
	"wsw/internal/storage"
)

// TestIntruderEndToEnd runs a real cluster-bomb attack through the proxy
// sender against an httptest server and checks the stored results, paging
// and filtering. Skipped without a test database.
func TestIntruderEndToEnd(t *testing.T) {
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

	var hits atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		id := r.URL.Query().Get("id")
		if id == "7" { // one "interesting" response
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, "access denied token=SECRET for id 7")
			return
		}
		fmt.Fprintf(w, "ok id=%s role=%s", id, r.URL.Query().Get("role"))
	}))
	defer up.Close()
	upHost := up.Listener.Addr().String()

	projects := project.NewService(pool)
	p, err := projects.Create(ctx, project.CreateInput{Name: "intr-" + uuid.NewString()[:8], Scopes: []project.ScopeInput{{Host: upHost}}})
	if err != nil {
		t.Fatal(err)
	}
	defer projects.Delete(context.Background(), p.ID)

	ca, _ := proxy.OpenCA(t.TempDir())
	px := proxy.New(proxy.Options{CA: ca, AllowPrivateNetworks: true,
		Scope: func(context.Context, uuid.UUID) (*proxy.HostMatcher, error) { return proxy.NewHostMatcher([]string{upHost}), nil }})

	svc := intruder.NewService(pool, px, nil, intruder.Sources{}, nil, nil)

	raw := fmt.Sprintf("GET %s/u?id=§1§&role=§x§ HTTP/1.1\nHost: %s\nAccept: */*\n\n", up.URL, upHost)
	a, err := svc.Create(ctx, p.ID, intruder.CreateInput{Raw: raw, Name: "idor"})
	if err != nil {
		t.Fatal(err)
	}
	cfg := a.Config
	cfg.Attack = intruder.ClusterBomb
	cfg.Concurrency = 8
	cfg.Anomaly = true
	cfg.BodyMode = intruder.BodyAll
	cfg.Sets = []intruder.PayloadSet{
		{Kind: intruder.KindNumbers, From: "1", To: "10", Step: "1"}, // 10
		{Kind: intruder.KindList, Items: []string{"viewer", "admin"}}, // 2
	}
	cfg.Match = []intruder.MatchRule{{Name: "denied", Value: "access denied", Target: intruder.GrepBody}}
	cfg.Extract = []intruder.ExtractRule{{Name: "token", Regex: `token=(\w+)`}}
	if _, err := svc.Update(ctx, a.ID, nil, nil, &cfg); err != nil {
		t.Fatal(err)
	}

	if _, err := svc.Start(ctx, a.ID); err != nil {
		t.Fatal(err)
	}

	// Wait for completion (20 requests).
	deadline := time.Now().Add(15 * time.Second)
	for {
		got, err := svc.Get(ctx, a.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status == "finished" {
			if got.Total != 20 || got.ResultCount != 20 {
				t.Fatalf("finished with total=%d results=%d, want 20/20", got.Total, got.ResultCount)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("attack did not finish; status=%s sent=%d", got.Status, got.Sent)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if hits.Load() < 20 {
		t.Fatalf("server saw %d hits, want >= 20", hits.Load())
	}

	// Filter: only the id=7 responses (2 of them, one per role) are 403 and
	// match the grep rule and carry the extracted token.
	rows, total, err := svc.Results(ctx, a.ID, intruder.ResultFilter{OnlyMatched: true, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 || len(rows) != 2 {
		t.Fatalf("matched results = %d, want 2", total)
	}
	for _, r := range rows {
		if r.Status == nil || *r.Status != 403 {
			t.Errorf("matched row status = %v, want 403", r.Status)
		}
		if len(r.Extracts) != 1 || r.Extracts[0] != "SECRET" {
			t.Errorf("extract = %v, want [SECRET]", r.Extracts)
		}
		if r.Anomaly == 0 {
			t.Errorf("expected anomaly > 0 for a 403 against 200 baseline")
		}
	}

	// Status filter + paging.
	page1, total, err := svc.Results(ctx, a.ID, intruder.ResultFilter{Status: "2xx", Limit: 5, Page: 1, Sort: "idx", Order: "asc"})
	if err != nil {
		t.Fatal(err)
	}
	if total != 18 || len(page1) != 5 {
		t.Fatalf("2xx page1 = %d rows, total %d, want 5/18", len(page1), total)
	}

	// Full result has the request and response body (BodyAll).
	full, err := svc.Result(ctx, a.ID, rows[0].Idx)
	if err != nil {
		t.Fatal(err)
	}
	if full.ResponseBody == nil || full.RawRequest == "" {
		t.Fatalf("full result missing body/request: %+v", full)
	}
}
