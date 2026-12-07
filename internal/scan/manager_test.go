package scan_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"wsw/internal/endpoint"
	"wsw/internal/event"
	"wsw/internal/project"
	"wsw/internal/scan"
	"wsw/internal/spider"
	"wsw/internal/storage"
	"wsw/internal/wordlist"
)

func site(t *testing.T, name string, delay time.Duration) *httptest.Server {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(delay)
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			fmt.Fprintf(w, `<a href="/%s-page">x</a>`, name)
			return
		}
		fmt.Fprint(w, "leaf")
	}))
	t.Cleanup(s.Close)
	return s
}

func waitStatus(t *testing.T, m *scan.Manager, id uuid.UUID, want ...string) scan.Scan {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		s, err := m.Get(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range want {
			if s.Status == w && !(w == scan.StatusCompleted && s.Live) {
				return s
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("scan %s never reached %v", id, want)
	return scan.Scan{}
}

func TestBatchQueueingAndTargetFilter(t *testing.T) {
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
	p, err := projects.Create(ctx, project.CreateInput{Name: "batch-" + uuid.NewString()[:8]})
	if err != nil {
		t.Fatal(err)
	}
	defer projects.Delete(context.Background(), p.ID)

	m := scan.NewManager(pool, projects, wordlist.NewService(pool), event.NewBus(), zap.NewNop(),
		scan.Options{MaxConcurrentScans: 1, AllowPrivateNetworks: true})
	defer m.Shutdown(context.Background())

	a, b, c, d := site(t, "alpha", 150*time.Millisecond), site(t, "beta", 0), site(t, "gamma", 0), site(t, "delta", 0)
	cfg := spider.DefaultConfig()
	cfg.RespectRobots, cfg.FetchSitemap, cfg.RequestsPerSecond = false, false, 0

	// Invalid batch: nothing is created.
	if _, err := m.StartBatch(ctx, p.ID, cfg, []string{a.URL + "/", "ftp://nope"}); err == nil {
		t.Fatal("invalid target accepted")
	}
	if list, _ := m.List(ctx, p.ID, 10); len(list) != 0 {
		t.Fatalf("partial batch created %d scans", len(list))
	}

	scans, err := m.StartBatch(ctx, p.ID, cfg, []string{a.URL + "/", b.URL + "/", c.URL + "/", d.URL + "/"})
	if err != nil || len(scans) != 4 {
		t.Fatalf("batch: %v %d", err, len(scans))
	}
	if scans[0].Status == scan.StatusQueued || scans[1].Status != scan.StatusQueued || scans[2].Status != scan.StatusQueued {
		t.Fatalf("expected first to run and the rest queued: %s %s %s", scans[0].Status, scans[1].Status, scans[2].Status)
	}
	if err := m.Pause(scans[1].ID); err == nil {
		t.Fatal("pausing a queued scan should fail")
	}
	// Removing a queued scan never runs it.
	if err := m.Stop(ctx, scans[3].ID); err != nil {
		t.Fatal(err)
	}

	for _, s := range scans[:3] {
		waitStatus(t, m, s.ID, scan.StatusCompleted)
	}
	if s := waitStatus(t, m, scans[3].ID, scan.StatusStopped); s.Live {
		t.Fatal("stopped queued scan still live")
	}

	targets, err := m.Targets(ctx, p.ID)
	if err != nil || len(targets) != 4 {
		t.Fatalf("targets: %v %d", err, len(targets))
	}
	for _, tg := range targets {
		if tg.TargetURL == d.URL+"/" {
			if tg.LatestStatus != scan.StatusStopped || tg.EndpointCount != 0 {
				t.Errorf("delta: %+v", tg)
			}
		} else if tg.EndpointCount != 2 || tg.LatestStatus != scan.StatusCompleted {
			t.Errorf("target %s: %+v", tg.TargetURL, tg)
		}
	}

	// Endpoint filter by target returns only that target's endpoints.
	svc := endpoint.NewService(pool)
	q := url.Values{"target": {b.URL + "/"}}
	f, _ := endpoint.ParseFilter(p.ID, q)
	page, err := svc.List(ctx, f)
	if err != nil || page.Total != 2 {
		t.Fatalf("target filter: %v total=%d", err, page.Total)
	}
	for _, e := range page.Items {
		if !strings.HasPrefix(e.URL, b.URL) {
			t.Errorf("foreign endpoint %s", e.URL)
		}
	}
}
