package repeater_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"

	"wsw/internal/endpoint"
	"wsw/internal/extractor"
	"wsw/internal/history"
	"wsw/internal/normalize"
	"wsw/internal/project"
	"wsw/internal/proxy"
	"wsw/internal/repeater"
	"wsw/internal/spider"
	"wsw/internal/storage"
)

func TestRepeaterEndToEnd(t *testing.T) {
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

	var lastBody, lastCT string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		lastBody, lastCT = string(b), r.Header.Get("Content-Type")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"method":%q,"path":%q}`, r.Method, r.URL.Path)
	}))
	defer up.Close()
	upHost := up.Listener.Addr().String()

	projects := project.NewService(pool)
	p, err := projects.Create(ctx, project.CreateInput{Name: "rep-" + uuid.NewString()[:8], Scopes: []project.ScopeInput{{Host: upHost}}})
	if err != nil {
		t.Fatal(err)
	}
	defer projects.Delete(context.Background(), p.ID)

	// An endpoint with a POST form, as the spider would record it.
	store := storage.NewSpiderStore(pool, p.ID)
	r, _ := normalize.Parse(up.URL+"/login", normalize.DefaultOptions())
	epID, _, err := store.RecordDiscovery(ctx, uuid.Nil, spider.Discovery{Method: "POST", URL: r, HasBody: true, Source: "form"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RecordForm(ctx, epID, up.URL+"/", extractor.Form{Action: "/login", Method: "POST", ContentType: "application/x-www-form-urlencoded",
		Fields: []extractor.Field{{Name: "user", Type: "text"}, {Name: "role", Type: "select", Options: []string{"viewer", "admin"}}}}); err != nil {
		t.Fatal(err)
	}

	hist := history.NewService(pool)
	endpoints := endpoint.NewService(pool)
	ca, _ := proxy.OpenCA(t.TempDir())
	px := proxy.New(proxy.Options{CA: ca, Recorder: hist, Inventory: storage.NewProxyInventory(pool), AllowPrivateNetworks: true,
		Scope: func(context.Context, uuid.UUID) (*proxy.HostMatcher, error) {
			return proxy.NewHostMatcher([]string{upHost}), nil
		}})
	svc := repeater.NewService(pool, px, repeater.Sources{
		History:   hist.Request,
		Endpoint:  endpoints.RawRequest,
		Intercept: func(uuid.UUID) (string, error) { return "", proxy.ErrPendingNotFound },
	})

	// From endpoint: method, URL and a form body pre-filled.
	tab, err := svc.Create(ctx, p.ID, repeater.CreateInput{FromEndpoint: &epID})
	if err != nil {
		t.Fatal(err)
	}
	if tab.Origin != "endpoint" || tab.Name != "POST /login" || !strings.HasPrefix(tab.RawRequest, "POST "+up.URL+"/login HTTP/1.1") ||
		!strings.HasSuffix(tab.RawRequest, "role=viewer&user=") {
		t.Fatalf("tab from endpoint: %+v\n%s", tab, tab.RawRequest)
	}

	run, err := svc.Send(ctx, tab.ID, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if run.Status == nil || *run.Status != 200 || lastBody != "role=viewer&user=" || lastCT != "application/x-www-form-urlencoded" ||
		run.ResponseBody == nil || !strings.Contains(run.ResponseBody.Data, `"method":"POST"`) {
		t.Fatalf("send: %+v body=%q", run, lastBody)
	}

	// Edited send to a brand-new URL: saved to the tab, added to the
	// inventory with source repeater, not to HTTP history.
	edited := strings.Replace(tab.RawRequest, "/login", "/api/admin/users", 1)
	edited = strings.Replace(edited, "role=viewer", "role=admin", 1)
	run2, err := svc.Send(ctx, tab.ID, &edited, nil)
	if err != nil || lastBody != "role=admin&user=" {
		t.Fatalf("edited send: %v %q", err, lastBody)
	}
	tabs, _ := svc.List(ctx, p.ID)
	if len(tabs) != 1 || tabs[0].RawRequest != edited || tabs[0].RunCount != 2 {
		t.Fatalf("tab not updated: %+v", tabs)
	}
	f, _ := endpoint.ParseFilter(p.ID, url.Values{"source": {"repeater"}})
	page, err := endpoints.List(ctx, f)
	// Both endpoints were sent from Repeater; the new URL was created by it.
	var created *endpoint.Endpoint
	for i := range page.Items {
		if page.Items[i].Path == "/api/admin/users" {
			created = &page.Items[i]
		}
	}
	if err != nil || page.Total != 2 || created == nil || created.Source != "repeater" || created.ObservationCount != 1 ||
		run2.EndpointID == nil || *run2.EndpointID != created.ID {
		t.Fatalf("repeater discovery not in inventory: %v %+v", err, page)
	}
	hp, _ := hist.List(ctx, history.Filter{ProjectID: p.ID, Page: 1, Limit: 10})
	if hp.Total != 0 {
		t.Fatalf("repeater sends leaked into HTTP history: %d", hp.Total)
	}

	runs, err := svc.Runs(ctx, tab.ID)
	if err != nil || len(runs) != 2 || runs[0].ID != run2.ID || runs[0].ResponseBody != nil {
		t.Fatalf("runs list: %v %+v", err, runs)
	}
	full, err := svc.Run(ctx, run.ID)
	if err != nil || full.ResponseBody == nil {
		t.Fatalf("run detail: %v", err)
	}

	// From history: a replayable proxy exchange.
	ex := &proxy.Exchange{ID: uuid.New(), ProjectID: p.ID, Source: "proxy", Method: "GET", URL: up.URL + "/profile?id=3",
		Host: upHost, Status: 200, RequestHeaders: http.Header{"X-Test": {"1"}}}
	if err := hist.SaveExchange(ctx, ex); err != nil {
		t.Fatal(err)
	}
	ht, err := svc.Create(ctx, p.ID, repeater.CreateInput{FromHistory: &ex.ID})
	if err != nil || ht.Origin != "history" || !strings.Contains(ht.RawRequest, "X-Test: 1") || ht.Name != "GET /profile" {
		t.Fatalf("tab from history: %v %+v", err, ht)
	}
	// A tunnelled entry cannot be repeated.
	tun := &proxy.Exchange{ID: uuid.New(), ProjectID: p.ID, Source: "proxy", Method: "CONNECT", URL: "https://x:443", Tunneled: true}
	_ = hist.SaveExchange(ctx, tun)
	if _, err := svc.Create(ctx, p.ID, repeater.CreateInput{FromHistory: &tun.ID}); err == nil {
		t.Fatal("tunnelled entry accepted")
	}

	// Manual tab, rename, invalid send, delete.
	mt, err := svc.Create(ctx, p.ID, repeater.CreateInput{})
	if err != nil || mt.Origin != "manual" || mt.Position != 2 {
		t.Fatalf("manual tab: %v %+v", err, mt)
	}
	name := "Probe"
	if u, err := svc.Update(ctx, mt.ID, repeater.UpdateInput{Name: &name}); err != nil || u.Name != "Probe" {
		t.Fatal("rename failed")
	}
	bad := "garbage"
	if _, err := svc.Send(ctx, mt.ID, &bad, nil); err == nil {
		t.Fatal("invalid request sent")
	}
	if err := svc.Delete(ctx, mt.ID); err != nil {
		t.Fatal(err)
	}
	if err := svc.Delete(ctx, mt.ID); err == nil {
		t.Fatal("double delete")
	}
}
