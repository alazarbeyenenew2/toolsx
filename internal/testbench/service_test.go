package testbench

import (
	"context"
	"os"
	"testing"

	"github.com/google/uuid"

	"wsw/internal/project"
	"wsw/internal/storage"
)

func TestParseRequestLine(t *testing.T) {
	cases := []struct{ raw, method, url string }{
		{"GET https://t.example/a?x=1 HTTP/1.1\r\nHost: t.example\r\n\r\n", "GET", "https://t.example/a?x=1"},
		{"POST /login HTTP/1.1\nHost: app.test\n\n", "POST", "https://app.test/login"},
		{"GET /bare HTTP/1.1\n\n", "GET", "/bare"},
		{"", "", ""},
	}
	for _, c := range cases {
		m, u := parseRequestLine(c.raw)
		if m != c.method || u != c.url {
			t.Errorf("parse %q = (%q,%q), want (%q,%q)", c.raw, m, u, c.method, c.url)
		}
	}
}

func TestCleanVulns(t *testing.T) {
	got := cleanVulns([]string{" XSS ", "xss", "", "SQLi", "SQLi"})
	if len(got) != 2 || got[0] != "XSS" || got[1] != "SQLi" {
		t.Fatalf("cleanVulns = %v, want [XSS SQLi]", got)
	}
}

func TestServiceCRUD(t *testing.T) {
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
	p, err := ps.Create(ctx, project.CreateInput{Name: "tb-" + uuid.NewString()[:8]})
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Delete(context.Background(), p.ID)

	svc := NewService(pool, Sources{})
	raw := "GET https://t.example/users?id=1 HTTP/1.1\r\nHost: t.example\r\n\r\n"
	it, err := svc.Create(ctx, p.ID, CreateInput{Raw: raw, Vulns: []string{"IDOR / BOLA", "idor / bola"}, Severity: "bogus", Status: ""})
	if err != nil {
		t.Fatal(err)
	}
	if it.Method != "GET" || it.URL != "https://t.example/users?id=1" {
		t.Errorf("parsed method/url wrong: %q %q", it.Method, it.URL)
	}
	if len(it.Vulns) != 1 || it.Severity != "medium" || it.Status != "open" || it.Origin != "manual" {
		t.Errorf("defaults/clean wrong: vulns=%v sev=%q status=%q origin=%q", it.Vulns, it.Severity, it.Status, it.Origin)
	}

	list, err := svc.List(ctx, p.ID)
	if err != nil || len(list) != 1 {
		t.Fatalf("list = %d items, %v", len(list), err)
	}

	st, sev := "confirmed", "high"
	note := "verified"
	upd, err := svc.Update(ctx, it.ID, UpdateInput{Status: &st, Severity: &sev, Note: &note, Vulns: &[]string{"SQL Injection"}})
	if err != nil {
		t.Fatal(err)
	}
	if upd.Status != "confirmed" || upd.Severity != "high" || upd.Note != "verified" || len(upd.Vulns) != 1 || upd.Vulns[0] != "SQL Injection" {
		t.Errorf("update not applied: %+v", upd)
	}

	if err := svc.Delete(ctx, it.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Get(ctx, it.ID); err != ErrNotFound {
		t.Errorf("get after delete = %v, want ErrNotFound", err)
	}
}
