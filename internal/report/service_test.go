package report_test

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"

	"wsw/internal/project"
	"wsw/internal/report"
	"wsw/internal/storage"
)

func TestFindingsWorkflow(t *testing.T) {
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
	p, _ := projects.Create(ctx, project.CreateInput{Name: "Report " + uuid.NewString()[:6]})
	other, _ := projects.Create(ctx, project.CreateInput{Name: "Other " + uuid.NewString()[:6]})
	defer projects.Delete(context.Background(), p.ID)
	defer projects.Delete(context.Background(), other.ID)

	runID := uuid.New()
	svc := report.NewService(pool, report.Sources{
		RepeaterRun: func(_ context.Context, id uuid.UUID) (uuid.UUID, report.Evidence, string, *uuid.UUID, error) {
			if id != runID {
				return other.ID, report.Evidence{}, "", nil, nil
			}
			ev := report.ExchangeEvidence("Repeater", "Repeater", "GET https://app.test/search?q='\r\nHost: app.test\r\n\r\n", 500,
				map[string][]string{"Content-Type": {"text/html"}}, "SQL syntax error near '''", false)
			return p.ID, ev, "https://app.test/search?q='", nil, nil
		},
	})

	// From a Repeater run with a catalog template.
	vt := "SQL Injection"
	f, err := svc.Create(ctx, p.ID, report.CreateInput{FromRepeaterRun: &runID, Input: report.Input{VulnType: &vt, ApplyTemplate: true}})
	if err != nil {
		t.Fatal(err)
	}
	if f.Seq != 1 || f.Title != "SQL Injection" || f.Severity != "critical" || f.CVSSScore == nil || *f.CVSSScore != 9.8 ||
		f.Affected != "https://app.test/search?q='" || len(f.Evidence) != 1 || !strings.Contains(f.Evidence[0].Content, "HTTP/1.1 500") {
		t.Fatalf("created: %+v", f)
	}
	// A source from another project is rejected.
	foreign := uuid.New()
	if _, err := svc.Create(ctx, p.ID, report.CreateInput{FromRepeaterRun: &foreign}); err == nil {
		t.Fatal("foreign source accepted")
	}

	// Second finding numbering, update, evidence, validation.
	title, sev, poc := "Reflected XSS in q", "medium", "1. Open `/search?q=<svg onload=alert(1)>`"
	f2, err := svc.Create(ctx, p.ID, report.CreateInput{Input: report.Input{Title: &title, Severity: &sev, PoC: &poc}})
	if err != nil || f2.Seq != 2 {
		t.Fatalf("second: %v %+v", err, f2)
	}
	st := "confirmed"
	if f2, err = svc.Update(ctx, f2.ID, report.Input{Status: &st}); err != nil || f2.Status != "confirmed" || f2.PoC != poc {
		t.Fatalf("update: %v %+v", err, f2)
	}
	if f2, err = svc.AddEvidence(ctx, f2.ID, report.EvidenceInput{Evidence: report.Evidence{Title: "Screenshot notes", Content: "alert fired"}}); err != nil || len(f2.Evidence) != 1 || f2.Evidence[0].Kind != "note" {
		t.Fatalf("evidence: %v %+v", err, f2.Evidence)
	}
	if _, err := svc.AddEvidence(ctx, f2.ID, report.EvidenceInput{}); err == nil {
		t.Fatal("empty evidence accepted")
	}
	bad := "huge"
	if _, err := svc.Update(ctx, f2.ID, report.Input{Severity: &bad}); err == nil {
		t.Fatal("invalid severity accepted")
	}

	// Settings default, then saved.
	s, err := svc.Settings(ctx, p.ID, p.Name)
	if err != nil || !strings.HasPrefix(s.Title, p.Name) || s.IDPrefix != "F" {
		t.Fatalf("default settings: %v %+v", err, s)
	}
	s.Client, s.IDPrefix, s.ExecutiveSummary = "Acme Corp", "ACME", "Testing went well."
	if _, err := svc.SaveSettings(ctx, p.ID, s); err != nil {
		t.Fatal(err)
	}
	s.IDPrefix = "bad prefix"
	if _, err := svc.SaveSettings(ctx, p.ID, s); err == nil {
		t.Fatal("invalid prefix accepted")
	}

	html, ct, err := svc.Generate(ctx, p.ID, report.ProjectInfo{Name: p.Name}, "html")
	if err != nil || !strings.HasPrefix(ct, "text/html") {
		t.Fatal(err)
	}
	h := string(html)
	for _, want := range []string{"ACME-001", "ACME-002", "Acme Corp", "Testing went well.", "&lt;svg onload=alert(1)&gt;", "SQL syntax error near &#39;&#39;&#39;"} {
		if !strings.Contains(h, want) {
			t.Errorf("report missing %q", want)
		}
	}
	if strings.Contains(h, "<svg onload") {
		t.Error("unescaped payload in report")
	}
	md, _, _ := svc.Generate(ctx, p.ID, report.ProjectInfo{Name: p.Name}, "md")
	if !strings.Contains(string(md), "| ACME-001 | SQL Injection | Critical | 9.8 | Open |") {
		t.Errorf("markdown summary row missing:\n%s", md)
	}

	if err := svc.Delete(ctx, f.ID); err != nil {
		t.Fatal(err)
	}
	list, _ := svc.List(ctx, p.ID)
	if len(list) != 1 {
		t.Fatalf("after delete: %d", len(list))
	}
}

func TestExchangeEvidencePrettyPrintsJSON(t *testing.T) {
	// Minified JSON body with a JSON content-type is re-indented.
	ev := report.ExchangeEvidence("resp", "repeater",
		"GET /api/products HTTP/1.1\r\nHost: t.example", 200,
		map[string][]string{"Content-Type": {"application/json; charset=utf-8"}},
		`{"status":"success","data":[{"id":1,"name":"Apple Juice"}]}`, false)
	if !strings.Contains(ev.Content, "{\n  \"status\": \"success\"") {
		t.Fatalf("JSON body not pretty-printed:\n%s", ev.Content)
	}
	if !strings.Contains(ev.Content, "    \"id\": 1") {
		t.Fatalf("nested JSON not indented:\n%s", ev.Content)
	}

	// Invalid JSON (even with a JSON content-type) is left untouched.
	bad := report.ExchangeEvidence("r", "repeater", "GET / HTTP/1.1", 200,
		map[string][]string{"Content-Type": {"application/json"}}, `{"a":`, false)
	if !strings.Contains(bad.Content, `{"a":`) || strings.Contains(bad.Content, "{\n") {
		t.Fatalf("invalid JSON should be unchanged:\n%s", bad.Content)
	}

	// Non-JSON body is left untouched.
	html := report.ExchangeEvidence("r", "repeater", "GET / HTTP/1.1", 200,
		map[string][]string{"Content-Type": {"text/html"}}, "<html>{not json}</html>", false)
	if !strings.Contains(html.Content, "<html>{not json}</html>") {
		t.Fatalf("html body should be unchanged:\n%s", html.Content)
	}

	// A JSON request body is pretty-printed too.
	rawReq := "POST /api/login HTTP/1.1\r\nHost: t.example\r\nContent-Type: application/json\r\n\r\n{\"email\":\"a@b.c\",\"password\":\"x\"}"
	withReq := report.ExchangeEvidence("req", "repeater", rawReq, 200,
		map[string][]string{"Content-Type": {"application/json"}}, `{"token":"abc"}`, false)
	if !strings.Contains(withReq.Content, "{\n  \"email\": \"a@b.c\"") {
		t.Fatalf("JSON request body not pretty-printed:\n%s", withReq.Content)
	}
	if !strings.Contains(withReq.Content, "POST /api/login HTTP/1.1") {
		t.Fatalf("request head should be preserved:\n%s", withReq.Content)
	}
}
