package report

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func score(f float32) *float32 { return &f }

func sample() []Finding {
	return []Finding{
		{ID: uuid.New(), Seq: 1, Title: "Missing security headers", Severity: "low", Status: "open", Description: "Headers missing."},
		{ID: uuid.New(), Seq: 2, Title: `Stored XSS in <comment> "body"`, Severity: "high", Status: "confirmed", CVSSScore: score(7.6),
			CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:L/A:N", CWE: "CWE-79", VulnType: "Cross-Site Scripting (Stored)",
			Affected:    "https://app.test/comments\nhttps://app.test/admin/review",
			Description: "Payload `<script>alert(1)</script>` is stored.\n\n**Bold** and https://owasp.org/x.",
			PoC:         "1. Log in as user\n2. Post the payload:\n```\n<img src=x onerror=alert(document.domain)>\n```\n3. Open the admin page",
			Evidence:    []Evidence{{Kind: "exchange", Title: "Request </pre><script>alert(2)</script>", Content: "POST /comments HTTP/1.1\r\n\r\nbody=<script>alert(3)</script>"}},
			References:  "https://cheatsheetseries.owasp.org/x\njavascript:alert(4)"},
		{ID: uuid.New(), Seq: 3, Title: "SQL injection in search", Severity: "critical", Status: "open", CVSSScore: score(9.8)},
		{ID: uuid.New(), Seq: 4, Title: "Old issue", Severity: "high", Status: "fixed", CVSSScore: score(8.0)},
		{ID: uuid.New(), Seq: 5, Title: "Not real", Severity: "critical", Status: "false_positive"},
	}
}

func TestBuildDataOrdersAndFilters(t *testing.T) {
	s := Settings{Title: "Acme Assessment", IDPrefix: "ACME", IncludeFixed: true, Client: "Acme"}
	d := BuildData(s, ProjectInfo{Name: "acme"}, sample(), time.Now())
	var refs []string
	for _, f := range d.Findings {
		refs = append(refs, f.Ref)
	}
	if strings.Join(refs, ",") != "ACME-003,ACME-004,ACME-002,ACME-001" {
		t.Fatalf("order (critical, then high by CVSS, then low; false positive excluded): %v", refs)
	}
	if d.OverallRisk != "Critical" || d.Counts["high"] != 2 || d.Total != 4 {
		t.Fatalf("counts: %+v risk=%s", d.Counts, d.OverallRisk)
	}
	if !strings.Contains(d.AutoSummary, "4 findings (1 critical, 2 high, 1 low)") {
		t.Errorf("summary: %s", d.AutoSummary)
	}
	s.IncludeFixed = false
	if BuildData(s, ProjectInfo{}, sample(), time.Now()).Total != 3 {
		t.Error("fixed finding not excluded")
	}
	if empty := BuildData(s, ProjectInfo{Name: "x"}, nil, time.Now()); empty.OverallRisk != "None" || !strings.Contains(empty.AutoSummary, "did not identify") {
		t.Errorf("empty report: %+v", empty)
	}
}

func TestHTMLReportEscapesFindingContent(t *testing.T) {
	d := BuildData(Settings{Title: `Report <b>"x"</b>`, IDPrefix: "F", IncludeFixed: true, Classification: "Confidential"}, ProjectInfo{Name: "p", Scope: []string{"app.test"}}, sample(), time.Now())
	b, err := HTML(d)
	if err != nil {
		t.Fatal(err)
	}
	h := string(b)
	for _, bad := range []string{"<script>alert", "<img src=x", "<comment>", `href="javascript:`, "</pre><script>"} {
		if strings.Contains(h, bad) {
			t.Errorf("unescaped content in report: %q", bad)
		}
	}
	for _, want := range []string{
		"&lt;script&gt;alert(1)&lt;/script&gt;", "&lt;img src=x onerror=alert(document.domain)&gt;", "<strong>Bold</strong>",
		`<a href="https://owasp.org/x" rel="noopener noreferrer">https://owasp.org/x</a>.`, "<ol>", "<pre><code>",
		"F-003", "CVSS v3.1", "CWE-79", "Content-Security-Policy", "Overall risk: Critical", "background:var(--critical)",
		"<code>https://app.test/admin/review</code>",
	} {
		if !strings.Contains(h, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(h, "ZgotmplZ") {
		t.Error("template sanitiser rejected a value (ZgotmplZ)")
	}
}

func TestMarkdownReport(t *testing.T) {
	d := BuildData(Settings{Title: "T", IDPrefix: "F", IncludeFixed: true, Version: "1.0"}, ProjectInfo{Name: "p", Targets: []string{"https://app.test/"}}, sample(), time.Now())
	md := string(Markdown(d))
	for _, want := range []string{"# T", "## 1. Executive summary", "| F-003 | SQL injection in search | Critical | 9.8 | Open |",
		"### F-002 Stored XSS in <comment> \"body\"", "(CVSS 7.6, `CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:L/A:N`)", "```http", "- https://app.test/"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q", want)
		}
	}
}

func TestRenderMarkdownSubset(t *testing.T) {
	got := string(RenderMarkdown("# Title\nline one\nline two\n\n- a `x<y`\n- **b**\n\n```\n<raw>\n```"))
	want := "<h4>Title</h4>\n<p>line one\nline two</p>\n<ul>\n<li>a <code>x&lt;y</code></li>\n<li><strong>b</strong></li>\n</ul>\n<pre><code>&lt;raw&gt;</code></pre>\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestApplyValidatesAndTemplates(t *testing.T) {
	f := Finding{Title: "Untitled finding", Severity: "medium", Status: "open"}
	vt := "SQL Injection"
	if err := apply(&f, Input{VulnType: &vt, ApplyTemplate: true}); err != nil {
		t.Fatal(err)
	}
	if f.Title != "SQL Injection" || f.CWE != "CWE-89" || f.Severity != "critical" || f.CVSSScore == nil || *f.CVSSScore != 9.8 || f.Remediation == "" {
		t.Fatalf("template not applied: %+v", f)
	}
	// Existing text is not overwritten by a template.
	desc := "My own words"
	f2 := Finding{Title: "x", Severity: "low", Status: "open", Description: desc}
	sev := "high"
	_ = apply(&f2, Input{VulnType: &vt, Severity: &sev, ApplyTemplate: true})
	if f2.Description != desc || f2.Severity != "high" {
		t.Fatalf("template overwrote user input: %+v", f2)
	}
	bad := []Input{
		{Severity: ptr("severe")}, {Status: ptr("done")}, {Title: ptr("  ")}, {CVSSVector: ptr("CVSS:3.1/AV:N")},
	}
	for i, in := range bad {
		g := Finding{Title: "x", Severity: "low", Status: "open"}
		if err := apply(&g, in); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	clear := ""
	g := Finding{Title: "x", Severity: "low", Status: "open", CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
	_ = apply(&g, Input{})
	if g.CVSSScore == nil {
		t.Fatal("score not computed")
	}
	_ = apply(&g, Input{CVSSVector: &clear})
	if g.CVSSScore != nil {
		t.Fatal("score not cleared with vector")
	}
}

func ptr(s string) *string { return &s }

func TestImageEvidence(t *testing.T) {
	png := "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
	f := Finding{ID: uuid.New(), Seq: 1, Title: "XSS", Severity: "high", Status: "open", Evidence: []Evidence{
		{Kind: "image", Title: `Alert "popup"`, Content: png},
		{Kind: "image", Title: "bad", Content: `data:image/svg+xml;base64,PHN2Zz4=`},
	}}
	d := BuildData(Settings{IDPrefix: "F", IncludeFixed: true}, ProjectInfo{}, []Finding{f}, time.Now())
	b, err := HTML(d)
	if err != nil {
		t.Fatal(err)
	}
	h := string(b)
	if !strings.Contains(h, `<img src="`+strings.ReplaceAll(png, "+", "&#43;")+`" alt="Alert &#34;popup&#34;">`) || strings.Count(h, "<img") != 1 {
		t.Error("png screenshot not embedded exactly once")
	}
	if strings.Contains(h, "svg+xml") || strings.Contains(h, "ZgotmplZ") {
		t.Error("unsafe image rendered")
	}
	if md := string(Markdown(d)); !strings.Contains(md, "![Alert \"popup\"]("+png+")") || strings.Contains(md, "svg+xml") {
		t.Errorf("markdown image: %s", md)
	}

	ok := f
	ok.Evidence = f.Evidence[:1]
	if err := apply(&ok, Input{}); err != nil {
		t.Fatalf("valid image rejected: %v", err)
	}
	for _, c := range []string{"data:image/svg+xml;base64,PHN2Zz4=", "javascript:alert(1)", "data:image/png;base64,<script>", "data:image/png;base64," + strings.Repeat("A", maxImageLen)} {
		bad := f
		bad.Evidence = []Evidence{{Kind: "image", Content: c}}
		if err := apply(&bad, Input{}); err == nil {
			t.Errorf("accepted image %.40q", c)
		}
	}
}

func TestPoCInlineScreenshots(t *testing.T) {
	png := "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
	f := Finding{ID: uuid.New(), Seq: 1, Title: "XSS", Severity: "high", Status: "open",
		PoC: "1. Open the page\n![Alert <b>fired</b>](evidence:abc123)\n2. Check the cookie\n![gone](evidence:missing)\n![x](evidence:other)",
		Evidence: []Evidence{
			{ID: "abc123", Kind: "image", Title: "Alert", Content: png},
			{ID: "other", Kind: "image", Title: "Listed shot", Content: png},
			{Kind: "note", Title: "Note", Content: "hello"},
		}}
	// "other" is referenced too, so only the note stays in the Evidence list.
	d := BuildData(Settings{IDPrefix: "F", IncludeFixed: true}, ProjectInfo{}, []Finding{f}, time.Now())
	if n := len(d.Findings[0].EvidenceList); n != 1 || d.Findings[0].EvidenceList[0].Kind != "note" {
		t.Fatalf("evidence list: %+v", d.Findings[0].EvidenceList)
	}
	b, err := HTML(d)
	if err != nil {
		t.Fatal(err)
	}
	h := string(b)
	if !strings.Contains(h, `<ol>
<li>Open the page<figure class="shot"><img src="`+png+`" alt="Alert &lt;b&gt;fired&lt;/b&gt;"><figcaption>Alert &lt;b&gt;fired&lt;/b&gt;</figcaption></figure>
</li>
<li>Check the cookie`) {
		i := strings.Index(h, "<ol>")
		t.Errorf("inline screenshot not inside step 1: %.600s", h[max(i, 0):])
	}
	if strings.Contains(h, "evidence:") || strings.Contains(h, "<b>fired") {
		t.Error("raw reference or unescaped caption rendered")
	}
	md := string(Markdown(d))
	if !strings.Contains(md, "![Alert <b>fired</b>]("+png+")") || strings.Contains(md, "evidence:missing") || strings.Contains(md, "Listed shot") {
		t.Errorf("markdown poc: %s", md)
	}
	// Plain markdown fields leave references as text.
	if strings.Contains(string(RenderMarkdown("![a](evidence:abc123)")), "<img") {
		t.Error("description rendered a screenshot")
	}
	// Server assigns ids to images.
	g := Finding{Title: "x", Severity: "low", Status: "open", Evidence: []Evidence{{Kind: "image", Content: png}}}
	if err := apply(&g, Input{}); err != nil || !evidenceID.MatchString(g.Evidence[0].ID) {
		t.Fatalf("id not assigned: %v %+v", err, g.Evidence[0].ID)
	}
	g.Evidence[0].ID = "Bad-ID"
	if err := apply(&g, Input{}); err == nil {
		t.Error("invalid id accepted")
	}
}
