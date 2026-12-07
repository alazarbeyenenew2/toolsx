package report

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
)

// ProjectInfo is the project context included in a report.
type ProjectInfo struct {
	Name         string   `json:"name"`
	Description  string   `json:"description"`
	Scope        []string `json:"scope"`
	Targets      []string `json:"targets"`
	Endpoints    int64    `json:"endpoints"`
	APIEndpoints int64    `json:"api_endpoints"`
	Webpages     int64    `json:"webpages"`
	ScanCount    int64    `json:"scans"`
	HistoryHosts []string `json:"history_hosts"`
}

var severityRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

var severityLabel = map[string]string{"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Informational"}

var statusLabel = map[string]string{"open": "Open", "confirmed": "Confirmed", "fixed": "Fixed", "accepted": "Risk accepted", "false_positive": "False positive"}

// ReportFinding is a finding prepared for rendering.
type ReportFinding struct {
	Finding
	Ref           string   `json:"ref"`
	SeverityLabel string   `json:"severity_label"`
	StatusLabel   string   `json:"status_label"`
	AffectedList  []string `json:"affected_list"`
	ReferenceList []string `json:"reference_list"`
	// EvidenceList is the evidence shown in the Evidence section: screenshots
	// placed inline in the PoC are left out so they are not shown twice.
	EvidenceList []Evidence `json:"-"`
}

// rePoCImage matches a screenshot reference on its own line in the PoC.
var rePoCImage = regexp.MustCompile(`^!\[([^\]\n]*)\]\(evidence:([a-z0-9]{1,32})\)$`)

// imageIndex maps image evidence ids to their evidence.
func imageIndex(ev []Evidence) map[string]Evidence {
	m := map[string]Evidence{}
	for _, e := range ev {
		if e.Kind == "image" && e.ID != "" && IsImageDataURL(e.Content) {
			m[e.ID] = e
		}
	}
	return m
}

// pocImageRefs returns the ids of screenshots referenced in a PoC.
func pocImageRefs(poc string) map[string]bool {
	refs := map[string]bool{}
	for _, l := range strings.Split(poc, "\n") {
		if m := rePoCImage.FindStringSubmatch(strings.TrimSpace(l)); m != nil {
			refs[m[2]] = true
		}
	}
	return refs
}

// Data is everything a report template needs.
type Data struct {
	Settings     Settings        `json:"settings"`
	Project      ProjectInfo     `json:"project"`
	Findings     []ReportFinding `json:"findings"`
	Counts       map[string]int  `json:"counts"`
	Total        int             `json:"total"`
	OverallRisk  string          `json:"overall_risk"`
	GeneratedAt  time.Time       `json:"generated_at"`
	AutoSummary  string          `json:"auto_summary"`
	SeverityRows []SeverityRow   `json:"-"`
	Max          int             `json:"-"`
}

type SeverityRow struct {
	Key, Label, Range, Meaning string
	Count                      int
}

func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// BuildData selects and orders findings for the report. False positives
// are always excluded; fixed findings follow the include_fixed setting.
func BuildData(settings Settings, info ProjectInfo, findings []Finding, now time.Time) Data {
	if settings.Methodology == "" {
		settings.Methodology = DefaultMethodology
	}
	d := Data{Settings: settings, Project: info, Counts: map[string]int{}, GeneratedAt: now.UTC()}
	var sel []Finding
	for _, f := range findings {
		if f.Status == "false_positive" || (f.Status == "fixed" && !settings.IncludeFixed) {
			continue
		}
		sel = append(sel, f)
	}
	sort.SliceStable(sel, func(i, j int) bool {
		a, b := sel[i], sel[j]
		if severityRank[a.Severity] != severityRank[b.Severity] {
			return severityRank[a.Severity] < severityRank[b.Severity]
		}
		as, bs := float32(-1), float32(-1)
		if a.CVSSScore != nil {
			as = *a.CVSSScore
		}
		if b.CVSSScore != nil {
			bs = *b.CVSSScore
		}
		if as != bs {
			return as > bs
		}
		return a.Seq < b.Seq
	})
	for _, f := range sel {
		d.Counts[f.Severity]++
		inline, listed := pocImageRefs(f.PoC), []Evidence{}
		for _, e := range f.Evidence {
			if !(e.Kind == "image" && inline[e.ID]) {
				listed = append(listed, e)
			}
		}
		d.Findings = append(d.Findings, ReportFinding{
			Finding: f, Ref: fmt.Sprintf("%s-%03d", settings.IDPrefix, f.Seq),
			SeverityLabel: severityLabel[f.Severity], StatusLabel: statusLabel[f.Status],
			AffectedList: lines(f.Affected), ReferenceList: lines(f.References), EvidenceList: listed,
		})
	}
	d.Total = len(d.Findings)
	d.OverallRisk = "None"
	for _, s := range Severities {
		if d.Counts[s] > 0 {
			d.OverallRisk = severityLabel[s]
			break
		}
	}
	meaning := map[string]string{
		"critical": "Directly exploitable; leads to full compromise of the application or its data. Fix immediately.",
		"high":     "Significant impact on confidentiality, integrity or availability. Fix as a priority.",
		"medium":   "Exploitable under specific conditions or with limited impact. Plan remediation.",
		"low":      "Minor impact or hard to exploit. Address as part of regular maintenance.",
		"info":     "No direct security impact; good practice or hardening recommendation.",
	}
	ranges := map[string]string{"critical": "9.0 - 10.0", "high": "7.0 - 8.9", "medium": "4.0 - 6.9", "low": "0.1 - 3.9", "info": "0.0"}
	for _, s := range Severities {
		d.SeverityRows = append(d.SeverityRows, SeverityRow{Key: s, Label: severityLabel[s], Range: ranges[s], Meaning: meaning[s], Count: d.Counts[s]})
		if d.Counts[s] > d.Max {
			d.Max = d.Counts[s]
		}
	}
	d.AutoSummary = autoSummary(d)
	return d
}

func autoSummary(d Data) string {
	target := d.Settings.Client
	if target == "" {
		target = d.Project.Name
	}
	if d.Total == 0 {
		return fmt.Sprintf("The assessment of %s did not identify reportable security issues within the tested scope.", target)
	}
	var parts []string
	for _, s := range Severities {
		if n := d.Counts[s]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, strings.ToLower(severityLabel[s])))
		}
	}
	plural := "s"
	if d.Total == 1 {
		plural = ""
	}
	return fmt.Sprintf("The assessment of %s identified %d finding%s (%s). The overall risk rating is **%s**, driven by the most severe finding. Detailed descriptions, proof-of-concept steps and remediation guidance follow for each issue.",
		target, d.Total, plural, strings.Join(parts, ", "), d.OverallRisk)
}

// ---- Safe Markdown subset -------------------------------------------------

var (
	reCode = regexp.MustCompile("`([^`]+)`")
	reBold = regexp.MustCompile(`\*\*([^*]+)\*\*`)
	reLink = regexp.MustCompile(`https?://[^\s<>"']+`)
)

// inline formats already-escaped text.
func inline(escaped string) string {
	// Protect code spans from further formatting.
	var spans []string
	out := reCode.ReplaceAllStringFunc(escaped, func(m string) string {
		spans = append(spans, "<code>"+m[1:len(m)-1]+"</code>")
		return fmt.Sprintf("\x00%d\x00", len(spans)-1)
	})
	out = reBold.ReplaceAllString(out, "<strong>$1</strong>")
	out = reLink.ReplaceAllStringFunc(out, func(u string) string {
		trail := ""
		for len(u) > 0 && strings.ContainsRune(".,;:)", rune(u[len(u)-1])) {
			trail = u[len(u)-1:] + trail
			u = u[:len(u)-1]
		}
		return `<a href="` + u + `" rel="noopener noreferrer">` + u + `</a>` + trail
	})
	for i, s := range spans {
		out = strings.Replace(out, fmt.Sprintf("\x00%d\x00", i), s, 1)
	}
	return out
}

var reOrdered = regexp.MustCompile(`^\d+[.)]\s+`)

// RenderMarkdown converts a small Markdown subset to HTML. All text is
// HTML-escaped before formatting, so payloads in findings stay inert.
// Supported: paragraphs, ``` fenced code, #-### headings, - / 1. lists,
// `code`, **bold** and bare http(s) links.
func RenderMarkdown(src string) template.HTML { return renderMarkdown(src, nil) }

// RenderPoC renders a PoC, placing referenced screenshots
// (![caption](evidence:ID) on their own line) inline.
func RenderPoC(src string, ev []Evidence) template.HTML { return renderMarkdown(src, imageIndex(ev)) }

func renderMarkdown(src string, images map[string]Evidence) template.HTML {
	var b strings.Builder
	ls := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	var para []string
	list, liOpen := "", false
	closeLi := func() {
		if liOpen {
			b.WriteString("</li>\n")
			liOpen = false
		}
	}
	flushPara := func() {
		if len(para) > 0 {
			b.WriteString("<p>" + inline(html.EscapeString(strings.Join(para, "\n"))) + "</p>\n")
			para = nil
		}
	}
	closeList := func() {
		closeLi()
		if list != "" {
			b.WriteString("</" + list + ">\n")
			list = ""
		}
	}
	for i := 0; i < len(ls); i++ {
		l := ls[i]
		t := strings.TrimSpace(l)
		switch {
		case images != nil && rePoCImage.MatchString(t):
			// A screenshot stays inside the list item it follows, so numbering
			// of the steps continues after it.
			flushPara()
			m := rePoCImage.FindStringSubmatch(t)
			e, ok := images[m[2]]
			if !ok {
				continue // screenshot removed from the evidence
			}
			caption := m[1]
			if caption == "" {
				caption = e.Title
			}
			b.WriteString(`<figure class="shot"><img src="` + e.Content + `" alt="` + html.EscapeString(caption) + `">`)
			if caption != "" {
				b.WriteString("<figcaption>" + html.EscapeString(caption) + "</figcaption>")
			}
			b.WriteString("</figure>\n")
		case strings.HasPrefix(t, "```"):
			flushPara()
			closeList()
			var code []string
			for i++; i < len(ls) && !strings.HasPrefix(strings.TrimSpace(ls[i]), "```"); i++ {
				code = append(code, ls[i])
			}
			b.WriteString("<pre><code>" + html.EscapeString(strings.Join(code, "\n")) + "</code></pre>\n")
		case t == "":
			flushPara()
			closeList()
		case strings.HasPrefix(t, "#"):
			flushPara()
			closeList()
			level := len(t) - len(strings.TrimLeft(t, "#"))
			if level > 3 {
				level = 3
			}
			b.WriteString(fmt.Sprintf("<h%d>%s</h%d>\n", level+3, inline(html.EscapeString(strings.TrimSpace(strings.TrimLeft(t, "#")))), level+3))
		case strings.HasPrefix(t, "- ") || strings.HasPrefix(t, "* "):
			flushPara()
			if list != "ul" {
				closeList()
				b.WriteString("<ul>\n")
				list = "ul"
			}
			closeLi()
			b.WriteString("<li>" + inline(html.EscapeString(strings.TrimSpace(t[2:]))))
			liOpen = true
		case reOrdered.MatchString(t):
			flushPara()
			if list != "ol" {
				closeList()
				b.WriteString("<ol>\n")
				list = "ol"
			}
			closeLi()
			b.WriteString("<li>" + inline(html.EscapeString(reOrdered.ReplaceAllString(t, ""))))
			liOpen = true
		default:
			closeList()
			para = append(para, strings.TrimRightFunc(l, unicode.IsSpace))
		}
	}
	flushPara()
	closeList()
	return template.HTML(b.String()) //nolint:gosec // built from escaped text only
}

//go:embed report.html.tmpl
var reportTemplate string

var tmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"md":  RenderMarkdown,
	"poc": RenderPoC,
	"pct": func(n, max int) int {
		if max == 0 {
			return 0
		}
		return n * 100 / max
	},
	"date": func(t time.Time) string { return t.Format("2 January 2006") },
	"score": func(f *float32) string {
		if f == nil {
			return "—"
		}
		return fmt.Sprintf("%.1f", *f)
	},
	"inc": func(i int) int { return i + 1 },
	// imgsrc passes a validated image data URL through html/template, which
	// otherwise rewrites data: URLs to "#ZgotmplZ".
	"imgsrc": func(s string) template.URL {
		if IsImageDataURL(s) {
			return template.URL(s) //nolint:gosec // validated base64 raster image
		}
		return ""
	},
}).Parse(reportTemplate))

// HTML renders a self-contained, printable report.
func HTML(d Data) ([]byte, error) {
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, d); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// markdownPoC replaces screenshot references with embedded data URLs and
// drops references to screenshots that no longer exist.
func markdownPoC(poc string, ev []Evidence) string {
	images := imageIndex(ev)
	ls := strings.Split(poc, "\n")
	out := ls[:0]
	for _, l := range ls {
		if m := rePoCImage.FindStringSubmatch(strings.TrimSpace(l)); m != nil {
			e, ok := images[m[2]]
			if !ok {
				continue
			}
			caption := m[1]
			if caption == "" {
				caption = e.Title
			}
			indent := l[:len(l)-len(strings.TrimLeft(l, " \t"))]
			l = indent + "![" + strings.NewReplacer("[", "(", "]", ")").Replace(caption) + "](" + e.Content + ")"
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

// Markdown renders the report as Markdown (for editing elsewhere).
func Markdown(d Data) []byte {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	w("# %s\n\n", d.Settings.Title)
	if d.Settings.Client != "" {
		w("**Client:** %s  \n", d.Settings.Client)
	}
	if d.Settings.PreparedBy != "" {
		w("**Prepared by:** %s  \n", d.Settings.PreparedBy)
	}
	if d.Settings.StartDate != "" || d.Settings.EndDate != "" {
		w("**Assessment period:** %s – %s  \n", d.Settings.StartDate, d.Settings.EndDate)
	}
	w("**Version:** %s  \n**Classification:** %s  \n**Generated:** %s\n\n", d.Settings.Version, d.Settings.Classification, d.GeneratedAt.Format("2006-01-02 15:04 UTC"))
	w("## 1. Executive summary\n\n%s\n\n", d.AutoSummary)
	if d.Settings.ExecutiveSummary != "" {
		w("%s\n\n", d.Settings.ExecutiveSummary)
	}
	w("| Severity | Count |\n|---|---|\n")
	for _, r := range d.SeverityRows {
		w("| %s | %d |\n", r.Label, r.Count)
	}
	w("\n## 2. Scope and methodology\n\n")
	if len(d.Project.Scope) > 0 {
		w("**In scope:** %s\n\n", strings.Join(d.Project.Scope, ", "))
	}
	if len(d.Project.Targets) > 0 {
		w("**Targets tested:**\n\n")
		for _, t := range d.Project.Targets {
			w("- %s\n", t)
		}
		w("\n")
	}
	if d.Settings.ScopeNotes != "" {
		w("%s\n\n", d.Settings.ScopeNotes)
	}
	w("%s\n\n", d.Settings.Methodology)
	w("## 3. Summary of findings\n\n| ID | Title | Severity | CVSS | Status |\n|---|---|---|---|---|\n")
	for _, f := range d.Findings {
		sc := "—"
		if f.CVSSScore != nil {
			sc = fmt.Sprintf("%.1f", *f.CVSSScore)
		}
		w("| %s | %s | %s | %s | %s |\n", f.Ref, mdCell(f.Title), f.SeverityLabel, sc, f.StatusLabel)
	}
	w("\n## 4. Detailed findings\n\n")
	for _, f := range d.Findings {
		w("### %s %s\n\n", f.Ref, f.Title)
		w("- **Severity:** %s", f.SeverityLabel)
		if f.CVSSScore != nil {
			w(" (CVSS %.1f, `%s`)", *f.CVSSScore, f.CVSSVector)
		}
		w("\n- **Status:** %s\n", f.StatusLabel)
		if f.VulnType != "" {
			w("- **Type:** %s\n", f.VulnType)
		}
		if f.CWE != "" || f.OWASP != "" {
			w("- **Classification:** %s\n", strings.Trim(strings.Join([]string{f.CWE, f.OWASP}, " · "), " ·"))
		}
		if len(f.AffectedList) > 0 {
			w("- **Affected:**\n")
			for _, a := range f.AffectedList {
				w("  - `%s`\n", a)
			}
		}
		section := func(title, body string) {
			if strings.TrimSpace(body) != "" {
				w("\n#### %s\n\n%s\n", title, body)
			}
		}
		section("Description", f.Description)
		section("Impact", f.Impact)
		section("Steps to reproduce / proof of concept", markdownPoC(f.PoC, f.Evidence))
		if len(f.EvidenceList) > 0 {
			w("\n#### Evidence\n")
			for i, e := range f.EvidenceList {
				if e.Kind == "image" {
					if IsImageDataURL(e.Content) {
						alt := strings.NewReplacer("[", "(", "]", ")", "\n", " ").Replace(e.Title)
						w("\n**Evidence %d: %s**\n\n![%s](%s)\n", i+1, e.Title, alt, e.Content)
					}
					continue
				}
				w("\n**Evidence %d: %s**\n\n```http\n%s\n```\n", i+1, e.Title, strings.ReplaceAll(e.Content, "```", "` ` `"))
			}
		}
		section("Remediation", f.Remediation)
		if len(f.ReferenceList) > 0 {
			w("\n#### References\n\n")
			for _, r := range f.ReferenceList {
				w("- %s\n", r)
			}
		}
		w("\n")
	}
	return []byte(b.String())
}

func mdCell(s string) string { return strings.NewReplacer("|", `\|`, "\n", " ").Replace(s) }

// JSON exports the report data.
func JSON(d Data) ([]byte, error) { return json.MarshalIndent(d, "", "  ") }

// Generate builds the report for a project in the requested format.
func (s *Service) Generate(ctx context.Context, projectID uuid.UUID, info ProjectInfo, format string) ([]byte, string, error) {
	settings, err := s.Settings(ctx, projectID, info.Name)
	if err != nil {
		return nil, "", err
	}
	findings, err := s.List(ctx, projectID)
	if err != nil {
		return nil, "", err
	}
	d := BuildData(settings, info, findings, time.Now())
	switch format {
	case "md", "markdown":
		return Markdown(d), "text/markdown; charset=utf-8", nil
	case "json":
		b, err := JSON(d)
		return b, "application/json", err
	default:
		b, err := HTML(d)
		return b, "text/html; charset=utf-8", err
	}
}
