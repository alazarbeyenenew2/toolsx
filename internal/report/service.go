package report

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"wsw/internal/storage"
	"wsw/internal/storage/db"
)

var (
	ErrNotFound = errors.New("finding not found")
	ErrInvalid  = errors.New("invalid finding")
)

var (
	Severities = []string{"critical", "high", "medium", "low", "info"}
	Statuses   = []string{"open", "confirmed", "fixed", "accepted", "false_positive"}
)

const (
	maxTextField   = 200 << 10
	maxEvidence    = 50
	maxEvidenceLen = 256 << 10
	// maxImageLen bounds an image evidence data URL (~4.5 MB of image data).
	maxImageLen = 6 << 20
	// maxImagesTotal bounds all image evidence of one finding.
	maxImagesTotal = 24 << 20
)

// imageDataURL matches the only image evidence content accepted: a base64
// data URL of a raster format browsers render safely (no SVG).
var evidenceID = regexp.MustCompile(`^[a-z0-9]{1,32}$`)

func newEvidenceID() string { return strings.ReplaceAll(uuid.NewString(), "-", "")[:10] }

var imageDataURL = regexp.MustCompile(`^data:image/(png|jpeg|gif|webp);base64,[A-Za-z0-9+/]+={0,2}$`)

// IsImageDataURL reports whether s is acceptable image evidence content.
func IsImageDataURL(s string) bool { return len(s) <= maxImageLen && imageDataURL.MatchString(s) }

// Evidence is a block of supporting material (request, response, note).
type Evidence struct {
	// ID is a short stable id for image evidence, referenced from the PoC as
	// ![caption](evidence:ID). Assigned by the server when missing.
	ID      string `json:"id,omitempty"`
	Kind    string `json:"kind"` // exchange | request | response | note | image (Content is a data: URL)
	Title   string `json:"title"`
	Content string `json:"content"`
	Source  string `json:"source,omitempty"`
}

type Finding struct {
	ID          uuid.UUID  `json:"id"`
	ProjectID   uuid.UUID  `json:"project_id"`
	Seq         int32      `json:"seq"`
	Title       string     `json:"title"`
	VulnType    string     `json:"vuln_type"`
	Severity    string     `json:"severity"`
	CVSSVector  string     `json:"cvss_vector"`
	CVSSScore   *float32   `json:"cvss_score"`
	CWE         string     `json:"cwe"`
	OWASP       string     `json:"owasp"`
	Status      string     `json:"status"`
	Affected    string     `json:"affected"`
	EndpointID  *uuid.UUID `json:"endpoint_id"`
	Description string     `json:"description"`
	Impact      string     `json:"impact"`
	PoC         string     `json:"poc"`
	Remediation string     `json:"remediation"`
	References  string     `json:"references"`
	Evidence    []Evidence `json:"evidence"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

func fromRow(f db.Finding) Finding {
	out := Finding{ID: f.ID, ProjectID: f.ProjectID, Seq: f.Seq, Title: f.Title, VulnType: f.VulnType, Severity: f.Severity,
		CVSSVector: f.CvssVector, CWE: f.Cwe, OWASP: f.Owasp, Status: f.Status, Affected: f.Affected, Description: f.Description,
		Impact: f.Impact, PoC: f.Poc, Remediation: f.Remediation, References: f.Refs, CreatedAt: f.CreatedAt, UpdatedAt: f.UpdatedAt,
		Evidence: []Evidence{}}
	if f.CvssScore.Valid {
		v := f.CvssScore.Float32
		out.CVSSScore = &v
	}
	if f.EndpointID.Valid {
		id := uuid.UUID(f.EndpointID.Bytes)
		out.EndpointID = &id
	}
	_ = json.Unmarshal(f.Evidence, &out.Evidence)
	return out
}

// Input carries finding fields. On update, nil fields are left unchanged.
type Input struct {
	Title       *string     `json:"title"`
	VulnType    *string     `json:"vuln_type"`
	Severity    *string     `json:"severity"`
	CVSSVector  *string     `json:"cvss_vector"`
	CWE         *string     `json:"cwe"`
	OWASP       *string     `json:"owasp"`
	Status      *string     `json:"status"`
	Affected    *string     `json:"affected"`
	EndpointID  *uuid.UUID  `json:"endpoint_id"`
	Description *string     `json:"description"`
	Impact      *string     `json:"impact"`
	PoC         *string     `json:"poc"`
	Remediation *string     `json:"remediation"`
	References  *string     `json:"references"`
	Evidence    *[]Evidence `json:"evidence"`
	// ApplyTemplate fills empty fields from the catalog entry of VulnType.
	ApplyTemplate bool `json:"apply_template"`
}

// Sources resolve "add to report" origins into evidence.
type Sources struct {
	RepeaterRun func(ctx context.Context, id uuid.UUID) (projectID uuid.UUID, ev Evidence, url string, endpointID *uuid.UUID, err error)
	History     func(ctx context.Context, id uuid.UUID) (projectID uuid.UUID, ev Evidence, url string, endpointID *uuid.UUID, err error)
	Endpoint    func(ctx context.Context, id uuid.UUID) (projectID uuid.UUID, url string, err error)
}

type Service struct {
	pool    *pgxpool.Pool
	q       *db.Queries
	sources Sources
}

func NewService(pool *pgxpool.Pool, sources Sources) *Service {
	return &Service{pool: pool, q: db.New(pool), sources: sources}
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// apply merges in into f and validates the result.
func apply(f *Finding, in Input) error {
	set := func(dst *string, src *string) {
		if src != nil {
			*dst = *src
		}
	}
	set(&f.Title, in.Title)
	set(&f.VulnType, in.VulnType)
	set(&f.Severity, in.Severity)
	set(&f.CVSSVector, in.CVSSVector)
	set(&f.CWE, in.CWE)
	set(&f.OWASP, in.OWASP)
	set(&f.Status, in.Status)
	set(&f.Affected, in.Affected)
	set(&f.Description, in.Description)
	set(&f.Impact, in.Impact)
	set(&f.PoC, in.PoC)
	set(&f.Remediation, in.Remediation)
	set(&f.References, in.References)
	if in.EndpointID != nil {
		if *in.EndpointID == uuid.Nil {
			f.EndpointID = nil
		} else {
			id := *in.EndpointID
			f.EndpointID = &id
		}
	}
	if in.Evidence != nil {
		f.Evidence = *in.Evidence
	}
	if in.ApplyTemplate {
		if t, ok := FindVulnType(f.VulnType); ok {
			fill := func(dst *string, v string) {
				if strings.TrimSpace(*dst) == "" {
					*dst = v
				}
			}
			fill(&f.CWE, t.CWE)
			fill(&f.OWASP, t.OWASP)
			fill(&f.CVSSVector, t.CVSSVector)
			fill(&f.Description, t.Description)
			fill(&f.Impact, t.Impact)
			fill(&f.Remediation, t.Remediation)
			fill(&f.References, strings.Join(t.References, "\n"))
			if in.Severity == nil && t.Severity != "" {
				f.Severity = t.Severity
			}
			if strings.TrimSpace(f.Title) == "" || f.Title == "Untitled finding" {
				f.Title = t.Name
			}
		}
	}

	f.Title = strings.TrimSpace(f.Title)
	if f.Title == "" || len(f.Title) > 300 {
		return fmt.Errorf("%w: title is required (max 300 characters)", ErrInvalid)
	}
	if !contains(Severities, f.Severity) {
		return fmt.Errorf("%w: severity must be one of %s", ErrInvalid, strings.Join(Severities, ", "))
	}
	if !contains(Statuses, f.Status) {
		return fmt.Errorf("%w: status must be one of %s", ErrInvalid, strings.Join(Statuses, ", "))
	}
	for name, v := range map[string]string{"description": f.Description, "impact": f.Impact, "poc": f.PoC, "remediation": f.Remediation,
		"references": f.References, "affected": f.Affected} {
		if len(v) > maxTextField {
			return fmt.Errorf("%w: %s exceeds %d KB", ErrInvalid, name, maxTextField>>10)
		}
	}
	if len(f.Evidence) > maxEvidence {
		return fmt.Errorf("%w: at most %d evidence items", ErrInvalid, maxEvidence)
	}
	imagesTotal := 0
	for i, e := range f.Evidence {
		if e.Kind == "image" {
			if e.ID == "" {
				f.Evidence[i].ID = newEvidenceID()
			} else if !evidenceID.MatchString(e.ID) {
				return fmt.Errorf("%w: evidence %d has an invalid id", ErrInvalid, i+1)
			}
			if !IsImageDataURL(e.Content) {
				return fmt.Errorf("%w: evidence %d must be a PNG, JPEG, GIF or WebP image up to %d MB", ErrInvalid, i+1, maxImageLen>>20*3/4)
			}
			if imagesTotal += len(e.Content); imagesTotal > maxImagesTotal {
				return fmt.Errorf("%w: screenshots of one finding exceed %d MB in total", ErrInvalid, maxImagesTotal>>20*3/4)
			}
			continue
		}
		if len(e.Content) > maxEvidenceLen {
			return fmt.Errorf("%w: evidence %d exceeds %d KB", ErrInvalid, i+1, maxEvidenceLen>>10)
		}
		if e.Kind == "" {
			f.Evidence[i].Kind = "note"
		}
	}
	f.CVSSVector = strings.TrimSpace(f.CVSSVector)
	f.CVSSScore = nil
	if f.CVSSVector != "" {
		s, err := CVSSScore(f.CVSSVector)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		v := float32(s)
		f.CVSSScore = &v
	}
	return nil
}

func (f Finding) params() (pgtype.Float4, pgtype.UUID, []byte) {
	var score pgtype.Float4
	if f.CVSSScore != nil {
		score = pgtype.Float4{Float32: *f.CVSSScore, Valid: true}
	}
	var ep pgtype.UUID
	if f.EndpointID != nil {
		ep = storage.UUID(*f.EndpointID)
	}
	ev, _ := json.Marshal(f.Evidence)
	return score, ep, ev
}

// CreateInput may start from a Repeater run, a history entry or an endpoint.
type CreateInput struct {
	Input
	FromRepeaterRun *uuid.UUID `json:"from_repeater_run"`
	FromHistory     *uuid.UUID `json:"from_history"`
	FromEndpoint    *uuid.UUID `json:"from_endpoint"`
}

func (s *Service) Create(ctx context.Context, projectID uuid.UUID, in CreateInput) (Finding, error) {
	f := Finding{ProjectID: projectID, Title: "Untitled finding", Severity: "medium", Status: "open", Evidence: []Evidence{}}
	var origin func(context.Context, uuid.UUID) (uuid.UUID, Evidence, string, *uuid.UUID, error)
	var originID uuid.UUID
	switch {
	case in.FromRepeaterRun != nil:
		origin, originID = s.sources.RepeaterRun, *in.FromRepeaterRun
	case in.FromHistory != nil:
		origin, originID = s.sources.History, *in.FromHistory
	}
	if origin != nil {
		pid, ev, u, ep, err := origin(ctx, originID)
		if err != nil {
			return Finding{}, err
		}
		if pid != projectID {
			return Finding{}, fmt.Errorf("%w: source belongs to another project", ErrInvalid)
		}
		f.Evidence = append(f.Evidence, ev)
		f.Affected, f.EndpointID = u, ep
	}
	if in.FromEndpoint != nil {
		pid, u, err := s.sources.Endpoint(ctx, *in.FromEndpoint)
		if err != nil {
			return Finding{}, err
		}
		if pid != projectID {
			return Finding{}, fmt.Errorf("%w: endpoint belongs to another project", ErrInvalid)
		}
		id := *in.FromEndpoint
		f.Affected, f.EndpointID = u, &id
	}
	if err := apply(&f, in.Input); err != nil {
		return Finding{}, err
	}
	score, ep, ev := f.params()
	row, err := s.q.CreateFinding(ctx, db.CreateFindingParams{
		ID: uuid.New(), ProjectID: projectID, Title: f.Title, VulnType: f.VulnType, Severity: f.Severity, CvssVector: f.CVSSVector,
		CvssScore: score, Cwe: f.CWE, Owasp: f.OWASP, Status: f.Status, Affected: f.Affected, EndpointID: ep,
		Description: f.Description, Impact: f.Impact, Poc: f.PoC, Remediation: f.Remediation, Refs: f.References, Evidence: ev,
	})
	if err != nil {
		return Finding{}, err
	}
	return fromRow(row), nil
}

func (s *Service) Get(ctx context.Context, id uuid.UUID) (Finding, error) {
	r, err := s.q.GetFinding(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return Finding{}, ErrNotFound
	}
	if err != nil {
		return Finding{}, err
	}
	return fromRow(r), nil
}

func (s *Service) List(ctx context.Context, projectID uuid.UUID) ([]Finding, error) {
	rows, err := s.q.ListFindings(ctx, projectID)
	if err != nil {
		return nil, err
	}
	out := make([]Finding, len(rows))
	for i, r := range rows {
		out[i] = fromRow(r)
	}
	return out, nil
}

func (s *Service) Update(ctx context.Context, id uuid.UUID, in Input) (Finding, error) {
	f, err := s.Get(ctx, id)
	if err != nil {
		return Finding{}, err
	}
	if err := apply(&f, in); err != nil {
		return Finding{}, err
	}
	score, ep, ev := f.params()
	row, err := s.q.UpdateFinding(ctx, db.UpdateFindingParams{
		ID: id, Title: f.Title, VulnType: f.VulnType, Severity: f.Severity, CvssVector: f.CVSSVector, CvssScore: score,
		Cwe: f.CWE, Owasp: f.OWASP, Status: f.Status, Affected: f.Affected, EndpointID: ep, Description: f.Description,
		Impact: f.Impact, Poc: f.PoC, Remediation: f.Remediation, Refs: f.References, Evidence: ev,
	})
	if err != nil {
		return Finding{}, err
	}
	return fromRow(row), nil
}

func (s *Service) Delete(ctx context.Context, id uuid.UUID) error {
	n, err := s.q.DeleteFinding(ctx, id)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// AddEvidence appends evidence from a source or a manual block.
type EvidenceInput struct {
	FromRepeaterRun *uuid.UUID `json:"from_repeater_run"`
	FromHistory     *uuid.UUID `json:"from_history"`
	Evidence
}

func (s *Service) AddEvidence(ctx context.Context, id uuid.UUID, in EvidenceInput) (Finding, error) {
	f, err := s.Get(ctx, id)
	if err != nil {
		return Finding{}, err
	}
	ev := in.Evidence
	var src func(context.Context, uuid.UUID) (uuid.UUID, Evidence, string, *uuid.UUID, error)
	var sid uuid.UUID
	switch {
	case in.FromRepeaterRun != nil:
		src, sid = s.sources.RepeaterRun, *in.FromRepeaterRun
	case in.FromHistory != nil:
		src, sid = s.sources.History, *in.FromHistory
	}
	if src != nil {
		pid, e, _, _, err := src(ctx, sid)
		if err != nil {
			return Finding{}, err
		}
		if pid != f.ProjectID {
			return Finding{}, fmt.Errorf("%w: source belongs to another project", ErrInvalid)
		}
		ev = e
	} else if strings.TrimSpace(ev.Content) == "" {
		return Finding{}, fmt.Errorf("%w: evidence content is required", ErrInvalid)
	}
	list := append(f.Evidence, ev)
	return s.Update(ctx, id, Input{Evidence: &list})
}

// Settings are the report metadata of a project.
type Settings struct {
	Title            string    `json:"title"`
	Client           string    `json:"client"`
	PreparedBy       string    `json:"prepared_by"`
	StartDate        string    `json:"start_date"`
	EndDate          string    `json:"end_date"`
	Version          string    `json:"version"`
	Classification   string    `json:"classification"`
	IDPrefix         string    `json:"id_prefix"`
	ExecutiveSummary string    `json:"executive_summary"`
	Methodology      string    `json:"methodology"`
	ScopeNotes       string    `json:"scope_notes"`
	IncludeFixed     bool      `json:"include_fixed"`
	UpdatedAt        time.Time `json:"updated_at,omitzero"`
}

// DefaultMethodology is used when the tester has not written one.
const DefaultMethodology = `The assessment combined automated discovery with manual testing:

- **Reconnaissance and mapping**: the application was crawled within the authorised scope (HTML, JavaScript, forms, sitemaps, robots.txt and API specifications) and browser traffic was recorded through an intercepting proxy to build an inventory of endpoints.
- **Manual testing**: requests were intercepted, modified and replayed to test authentication, session management, access control, input handling and business logic, guided by the OWASP Web Security Testing Guide.
- **Validation**: every finding was reproduced manually; proof-of-concept steps and evidence are included for each.

Severity ratings use CVSS v3.1 base scores where applicable, adjusted by the tester for context.`

func (s *Service) Settings(ctx context.Context, projectID uuid.UUID, projectName string) (Settings, error) {
	r, err := s.q.GetReportSettings(ctx, projectID)
	if errors.Is(err, pgx.ErrNoRows) {
		return Settings{Title: projectName + " - Web Application Security Assessment", Version: "1.0",
			Classification: "Confidential", IDPrefix: "F", IncludeFixed: true}, nil
	}
	if err != nil {
		return Settings{}, err
	}
	return Settings{Title: r.Title, Client: r.Client, PreparedBy: r.PreparedBy, StartDate: r.StartDate, EndDate: r.EndDate,
		Version: r.Version, Classification: r.Classification, IDPrefix: r.IDPrefix, ExecutiveSummary: r.ExecutiveSummary,
		Methodology: r.Methodology, ScopeNotes: r.ScopeNotes, IncludeFixed: r.IncludeFixed, UpdatedAt: r.UpdatedAt}, nil
}

func (s *Service) SaveSettings(ctx context.Context, projectID uuid.UUID, in Settings) (Settings, error) {
	in.IDPrefix = strings.TrimSpace(in.IDPrefix)
	if in.IDPrefix == "" {
		in.IDPrefix = "F"
	}
	if len(in.IDPrefix) > 12 || strings.ContainsAny(in.IDPrefix, " <>&\"'") {
		return Settings{}, fmt.Errorf("%w: id prefix must be up to 12 characters without spaces", ErrInvalid)
	}
	for _, v := range []string{in.ExecutiveSummary, in.Methodology, in.ScopeNotes} {
		if len(v) > maxTextField {
			return Settings{}, fmt.Errorf("%w: text too long", ErrInvalid)
		}
	}
	r, err := s.q.UpsertReportSettings(ctx, db.UpsertReportSettingsParams{
		ProjectID: projectID, Title: in.Title, Client: in.Client, PreparedBy: in.PreparedBy, StartDate: in.StartDate,
		EndDate: in.EndDate, Version: in.Version, Classification: in.Classification, IDPrefix: in.IDPrefix,
		ExecutiveSummary: in.ExecutiveSummary, Methodology: in.Methodology, ScopeNotes: in.ScopeNotes, IncludeFixed: in.IncludeFixed,
	})
	if err != nil {
		return Settings{}, err
	}
	in.UpdatedAt = r.UpdatedAt
	return in, nil
}

// MaxEvidenceBody bounds the response body copied into evidence.
const MaxEvidenceBody = 16 << 10

// ExchangeEvidence formats a request/response pair as one evidence block.
func ExchangeEvidence(title, source, rawRequest string, status int, headers map[string][]string, body string, truncated bool) Evidence {
	var b strings.Builder
	req := prettyRawMessageBody(strings.ReplaceAll(rawRequest, "\r\n", "\n"))
	b.WriteString(strings.TrimRight(req, "\n"))
	b.WriteString("\n\n")
	if status > 0 {
		fmt.Fprintf(&b, "HTTP/1.1 %d\n", status)
		keys := make([]string, 0, len(headers))
		for k := range headers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			for _, v := range headers[k] {
				fmt.Fprintf(&b, "%s: %s\n", k, v)
			}
		}
		b.WriteString("\n")
		body = prettyJSONBody(body, headers)
		if len(body) > MaxEvidenceBody {
			body, truncated = body[:MaxEvidenceBody], true
		}
		b.WriteString(body)
		if truncated {
			b.WriteString("\n[… response body truncated …]")
		}
	} else {
		b.WriteString("(no response)")
	}
	return Evidence{Kind: "exchange", Title: title, Content: b.String(), Source: source}
}

// prettyJSONBody re-indents a JSON response body so it reads cleanly in the
// report. It only reformats when the body is valid JSON (by Content-Type or by
// shape); anything else is returned unchanged.
func prettyJSONBody(body string, headers map[string][]string) string {
	if !looksJSON(body, headers) {
		return body
	}
	var out bytes.Buffer
	if err := json.Indent(&out, []byte(body), "", "  "); err != nil {
		return body
	}
	return out.String()
}

func looksJSON(body string, headers map[string][]string) bool {
	for k, v := range headers {
		if strings.EqualFold(k, "Content-Type") && len(v) > 0 {
			if strings.Contains(strings.ToLower(v[0]), "json") {
				return true
			}
			break
		}
	}
	return looksJSONBody(body)
}

func looksJSONBody(body string) bool {
	t := strings.TrimSpace(body)
	return strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")
}

// prettyRawMessageBody pretty-prints a JSON body inside a full raw HTTP message
// (head, blank line, body) — used for request bodies. The head and any
// non-JSON (or invalid-JSON) body are returned unchanged. Input uses \n.
func prettyRawMessageBody(raw string) string {
	i := strings.Index(raw, "\n\n")
	if i < 0 {
		return raw
	}
	head, body := raw[:i], raw[i+2:]
	if strings.TrimSpace(body) == "" || !headIsJSON(head, body) {
		return raw
	}
	var out bytes.Buffer
	if err := json.Indent(&out, []byte(body), "", "  "); err != nil {
		return raw
	}
	return head + "\n\n" + out.String()
}

func headIsJSON(head, body string) bool {
	for _, line := range strings.Split(head, "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "Content-Type") {
			if strings.Contains(strings.ToLower(v), "json") {
				return true
			}
			break
		}
	}
	return looksJSONBody(body)
}
