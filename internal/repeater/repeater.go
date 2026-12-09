// Package repeater manages Repeater tabs: editable raw requests that can be
// sent repeatedly, each send stored as a run.
package repeater

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"wsw/internal/proxy"
	"wsw/internal/storage"
	"wsw/internal/storage/db"
)

const (
	MaxTabsPerProject = 100
	KeepRuns          = 50
	MaxRawBytes       = 4 << 20
)

var (
	ErrNotFound    = errors.New("repeater tab not found")
	ErrRunNotFound = errors.New("repeater run not found")
	ErrInvalid     = errors.New("invalid repeater request")
	ErrTooManyTabs = errors.New("too many repeater tabs in this project (close some first)")
)

// Sender sends raw requests (implemented by *proxy.Proxy).
type Sender interface {
	Send(ctx context.Context, projectID uuid.UUID, raw string, o proxy.SendOptions) (*proxy.Exchange, error)
}

// Sources resolve "send to Repeater" origins into raw requests.
type Sources struct {
	History   func(ctx context.Context, id uuid.UUID) (projectID uuid.UUID, raw string, err error)
	Endpoint  func(ctx context.Context, id uuid.UUID) (projectID uuid.UUID, raw string, err error)
	Intercept func(id uuid.UUID) (raw string, err error)
}

type Service struct {
	q       *db.Queries
	sender  Sender
	sources Sources
}

func NewService(pool *pgxpool.Pool, sender Sender, sources Sources) *Service {
	return &Service{q: db.New(pool), sender: sender, sources: sources}
}

type Tab struct {
	ID              uuid.UUID `json:"id"`
	ProjectID       uuid.UUID `json:"project_id"`
	Name            string    `json:"name"`
	RawRequest      string    `json:"raw_request"`
	FollowRedirects bool      `json:"follow_redirects"`
	Origin          string    `json:"origin"`
	Position        int32     `json:"position"`
	RunCount        int64     `json:"run_count"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

func tabFrom(t db.RepeaterTab) Tab {
	return Tab{ID: t.ID, ProjectID: t.ProjectID, Name: t.Name, RawRequest: t.RawRequest, FollowRedirects: t.FollowRedirects,
		Origin: t.Origin, Position: t.Position, CreatedAt: t.CreatedAt, UpdatedAt: t.UpdatedAt}
}

// Body is a response body as text, or base64 when binary.
type Body struct {
	Encoding  string `json:"encoding"`
	Data      string `json:"data"`
	Truncated bool   `json:"truncated"`
}

type Run struct {
	ID              uuid.UUID       `json:"id"`
	TabID           uuid.UUID       `json:"tab_id"`
	RawRequest      string          `json:"raw_request"`
	FinalURL        string          `json:"final_url"`
	Redirects       int32           `json:"redirects"`
	Status          *int32          `json:"status"`
	ResponseHeaders json.RawMessage `json:"response_headers"`
	ResponseBody    *Body           `json:"response_body,omitempty"`
	ResponseSize    int64           `json:"response_size"`
	DurationMs      int32           `json:"duration_ms"`
	Error           string          `json:"error"`
	EndpointID      *uuid.UUID      `json:"endpoint_id"`
	CreatedAt       time.Time       `json:"created_at"`
}

func runFrom(r db.RepeaterRun, withBody bool) Run {
	out := Run{ID: r.ID, TabID: r.TabID, RawRequest: r.RawRequest, FinalURL: r.FinalUrl, Redirects: r.Redirects,
		ResponseHeaders: r.ResponseHeaders, ResponseSize: r.ResponseSize, DurationMs: r.DurationMs, Error: r.Error, CreatedAt: r.CreatedAt}
	if r.Status.Valid {
		v := r.Status.Int32
		out.Status = &v
	}
	if r.EndpointID.Valid {
		id := uuid.UUID(r.EndpointID.Bytes)
		out.EndpointID = &id
	}
	if withBody {
		b := Body{Encoding: "text", Data: string(r.ResponseBody), Truncated: r.ResponseBodyTruncated}
		if !proxy.IsText(r.ResponseBody) {
			b = Body{Encoding: "base64", Data: base64.StdEncoding.EncodeToString(r.ResponseBody), Truncated: r.ResponseBodyTruncated}
		}
		out.ResponseBody = &b
	}
	return out
}

// CreateInput: at most one origin may be set; otherwise Raw (or empty).
type CreateInput struct {
	Name            string     `json:"name"`
	Raw             string     `json:"raw"`
	FromHistory     *uuid.UUID `json:"from_history"`
	FromEndpoint    *uuid.UUID `json:"from_endpoint"`
	FromIntercept   *uuid.UUID `json:"from_intercept"`
	FollowRedirects bool       `json:"follow_redirects"`
}

const blank = "GET https://example.com/ HTTP/1.1\r\nUser-Agent: ToolsX-Repeater\r\nAccept: */*\r\n\r\n"

func (s *Service) Create(ctx context.Context, projectID uuid.UUID, in CreateInput) (Tab, error) {
	raw, origin := in.Raw, "manual"
	n := 0
	for _, p := range []*uuid.UUID{in.FromHistory, in.FromEndpoint, in.FromIntercept} {
		if p != nil {
			n++
		}
	}
	if n > 1 {
		return Tab{}, fmt.Errorf("%w: choose one origin", ErrInvalid)
	}
	switch {
	case in.FromHistory != nil:
		pid, r, err := s.sources.History(ctx, *in.FromHistory)
		if err != nil {
			return Tab{}, err
		}
		if pid != projectID {
			return Tab{}, fmt.Errorf("%w: history entry belongs to another project", ErrInvalid)
		}
		raw, origin = r, "history"
	case in.FromEndpoint != nil:
		pid, r, err := s.sources.Endpoint(ctx, *in.FromEndpoint)
		if err != nil {
			return Tab{}, err
		}
		if pid != projectID {
			return Tab{}, fmt.Errorf("%w: endpoint belongs to another project", ErrInvalid)
		}
		raw, origin = r, "endpoint"
	case in.FromIntercept != nil:
		r, err := s.sources.Intercept(*in.FromIntercept)
		if err != nil {
			return Tab{}, err
		}
		raw, origin = r, "intercept"
	case raw == "":
		raw = blank
	}
	if len(raw) > MaxRawBytes {
		return Tab{}, fmt.Errorf("%w: request larger than %d MB", ErrInvalid, MaxRawBytes>>20)
	}
	tabs, err := s.q.ListRepeaterTabs(ctx, projectID)
	if err != nil {
		return Tab{}, err
	}
	if len(tabs) >= MaxTabsPerProject {
		return Tab{}, ErrTooManyTabs
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = DefaultName(raw)
	}
	t, err := s.q.CreateRepeaterTab(ctx, db.CreateRepeaterTabParams{
		ID: uuid.New(), ProjectID: projectID, Name: truncate(name, 80), RawRequest: raw, FollowRedirects: in.FollowRedirects, Origin: origin,
	})
	if err != nil {
		return Tab{}, err
	}
	return tabFrom(t), nil
}

// DefaultName derives "METHOD /path" from the request line.
func DefaultName(raw string) string {
	line, _, _ := strings.Cut(raw, "\n")
	f := strings.Fields(line)
	if len(f) < 2 {
		return "New request"
	}
	target := f[1]
	if u, err := url.Parse(target); err == nil && u.Path != "" {
		target = u.Path
	}
	return truncate(f[0]+" "+target, 60)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

func (s *Service) List(ctx context.Context, projectID uuid.UUID) ([]Tab, error) {
	rows, err := s.q.ListRepeaterTabs(ctx, projectID)
	if err != nil {
		return nil, err
	}
	out := make([]Tab, len(rows))
	for i, r := range rows {
		out[i] = Tab{ID: r.ID, ProjectID: r.ProjectID, Name: r.Name, RawRequest: r.RawRequest, FollowRedirects: r.FollowRedirects,
			Origin: r.Origin, Position: r.Position, RunCount: r.RunCount, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
	}
	return out, nil
}

func (s *Service) get(ctx context.Context, id uuid.UUID) (db.RepeaterTab, error) {
	t, err := s.q.GetRepeaterTab(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return t, ErrNotFound
	}
	return t, err
}

// UpdateInput changes only the fields that are set.
type UpdateInput struct {
	Name            *string `json:"name"`
	RawRequest      *string `json:"raw_request"`
	FollowRedirects *bool   `json:"follow_redirects"`
	Position        *int32  `json:"position"`
}

func (s *Service) Update(ctx context.Context, id uuid.UUID, in UpdateInput) (Tab, error) {
	t, err := s.get(ctx, id)
	if err != nil {
		return Tab{}, err
	}
	if in.Name != nil {
		n := strings.TrimSpace(*in.Name)
		if n == "" {
			return Tab{}, fmt.Errorf("%w: name is required", ErrInvalid)
		}
		t.Name = truncate(n, 80)
	}
	if in.RawRequest != nil {
		if len(*in.RawRequest) > MaxRawBytes {
			return Tab{}, fmt.Errorf("%w: request too large", ErrInvalid)
		}
		t.RawRequest = *in.RawRequest
	}
	if in.FollowRedirects != nil {
		t.FollowRedirects = *in.FollowRedirects
	}
	if in.Position != nil {
		t.Position = *in.Position
	}
	u, err := s.q.UpdateRepeaterTab(ctx, db.UpdateRepeaterTabParams{ID: id, Name: t.Name, RawRequest: t.RawRequest,
		FollowRedirects: t.FollowRedirects, Position: t.Position})
	if err != nil {
		return Tab{}, err
	}
	return tabFrom(u), nil
}

func (s *Service) Delete(ctx context.Context, id uuid.UUID) error {
	n, err := s.q.DeleteRepeaterTab(ctx, id)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// Send saves raw (if given) to the tab, sends it and records the run.
func (s *Service) Send(ctx context.Context, tabID uuid.UUID, raw *string, follow *bool) (Run, error) {
	t, err := s.get(ctx, tabID)
	if err != nil {
		return Run{}, err
	}
	if raw != nil || follow != nil {
		up, err := s.Update(ctx, tabID, UpdateInput{RawRequest: raw, FollowRedirects: follow})
		if err != nil {
			return Run{}, err
		}
		t.RawRequest, t.FollowRedirects = up.RawRequest, up.FollowRedirects
	}
	if _, err := proxy.ParseRequest(t.RawRequest); err != nil {
		return Run{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	ex, err := s.sender.Send(ctx, t.ProjectID, t.RawRequest, proxy.SendOptions{
		Source: "repeater", FollowRedirects: t.FollowRedirects, SkipHistory: true,
	})
	if err != nil {
		return Run{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	hdr, _ := json.Marshal(nonNil(ex.ResponseHeaders))
	var status pgtype.Int4
	if ex.Status > 0 {
		status = pgtype.Int4{Int32: int32(ex.Status), Valid: true}
	}
	var ep pgtype.UUID
	if ex.EndpointID != nil {
		ep = storage.UUID(*ex.EndpointID)
	}
	body := ex.ResponseBody
	if body == nil {
		body = []byte{}
	}
	r, err := s.q.InsertRepeaterRun(ctx, db.InsertRepeaterRunParams{
		ID: uuid.New(), TabID: tabID, RawRequest: t.RawRequest, FinalUrl: ex.FinalURL, Redirects: int32(ex.Redirects),
		Status: status, ResponseHeaders: hdr, ResponseBody: body, ResponseBodyTruncated: ex.ResponseBodyTruncated,
		ResponseSize: ex.ResponseSize, DurationMs: int32(ex.Duration.Milliseconds()), Error: ex.Error, EndpointID: ep,
	})
	if err != nil {
		return Run{}, err
	}
	_ = s.q.PruneRepeaterRuns(ctx, db.PruneRepeaterRunsParams{TabID: tabID, Keep: KeepRuns})
	return runFrom(r, true), nil
}

func nonNil(h http.Header) http.Header {
	if h == nil {
		return http.Header{}
	}
	return h
}

// Runs lists a tab's runs (newest first, without bodies).
func (s *Service) Runs(ctx context.Context, tabID uuid.UUID) ([]Run, error) {
	if _, err := s.get(ctx, tabID); err != nil {
		return nil, err
	}
	rows, err := s.q.ListRepeaterRuns(ctx, db.ListRepeaterRunsParams{TabID: tabID, Limit: KeepRuns})
	if err != nil {
		return nil, err
	}
	out := make([]Run, len(rows))
	for i, r := range rows {
		out[i] = runFrom(db.RepeaterRun{ID: r.ID, TabID: r.TabID, RawRequest: r.RawRequest, FinalUrl: r.FinalUrl, Redirects: r.Redirects,
			Status: r.Status, ResponseHeaders: r.ResponseHeaders, ResponseBodyTruncated: r.ResponseBodyTruncated, ResponseSize: r.ResponseSize,
			DurationMs: r.DurationMs, Error: r.Error, EndpointID: r.EndpointID, CreatedAt: r.CreatedAt}, false)
	}
	return out, nil
}

// Run returns one run with its body.
func (s *Service) Run(ctx context.Context, id uuid.UUID) (Run, error) {
	r, err := s.q.GetRepeaterRun(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return Run{}, ErrRunNotFound
	}
	if err != nil {
		return Run{}, err
	}
	return runFrom(r, true), nil
}

// RunWithProject returns a run together with the project of its tab.
func (s *Service) RunWithProject(ctx context.Context, id uuid.UUID) (Run, uuid.UUID, error) {
	r, err := s.Run(ctx, id)
	if err != nil {
		return Run{}, uuid.Nil, err
	}
	t, err := s.get(ctx, r.TabID)
	if err != nil {
		return Run{}, uuid.Nil, err
	}
	return r, t.ProjectID, nil
}
