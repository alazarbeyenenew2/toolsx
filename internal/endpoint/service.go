package endpoint

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"wsw/internal/classifier"
	"wsw/internal/storage/db"
)

var (
	ErrNotFound        = errors.New("endpoint not found")
	ErrInvalidOverride = errors.New("invalid classification")
)

// Endpoint is the API representation of an inventory entry.
type Endpoint struct {
	ID               uuid.UUID  `json:"id"`
	ProjectID        uuid.UUID  `json:"project_id"`
	Method           string     `json:"method"`
	MethodInferred   bool       `json:"method_inferred"`
	URL              string     `json:"url"`
	Scheme           string     `json:"scheme"`
	Host             string     `json:"host"`
	Path             string     `json:"path"`
	Query            string     `json:"query"`
	HasQuery         bool       `json:"has_query"`
	HasBody          bool       `json:"has_body"`
	Type             string     `json:"type"`
	DetectedType     string     `json:"detected_type"`
	TypeOverridden   bool       `json:"type_overridden"`
	Confidence       float32    `json:"confidence"`
	AuthStatus       string     `json:"auth_status"`
	Status           *int32     `json:"status"`
	ContentType      string     `json:"content_type"`
	RequestSize      *int64     `json:"request_size"`
	ResponseSize     *int64     `json:"response_size"`
	DurationMs       *int32     `json:"duration_ms"`
	RedirectURL      string     `json:"redirect_url"`
	Error            string     `json:"error"`
	ObservationCount int32      `json:"observation_count"`
	Source           string     `json:"source"`
	DiscoveredAt     time.Time  `json:"discovered_at"`
	LastObservedAt   *time.Time `json:"last_observed_at"`
}

// FromRow converts a database row.
func FromRow(e db.Endpoint) Endpoint {
	out := Endpoint{
		ID: e.ID, ProjectID: e.ProjectID, Method: e.Method, MethodInferred: e.MethodInferred,
		URL: e.NormalizedUrl, Scheme: e.Scheme, Host: e.Host, Path: e.Path, Query: e.Query,
		HasQuery: e.HasQuery, HasBody: e.HasBody, Type: e.Classification, DetectedType: e.Classification,
		Confidence: e.ClassificationConfidence, AuthStatus: e.AuthStatus, ContentType: e.LastContentType,
		RedirectURL: e.LastRedirectUrl, Error: e.LastError, ObservationCount: e.ObservationCount,
		Source: e.FirstSource, DiscoveredAt: e.CreatedAt, LastObservedAt: e.LastObservedAt,
	}
	if e.ClassificationOverride.Valid {
		out.Type = e.ClassificationOverride.String
		out.TypeOverridden = true
	}
	if e.LastStatusCode.Valid {
		v := e.LastStatusCode.Int32
		out.Status = &v
	}
	if e.LastRequestSize.Valid {
		v := e.LastRequestSize.Int64
		out.RequestSize = &v
	}
	if e.LastResponseSize.Valid {
		v := e.LastResponseSize.Int64
		out.ResponseSize = &v
	}
	if e.LastResponseTimeMs.Valid {
		v := e.LastResponseTimeMs.Int32
		out.DurationMs = &v
	}
	return out
}

// Page is a paginated result.
type Page struct {
	Items []Endpoint `json:"items"`
	Total int64      `json:"total"`
	Page  int        `json:"page"`
	Limit int        `json:"limit"`
}

// Service implements inventory queries.
type Service struct {
	pool *pgxpool.Pool
	q    *db.Queries
}

func NewService(pool *pgxpool.Pool) *Service { return &Service{pool: pool, q: db.New(pool)} }

const selectCols = `e.id, e.project_id, e.method, e.method_inferred, e.normalized_url, e.scheme, e.host, e.path,
 e.query, e.has_query, e.has_body, e.classification, e.classification_confidence, e.classification_override,
 e.auth_status, e.last_status_code, e.last_content_type, e.last_request_size, e.last_response_size,
 e.last_response_time_ms, e.last_redirect_url, e.last_error, e.observation_count, e.first_source,
 e.last_observed_at, e.created_at, e.updated_at`

func scanEndpoint(row pgx.CollectableRow) (db.Endpoint, error) {
	var e db.Endpoint
	err := row.Scan(&e.ID, &e.ProjectID, &e.Method, &e.MethodInferred, &e.NormalizedUrl, &e.Scheme, &e.Host, &e.Path,
		&e.Query, &e.HasQuery, &e.HasBody, &e.Classification, &e.ClassificationConfidence, &e.ClassificationOverride,
		&e.AuthStatus, &e.LastStatusCode, &e.LastContentType, &e.LastRequestSize, &e.LastResponseSize,
		&e.LastResponseTimeMs, &e.LastRedirectUrl, &e.LastError, &e.ObservationCount, &e.FirstSource,
		&e.LastObservedAt, &e.CreatedAt, &e.UpdatedAt)
	return e, err
}

// List returns one page of endpoints matching f.
func (s *Service) List(ctx context.Context, f Filter) (Page, error) {
	where, args := f.where()
	var total int64
	if err := s.pool.QueryRow(ctx, "SELECT count(*) FROM endpoints e WHERE "+where, args...).Scan(&total); err != nil {
		return Page{}, err
	}
	offset := (f.Page - 1) * f.Limit
	sql := fmt.Sprintf("SELECT %s FROM endpoints e WHERE %s ORDER BY %s LIMIT %d OFFSET %d", selectCols, where, f.orderBy(), f.Limit, offset)
	rows, err := s.pool.Query(ctx, sql, args...)
	if err != nil {
		return Page{}, err
	}
	list, err := pgx.CollectRows(rows, scanEndpoint)
	if err != nil {
		return Page{}, err
	}
	items := make([]Endpoint, len(list))
	for i, e := range list {
		items[i] = FromRow(e)
	}
	return Page{Items: items, Total: total, Page: f.Page, Limit: f.Limit}, nil
}

// MaxExportRows bounds exports.
const MaxExportRows = 100000

// Export streams all endpoints matching f (ignoring pagination) as CSV or JSON.
func (s *Service) Export(ctx context.Context, f Filter, format string, w io.Writer) error {
	where, args := f.where()
	sql := fmt.Sprintf("SELECT %s FROM endpoints e WHERE %s ORDER BY %s LIMIT %d", selectCols, where, f.orderBy(), MaxExportRows)
	rows, err := s.pool.Query(ctx, sql, args...)
	if err != nil {
		return err
	}
	list, err := pgx.CollectRows(rows, scanEndpoint)
	if err != nil {
		return err
	}
	if format == "json" {
		items := make([]Endpoint, len(list))
		for i, e := range list {
			items[i] = FromRow(e)
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(items)
	}
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"method", "url", "type", "confidence", "status", "content_type", "request_size", "response_size", "duration_ms", "source", "auth_status", "discovered_at", "last_observed_at"})
	for _, row := range list {
		e := FromRow(row)
		obs := ""
		if e.LastObservedAt != nil {
			obs = e.LastObservedAt.Format(time.RFC3339)
		}
		_ = cw.Write([]string{e.Method, csvSafe(e.URL), e.Type, strconv.FormatFloat(float64(e.Confidence), 'f', 2, 32),
			ptrStr(e.Status), csvSafe(e.ContentType), ptrStr(e.RequestSize), ptrStr(e.ResponseSize), ptrStr(e.DurationMs),
			e.Source, e.AuthStatus, e.DiscoveredAt.Format(time.RFC3339), obs})
	}
	cw.Flush()
	return cw.Error()
}

// csvSafe neutralises spreadsheet formula injection from crawled data.
func csvSafe(s string) string {
	if s != "" && (s[0] == '=' || s[0] == '+' || s[0] == '-' || s[0] == '@' || s[0] == '\t' || s[0] == '\r') {
		return "'" + s
	}
	return s
}

func ptrStr[T int32 | int64](p *T) string {
	if p == nil {
		return ""
	}
	return strconv.FormatInt(int64(*p), 10)
}

// Detail bundles everything shown in the endpoint detail panel.
type Detail struct {
	Endpoint          Endpoint               `json:"endpoint"`
	Sources           []db.EndpointSource    `json:"sources"`
	Parameters        []db.EndpointParameter `json:"parameters"`
	Forms             []FormDetail           `json:"forms"`
	LatestObservation *Observation           `json:"latest_observation"`
}

type FormDetail struct {
	db.Form
	Fields []FieldDetail `json:"fields"`
}

type FieldDetail struct {
	Name     string          `json:"name"`
	Type     string          `json:"type"`
	Required bool            `json:"required"`
	Options  json.RawMessage `json:"options"`
}

// Observation is the API form of one HTTP exchange.
type Observation struct {
	ID              uuid.UUID       `json:"id"`
	ScanID          *uuid.UUID      `json:"scan_id"`
	Method          string          `json:"method"`
	URL             string          `json:"url"`
	Status          *int32          `json:"status"`
	ContentType     string          `json:"content_type"`
	RequestSize     int64           `json:"request_size"`
	ResponseSize    int64           `json:"response_size"`
	DurationMs      int32           `json:"duration_ms"`
	RedirectURL     string          `json:"redirect_url"`
	Error           string          `json:"error"`
	RequestHeaders  json.RawMessage `json:"request_headers"`
	ResponseHeaders json.RawMessage `json:"response_headers"`
	ResponseBody    string          `json:"response_body"`
	BodyTruncated   bool            `json:"body_truncated"`
	AuthContext     string          `json:"auth_context"`
	ObservedAt      time.Time       `json:"observed_at"`
}

func obsFromRow(o db.EndpointObservation) Observation {
	out := Observation{
		ID: o.ID, Method: o.Method, URL: o.Url, ContentType: o.ContentType, RequestSize: o.RequestSize,
		ResponseSize: o.ResponseSize, DurationMs: o.ResponseTimeMs, RedirectURL: o.RedirectUrl, Error: o.Error,
		RequestHeaders: o.RequestHeaders, ResponseHeaders: o.ResponseHeaders, ResponseBody: o.ResponseBody,
		BodyTruncated: o.BodyTruncated, AuthContext: o.AuthContext, ObservedAt: o.ObservedAt,
	}
	if o.ScanID.Valid {
		id := uuid.UUID(o.ScanID.Bytes)
		out.ScanID = &id
	}
	if o.StatusCode.Valid {
		v := o.StatusCode.Int32
		out.Status = &v
	}
	return out
}

func (s *Service) Get(ctx context.Context, id uuid.UUID) (Detail, error) {
	e, err := s.q.GetEndpoint(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return Detail{}, ErrNotFound
	}
	if err != nil {
		return Detail{}, err
	}
	d := Detail{Endpoint: FromRow(e)}
	if d.Sources, err = s.q.ListEndpointSources(ctx, id); err != nil {
		return d, err
	}
	if d.Parameters, err = s.q.ListParameters(ctx, id); err != nil {
		return d, err
	}
	forms, err := s.q.ListForms(ctx, id)
	if err != nil {
		return d, err
	}
	ids := make([]uuid.UUID, len(forms))
	for i, f := range forms {
		ids[i] = f.ID
	}
	fields, err := s.q.ListFormFields(ctx, ids)
	if err != nil {
		return d, err
	}
	d.Forms = make([]FormDetail, len(forms))
	for i, f := range forms {
		d.Forms[i] = FormDetail{Form: f, Fields: []FieldDetail{}}
		for _, fl := range fields {
			if fl.FormID == f.ID {
				d.Forms[i].Fields = append(d.Forms[i].Fields, FieldDetail{Name: fl.Name, Type: fl.FieldType, Required: fl.Required, Options: fl.Options})
			}
		}
	}
	obs, err := s.q.ListObservations(ctx, db.ListObservationsParams{EndpointID: id, Limit: 1})
	if err != nil {
		return d, err
	}
	if len(obs) > 0 {
		o := obsFromRow(obs[0])
		d.LatestObservation = &o
	}
	return d, nil
}

func (s *Service) Observations(ctx context.Context, id uuid.UUID, limit int32) ([]Observation, error) {
	if _, err := s.q.GetEndpoint(ctx, id); errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	rows, err := s.q.ListObservations(ctx, db.ListObservationsParams{EndpointID: id, Limit: limit})
	if err != nil {
		return nil, err
	}
	out := make([]Observation, len(rows))
	for i, r := range rows {
		out[i] = obsFromRow(r)
	}
	return out, nil
}

func (s *Service) Sources(ctx context.Context, id uuid.UUID) ([]db.EndpointSource, error) {
	if _, err := s.q.GetEndpoint(ctx, id); errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return s.q.ListEndpointSources(ctx, id)
}

// SetOverride sets (or clears with "") a manual classification.
func (s *Service) SetOverride(ctx context.Context, id uuid.UUID, class string) (Endpoint, error) {
	var arg db.SetClassificationOverrideParams
	arg.ID = id
	if class != "" {
		if !classifier.Valid(class) {
			return Endpoint{}, ErrInvalidOverride
		}
		arg.ClassificationOverride.String, arg.ClassificationOverride.Valid = class, true
	}
	e, err := s.q.SetClassificationOverride(ctx, arg)
	if errors.Is(err, pgx.ErrNoRows) {
		return Endpoint{}, ErrNotFound
	}
	return FromRow(e), err
}

// Facets returns aggregate counts used by the dashboard.
func (s *Service) Facets(ctx context.Context, projectID uuid.UUID) (db.EndpointFacetsRow, []string, error) {
	f, err := s.q.EndpointFacets(ctx, projectID)
	if err != nil {
		return f, nil, err
	}
	hosts, err := s.q.ListEndpointHosts(ctx, projectID)
	return f, hosts, err
}
