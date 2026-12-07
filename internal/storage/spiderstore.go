package storage

import (
	"context"
	"encoding/json"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"wsw/internal/extractor"
	"wsw/internal/normalize"
	"wsw/internal/spider"
	"wsw/internal/storage/db"
)

// SpiderStore persists crawler output for one project.
type SpiderStore struct {
	pool      *pgxpool.Pool
	q         *db.Queries
	projectID uuid.UUID
}

var _ spider.Store = (*SpiderStore)(nil)

func NewSpiderStore(pool *pgxpool.Pool, projectID uuid.UUID) *SpiderStore {
	return &SpiderStore{pool: pool, q: db.New(pool), projectID: projectID}
}

func (s *SpiderStore) RecordDiscovery(ctx context.Context, scanID uuid.UUID, d spider.Discovery) (uuid.UUID, bool, error) {
	row, err := s.q.UpsertEndpoint(ctx, db.UpsertEndpointParams{
		ID:                       uuid.New(),
		ProjectID:                s.projectID,
		Method:                   d.Method,
		MethodInferred:           d.Inferred,
		NormalizedUrl:            d.URL.String,
		Scheme:                   d.URL.Scheme,
		Host:                     d.URL.Host,
		Path:                     d.URL.Path,
		Query:                    d.URL.Query,
		HasQuery:                 d.URL.Query != "",
		HasBody:                  d.HasBody,
		Classification:           string(d.Class.Class),
		ClassificationConfidence: float32(d.Class.Confidence),
		FirstSource:              d.Source,
	})
	if err != nil {
		return uuid.Nil, false, err
	}
	if err := s.q.InsertEndpointSource(ctx, db.InsertEndpointSourceParams{
		ID: uuid.New(), EndpointID: row.ID, ScanID: UUID(scanID),
		SourceType: d.Source, SourceUrl: d.SourceURL, Detail: d.Detail,
	}); err != nil {
		return row.ID, row.Inserted, err
	}
	params := d.Params
	for _, n := range normalize.QueryParamNames(d.URL.Query) {
		params = append(params, extractor.Param{Name: n, Location: "query"})
	}
	for _, p := range params {
		if p.Name == "" || p.Location == "" {
			continue
		}
		if err := s.q.UpsertParameter(ctx, db.UpsertParameterParams{
			ID: uuid.New(), EndpointID: row.ID, ParameterName: p.Name,
			ParameterLocation: p.Location, ParameterType: p.Type, Required: p.Required,
		}); err != nil {
			return row.ID, row.Inserted, err
		}
	}
	return row.ID, row.Inserted, nil
}

func (s *SpiderStore) RecordObservation(ctx context.Context, scanID, endpointID uuid.UUID, o spider.Observation) error {
	reqH, _ := json.Marshal(nonNil(o.RequestHeaders))
	respH, _ := json.Marshal(nonNil(o.ResponseHeaders))
	var status pgtype.Int4
	if o.StatusCode > 0 {
		status = pgtype.Int4{Int32: int32(o.StatusCode), Valid: true}
	}
	ms := int32(o.Duration.Milliseconds())
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		if _, err := q.InsertObservation(ctx, db.InsertObservationParams{
			ID: uuid.New(), EndpointID: endpointID, ScanID: UUID(scanID),
			Method: o.Method, Url: o.URL, StatusCode: status, ContentType: o.ContentType,
			RequestSize: o.RequestSize, ResponseSize: o.ResponseSize, ResponseTimeMs: ms,
			RedirectUrl: o.RedirectURL, Error: o.Error, RequestHeaders: reqH, ResponseHeaders: respH,
			ResponseBody: safeText(o.Body), BodyTruncated: o.BodyTruncated, AuthContext: o.AuthContext,
		}); err != nil {
			return err
		}
		auth := o.AuthStatus
		if auth == "" {
			auth = "unknown"
		}
		_, err := q.ApplyObservationSummary(ctx, db.ApplyObservationSummaryParams{
			ID: endpointID, LastStatusCode: status, LastContentType: o.ContentType,
			LastRequestSize:    pgtype.Int8{Int64: o.RequestSize, Valid: true},
			LastResponseSize:   pgtype.Int8{Int64: o.ResponseSize, Valid: o.StatusCode > 0},
			LastResponseTimeMs: pgtype.Int4{Int32: ms, Valid: true},
			LastRedirectUrl:    o.RedirectURL, LastError: o.Error, AuthStatus: auth,
			Authoritative:  o.StatusCode > 0,
			Classification: string(o.Class.Class), Confidence: float32(o.Class.Confidence),
		})
		return err
	})
}

func (s *SpiderStore) RecordForm(ctx context.Context, endpointID uuid.UUID, pageURL string, f extractor.Form) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		row, err := q.UpsertForm(ctx, db.UpsertFormParams{
			ID: uuid.New(), EndpointID: endpointID, PageUrl: pageURL,
			Method: f.Method, ActionUrl: f.Action, ContentType: f.ContentType,
		})
		if err != nil || !row.Inserted {
			return err // same form on the same page already stored
		}
		for _, fl := range f.Fields {
			opts, _ := json.Marshal(nonNilSlice(fl.Options))
			if err := q.InsertFormField(ctx, db.InsertFormFieldParams{
				ID: uuid.New(), FormID: row.ID, Name: fl.Name, FieldType: fl.Type, Required: fl.Required, Options: opts,
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

func nonNil(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// safeText makes a body excerpt storable in a TEXT column (valid UTF-8, no
// NUL bytes).
func safeText(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	s := string(b)
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	return strings.ReplaceAll(s, "\x00", "")
}
