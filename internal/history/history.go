// Package history stores and queries proxy HTTP history.
package history

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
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

var (
	ErrNotFound      = errors.New("history entry not found")
	ErrNotReplayable = errors.New("history entry cannot be replayed")
)

type Service struct {
	pool *pgxpool.Pool
	q    *db.Queries
}

func NewService(pool *pgxpool.Pool) *Service { return &Service{pool: pool, q: db.New(pool)} }

var _ proxy.Recorder = (*Service)(nil)

// SaveExchange implements proxy.Recorder.
func (s *Service) SaveExchange(ctx context.Context, ex *proxy.Exchange) error {
	reqH, _ := json.Marshal(nonNil(ex.RequestHeaders))
	respH, _ := json.Marshal(nonNil(ex.ResponseHeaders))
	var status pgtype.Int4
	if ex.Status > 0 {
		status = pgtype.Int4{Int32: int32(ex.Status), Valid: true}
	}
	var ep pgtype.UUID
	if ex.EndpointID != nil {
		ep = storage.UUID(*ex.EndpointID)
	}
	return s.q.InsertProxyHistory(ctx, db.InsertProxyHistoryParams{
		ID: ex.ID, ProjectID: ex.ProjectID, EndpointID: ep, Source: ex.Source, Method: ex.Method, Url: ex.URL,
		Host: ex.Host, Tls: ex.TLS, Tunneled: ex.Tunneled, InScope: ex.InScope, Intercepted: ex.Intercepted, Modified: ex.Modified,
		RequestHeaders: reqH, RequestBody: nonNilB(ex.RequestBody), RequestBodyTruncated: ex.RequestBodyTruncated, RequestSize: ex.RequestSize,
		ResponseStatus: status, ResponseHeaders: respH, ResponseBody: nonNilB(ex.ResponseBody), ResponseBodyTruncated: ex.ResponseBodyTruncated,
		ResponseSize: ex.ResponseSize, ContentType: ex.ContentType, DurationMs: int32(ex.Duration.Milliseconds()),
		Error: ex.Error, CreatedAt: ex.CreatedAt,
	})
}

func nonNil(h http.Header) http.Header {
	if h == nil {
		return http.Header{}
	}
	return h
}

func nonNilB(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

// Entry is a list row.
type Entry struct {
	ID           uuid.UUID  `json:"id"`
	EndpointID   *uuid.UUID `json:"endpoint_id"`
	Source       string     `json:"source"`
	Method       string     `json:"method"`
	URL          string     `json:"url"`
	Host         string     `json:"host"`
	TLS          bool       `json:"tls"`
	Tunneled     bool       `json:"tunneled"`
	InScope      bool       `json:"in_scope"`
	Intercepted  bool       `json:"intercepted"`
	Modified     bool       `json:"modified"`
	Status       *int32     `json:"status"`
	ContentType  string     `json:"content_type"`
	RequestSize  int64      `json:"request_size"`
	ResponseSize int64      `json:"response_size"`
	DurationMs   int32      `json:"duration_ms"`
	Error        string     `json:"error"`
	CreatedAt    time.Time  `json:"created_at"`
}

// Body is a stored body, as text when printable, else base64.
type Body struct {
	Encoding  string `json:"encoding"` // text | base64
	Data      string `json:"data"`
	Truncated bool   `json:"truncated"`
}

func body(b []byte, truncated bool) Body {
	if proxy.IsText(b) {
		return Body{Encoding: "text", Data: string(b), Truncated: truncated}
	}
	return Body{Encoding: "base64", Data: base64.StdEncoding.EncodeToString(b), Truncated: truncated}
}

// Detail is a full history entry.
type Detail struct {
	Entry
	ProjectID       uuid.UUID       `json:"project_id"`
	RequestHeaders  json.RawMessage `json:"request_headers"`
	RequestBody     Body            `json:"request_body"`
	ResponseHeaders json.RawMessage `json:"response_headers"`
	ResponseBody    Body            `json:"response_body"`
	// RawRequest is the request as editable raw HTTP (for replay), when the
	// body is text and complete.
	RawRequest string `json:"raw_request,omitempty"`
}

func entryFrom(h db.ProxyHistory) Entry {
	e := Entry{ID: h.ID, Source: h.Source, Method: h.Method, URL: h.Url, Host: h.Host, TLS: h.Tls, Tunneled: h.Tunneled,
		InScope: h.InScope, Intercepted: h.Intercepted, Modified: h.Modified, ContentType: h.ContentType,
		RequestSize: h.RequestSize, ResponseSize: h.ResponseSize, DurationMs: h.DurationMs, Error: h.Error, CreatedAt: h.CreatedAt}
	if h.EndpointID.Valid {
		id := uuid.UUID(h.EndpointID.Bytes)
		e.EndpointID = &id
	}
	if h.ResponseStatus.Valid {
		v := h.ResponseStatus.Int32
		e.Status = &v
	}
	return e
}

func (s *Service) Get(ctx context.Context, id uuid.UUID) (Detail, error) {
	h, err := s.q.GetProxyHistory(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return Detail{}, ErrNotFound
	}
	if err != nil {
		return Detail{}, err
	}
	d := Detail{Entry: entryFrom(h), ProjectID: h.ProjectID, RequestHeaders: h.RequestHeaders, ResponseHeaders: h.ResponseHeaders,
		RequestBody: body(h.RequestBody, h.RequestBodyTruncated), ResponseBody: body(h.ResponseBody, h.ResponseBodyTruncated)}
	if !h.Tunneled && !h.RequestBodyTruncated && proxy.IsText(h.RequestBody) {
		var hdr http.Header
		_ = json.Unmarshal(h.RequestHeaders, &hdr)
		d.RawRequest = proxy.FormatRequest(h.Method, h.Url, hdr, h.RequestBody)
	}
	return d, nil
}

// Request returns what is needed to replay an entry.
func (s *Service) Request(ctx context.Context, id uuid.UUID) (projectID uuid.UUID, raw string, err error) {
	h, err := s.q.GetProxyHistory(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, "", ErrNotFound
	}
	if err != nil {
		return uuid.Nil, "", err
	}
	if h.Tunneled {
		return uuid.Nil, "", fmt.Errorf("%w: tunnelled (uninspected) HTTPS traffic has no request to resend", ErrNotReplayable)
	}
	if h.RequestBodyTruncated {
		return uuid.Nil, "", fmt.Errorf("%w: the request body was truncated in history", ErrNotReplayable)
	}
	var hdr http.Header
	_ = json.Unmarshal(h.RequestHeaders, &hdr)
	return h.ProjectID, proxy.FormatRequest(h.Method, h.Url, hdr, h.RequestBody), nil
}

func (s *Service) Clear(ctx context.Context, projectID uuid.UUID) (int64, error) {
	return s.q.ClearProxyHistory(ctx, projectID)
}

// Filter for listing.
type Filter struct {
	ProjectID  uuid.UUID
	Search     string
	Hosts      []string
	Methods    []string
	Statuses   []int
	Groups     []int
	InScope    *bool
	Flags      []string // intercepted | modified | error | tunneled
	ExtExcl    []string // file extensions to hide (without dot)
	StatusExcl []int    // exact status codes to hide
	GroupsExcl []int    // status groups to hide (2,3,4,5)
	Page       int
	Limit      int
	After      time.Time
}

func ParseFilter(projectID uuid.UUID, q url.Values) (Filter, error) {
	f := Filter{ProjectID: projectID, Page: 1, Limit: 100, Search: strings.TrimSpace(q.Get("search"))}
	split := func(k string) []string {
		var out []string
		for _, v := range q[k] {
			for _, p := range strings.Split(v, ",") {
				if p = strings.TrimSpace(p); p != "" {
					out = append(out, p)
				}
			}
		}
		return out
	}
	f.Hosts = split("host")
	for _, m := range split("method") {
		f.Methods = append(f.Methods, strings.ToUpper(m))
	}
	for _, st := range split("status") {
		if g, ok := strings.CutSuffix(strings.ToLower(st), "xx"); ok {
			n, err := strconv.Atoi(g)
			if err != nil || n < 1 || n > 5 {
				return f, fmt.Errorf("invalid status %q", st)
			}
			f.Groups = append(f.Groups, n)
			continue
		}
		n, err := strconv.Atoi(st)
		if err != nil {
			return f, fmt.Errorf("invalid status %q", st)
		}
		f.Statuses = append(f.Statuses, n)
	}
	if v := q.Get("in_scope"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return f, errors.New("invalid in_scope")
		}
		f.InScope = &b
	}
	for _, e := range split("ext_exclude") {
		f.ExtExcl = append(f.ExtExcl, strings.ToLower(strings.TrimPrefix(e, ".")))
	}
	for _, st := range split("status_exclude") {
		if g, ok := strings.CutSuffix(strings.ToLower(st), "xx"); ok {
			n, err := strconv.Atoi(g)
			if err != nil || n < 1 || n > 5 {
				return f, fmt.Errorf("invalid status_exclude %q", st)
			}
			f.GroupsExcl = append(f.GroupsExcl, n)
			continue
		}
		n, err := strconv.Atoi(st)
		if err != nil {
			return f, fmt.Errorf("invalid status_exclude %q", st)
		}
		f.StatusExcl = append(f.StatusExcl, n)
	}
	for _, fl := range split("flag") {
		switch fl {
		case "intercepted", "modified", "error", "tunneled", "replay":
			f.Flags = append(f.Flags, fl)
		default:
			return f, fmt.Errorf("invalid flag %q", fl)
		}
	}
	var err error
	if v := q.Get("page"); v != "" {
		if f.Page, err = strconv.Atoi(v); err != nil || f.Page < 1 {
			return f, errors.New("invalid page")
		}
	}
	if v := q.Get("limit"); v != "" {
		if f.Limit, err = strconv.Atoi(v); err != nil || f.Limit < 1 || f.Limit > 500 {
			return f, errors.New("limit must be 1..500")
		}
	}
	return f, nil
}

type Page struct {
	Items []Entry `json:"items"`
	Total int64   `json:"total"`
	Page  int     `json:"page"`
	Limit int     `json:"limit"`
}

const listCols = `id, project_id, endpoint_id, method, url, request_headers, response_status, response_headers, duration_ms,
 created_at, source, host, tls, tunneled, in_scope, intercepted, modified, ''::bytea, request_body_truncated, request_size,
 ''::bytea, response_body_truncated, response_size, content_type, error`

func (s *Service) List(ctx context.Context, f Filter) (Page, error) {
	var conds []string
	var args []any
	arg := func(v any) string { args = append(args, v); return fmt.Sprintf("$%d", len(args)) }
	conds = append(conds, "project_id = "+arg(f.ProjectID))
	if f.Search != "" {
		conds = append(conds, "url ILIKE "+arg("%"+strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(f.Search)+"%"))
	}
	if len(f.Hosts) > 0 {
		conds = append(conds, "host = ANY("+arg(f.Hosts)+")")
	}
	if len(f.Methods) > 0 {
		conds = append(conds, "method = ANY("+arg(f.Methods)+")")
	}
	var sc []string
	if len(f.Statuses) > 0 {
		sc = append(sc, "response_status = ANY("+arg(f.Statuses)+")")
	}
	for _, g := range f.Groups {
		sc = append(sc, fmt.Sprintf("response_status BETWEEN %d AND %d", g*100, g*100+99))
	}
	if len(sc) > 0 {
		conds = append(conds, "("+strings.Join(sc, " OR ")+")")
	}
	if f.InScope != nil {
		conds = append(conds, "in_scope = "+arg(*f.InScope))
	}
	if len(f.ExtExcl) > 0 {
		var alts []string
		for _, e := range f.ExtExcl {
			alts = append(alts, regexp.QuoteMeta(e))
		}
		conds = append(conds, "url !~* "+arg(`\.(`+strings.Join(alts, "|")+`)($|\?|#)`))
	}
	if len(f.StatusExcl) > 0 {
		conds = append(conds, "(response_status IS NULL OR response_status <> ALL("+arg(f.StatusExcl)+"))")
	}
	for _, g := range f.GroupsExcl {
		conds = append(conds, fmt.Sprintf("(response_status IS NULL OR response_status NOT BETWEEN %d AND %d)", g*100, g*100+99))
	}
	for _, fl := range f.Flags {
		switch fl {
		case "intercepted":
			conds = append(conds, "intercepted")
		case "modified":
			conds = append(conds, "modified")
		case "error":
			conds = append(conds, "error <> ''")
		case "tunneled":
			conds = append(conds, "tunneled")
		case "replay":
			conds = append(conds, "source = 'replay'")
		}
	}
	where := strings.Join(conds, " AND ")
	var total int64
	if err := s.pool.QueryRow(ctx, "SELECT count(*) FROM proxy_history WHERE "+where, args...).Scan(&total); err != nil {
		return Page{}, err
	}
	rows, err := s.pool.Query(ctx, fmt.Sprintf("SELECT %s FROM proxy_history WHERE %s ORDER BY created_at DESC, id LIMIT %d OFFSET %d",
		listCols, where, f.Limit, (f.Page-1)*f.Limit), args...)
	if err != nil {
		return Page{}, err
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (db.ProxyHistory, error) {
		var h db.ProxyHistory
		err := r.Scan(&h.ID, &h.ProjectID, &h.EndpointID, &h.Method, &h.Url, &h.RequestHeaders, &h.ResponseStatus, &h.ResponseHeaders,
			&h.DurationMs, &h.CreatedAt, &h.Source, &h.Host, &h.Tls, &h.Tunneled, &h.InScope, &h.Intercepted, &h.Modified,
			&h.RequestBody, &h.RequestBodyTruncated, &h.RequestSize, &h.ResponseBody, &h.ResponseBodyTruncated, &h.ResponseSize,
			&h.ContentType, &h.Error)
		return h, err
	})
	if err != nil {
		return Page{}, err
	}
	items := make([]Entry, len(list))
	for i, h := range list {
		items[i] = entryFrom(h)
	}
	return Page{Items: items, Total: total, Page: f.Page, Limit: f.Limit}, nil
}

// Hosts returns distinct hosts seen in a project's history.
func (s *Service) Hosts(ctx context.Context, projectID uuid.UUID) ([]string, error) {
	rows, err := s.pool.Query(ctx, "SELECT DISTINCT host FROM proxy_history WHERE project_id = $1 AND host <> '' ORDER BY host", projectID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}
