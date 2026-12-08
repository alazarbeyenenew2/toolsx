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
	"github.com/jackc/pgx/v5/pgconn"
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
	// Set when listing with a request/response search: where it matched.
	MatchRequest  *bool `json:"match_request,omitempty"`
	MatchResponse *bool `json:"match_response,omitempty"`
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
	SearchIn   string // url (default) | request | response | all
	Regex      bool   // search is a PostgreSQL regular expression
	MatchCase  bool   // case-sensitive search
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
	switch f.SearchIn = strings.ToLower(strings.TrimSpace(q.Get("search_in"))); f.SearchIn {
	case "":
		f.SearchIn = "url"
	case "url", "request", "response", "all":
	default:
		return f, errors.New("search_in must be url, request, response or all")
	}
	for k, dst := range map[string]*bool{"search_regex": &f.Regex, "search_case": &f.MatchCase} {
		if v := q.Get(k); v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				return f, fmt.Errorf("invalid %s", k)
			}
			*dst = b
		}
	}
	if len(f.Search) > 1000 {
		return f, errors.New("search is too long")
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
	var matchReq, matchResp string
	if f.Search != "" {
		match := searchMatcher(f, arg)
		switch f.SearchIn {
		case "", "url":
			conds = append(conds, match("url"))
		case "request":
			matchReq = match(requestText)
			conds = append(conds, matchReq)
		case "response":
			matchResp = match(responseText)
			conds = append(conds, matchResp)
		case "all":
			matchReq, matchResp = match(requestText), match(responseText)
			conds = append(conds, "("+matchReq+" OR "+matchResp+")")
		}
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
		return Page{}, searchError(err)
	}
	// Where-it-matched flags are computed on the page only (outer query),
	// not on every row the search scans.
	if matchReq == "" {
		matchReq = "false"
	}
	if matchResp == "" {
		matchResp = "false"
	}
	rows, err := s.pool.Query(ctx, fmt.Sprintf(`SELECT %s, %s, %s FROM (SELECT * FROM proxy_history WHERE %s ORDER BY created_at DESC, id LIMIT %d OFFSET %d) p
		ORDER BY created_at DESC, id`, listCols, matchReq, matchResp, where, f.Limit, (f.Page-1)*f.Limit), args...)
	if err != nil {
		return Page{}, searchError(err)
	}
	type row struct {
		h         db.ProxyHistory
		req, resp bool
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) {
		var x row
		h := &x.h
		err := r.Scan(&h.ID, &h.ProjectID, &h.EndpointID, &h.Method, &h.Url, &h.RequestHeaders, &h.ResponseStatus, &h.ResponseHeaders,
			&h.DurationMs, &h.CreatedAt, &h.Source, &h.Host, &h.Tls, &h.Tunneled, &h.InScope, &h.Intercepted, &h.Modified,
			&h.RequestBody, &h.RequestBodyTruncated, &h.RequestSize, &h.ResponseBody, &h.ResponseBodyTruncated, &h.ResponseSize,
			&h.ContentType, &h.Error, &x.req, &x.resp)
		return x, err
	})
	if err != nil {
		return Page{}, searchError(err)
	}
	searched := f.Search != "" && f.SearchIn != "url"
	items := make([]Entry, len(list))
	for i, x := range list {
		items[i] = entryFrom(x.h)
		if searched {
			req, resp := x.req, x.resp
			items[i].MatchRequest, items[i].MatchResponse = &req, &resp
		}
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

// HostCounts returns the number of captured exchanges per host for a project.
// Used to correlate an APK's statically-declared hosts with live traffic.
func (s *Service) HostCounts(ctx context.Context, projectID uuid.UUID) (map[string]int, error) {
	rows, err := s.pool.Query(ctx, "SELECT host, count(*) FROM proxy_history WHERE project_id = $1 AND host <> '' GROUP BY host", projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var host string
		var n int
		if err := rows.Scan(&host, &n); err != nil {
			return nil, err
		}
		out[host] = n
	}
	return out, rows.Err()
}

// Searchable text of each side of an exchange, as shown in the UI.
const (
	requestText  = `(method || ' ' || url || E'\n' || wsw_headers_text(request_headers) || E'\n\n' || wsw_bytea_text(request_body))`
	responseText = `('HTTP ' || coalesce(response_status::text, '') || E'\n' || wsw_headers_text(response_headers) || E'\n\n' || wsw_bytea_text(response_body))`
)

// ErrBadSearch reports an invalid search pattern.
var ErrBadSearch = errors.New("invalid search")

// searchMatcher returns a function building the match condition for a SQL
// text expression: substring (LIKE) or regular expression, with or without
// case sensitivity.
func searchMatcher(f Filter, arg func(any) string) func(expr string) string {
	var op, pat string
	if f.Regex {
		op, pat = "~*", arg(f.Search)
		if f.MatchCase {
			op = "~"
		}
	} else {
		op, pat = "ILIKE", arg("%"+strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(f.Search)+"%")
		if f.MatchCase {
			op = "LIKE"
		}
	}
	return func(expr string) string { return expr + " " + op + " " + pat }
}

// searchError turns PostgreSQL regex errors into ErrBadSearch.
func searchError(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "2201B" { // invalid_regular_expression
		return fmt.Errorf("%w: %s", ErrBadSearch, pe.Message)
	}
	return err
}
