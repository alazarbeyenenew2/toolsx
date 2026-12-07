package intruder

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"wsw/internal/storage/db"
)

// Store persists attacks and results. Dynamic result listing is a raw
// query because the sort column and filters vary per request.
type Store struct {
	pool *pgxpool.Pool
	q    *db.Queries
}

func NewStore(pool *pgxpool.Pool) *Store { return &Store{pool: pool, q: db.New(pool)} }

// Attack is the API view of an attack row (config decoded).
type Attack struct {
	ID           uuid.UUID  `json:"id"`
	ProjectID    uuid.UUID  `json:"project_id"`
	Name         string     `json:"name"`
	Status       string     `json:"status"`
	RawTemplate  string     `json:"raw_template"`
	Config       Config     `json:"config"`
	MatchNames   []string   `json:"match_names"`
	ExtractNames []string   `json:"extract_names"`
	Origin       string     `json:"origin"`
	Positions    int        `json:"positions"`
	Total        int64      `json:"total"`
	Sent         int64      `json:"sent"`
	Errors       int64      `json:"errors"`
	Error        string     `json:"error"`
	ResultCount  int64      `json:"result_count"`
	Position     int32      `json:"position"`
	StartedAt    *time.Time `json:"started_at"`
	FinishedAt   *time.Time `json:"finished_at"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

func attackFrom(a db.IntruderAttack, resultCount int64) Attack {
	out := Attack{
		ID: a.ID, ProjectID: a.ProjectID, Name: a.Name, Status: a.Status, RawTemplate: a.RawTemplate,
		MatchNames: a.MatchNames, ExtractNames: a.ExtractNames, Origin: a.Origin, Total: a.Total,
		Sent: a.Sent, Errors: a.Errors, Error: a.Error, ResultCount: resultCount, Position: a.Position,
		StartedAt: a.StartedAt, FinishedAt: a.FinishedAt, CreatedAt: a.CreatedAt, UpdatedAt: a.UpdatedAt,
	}
	_ = json.Unmarshal(a.Config, &out.Config)
	if t, err := ParseTemplate(a.RawTemplate); err == nil {
		out.Positions = t.Positions()
	}
	// Never emit null JSON arrays: the UI maps over these directly.
	if out.MatchNames == nil {
		out.MatchNames = []string{}
	}
	if out.ExtractNames == nil {
		out.ExtractNames = []string{}
	}
	if out.Config.Sets == nil {
		out.Config.Sets = []PayloadSet{}
	}
	return out
}

var (
	ErrNotFound       = errors.New("intruder attack not found")
	ErrResultNotFound = errors.New("intruder result not found")
)

func (s *Store) get(ctx context.Context, id uuid.UUID) (db.IntruderAttack, error) {
	a, err := s.q.GetIntruderAttack(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return a, ErrNotFound
	}
	return a, err
}

// Get returns one attack.
func (s *Store) Get(ctx context.Context, id uuid.UUID) (Attack, error) {
	a, err := s.get(ctx, id)
	if err != nil {
		return Attack{}, err
	}
	n, _ := s.resultCount(ctx, id)
	return attackFrom(a, n), nil
}

func (s *Store) resultCount(ctx context.Context, id uuid.UUID) (int64, error) {
	var n int64
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM intruder_results WHERE attack_id = $1`, id).Scan(&n)
	return n, err
}

// List returns a project's attacks.
func (s *Store) List(ctx context.Context, projectID uuid.UUID) ([]Attack, error) {
	rows, err := s.q.ListIntruderAttacks(ctx, projectID)
	if err != nil {
		return nil, err
	}
	out := make([]Attack, len(rows))
	for i, r := range rows {
		out[i] = attackFrom(db.IntruderAttack{
			ID: r.ID, ProjectID: r.ProjectID, Name: r.Name, Status: r.Status, RawTemplate: r.RawTemplate,
			Config: r.Config, MatchNames: r.MatchNames, ExtractNames: r.ExtractNames, Origin: r.Origin,
			Total: r.Total, Sent: r.Sent, Errors: r.Errors, Error: r.Error, Position: r.Position,
			StartedAt: r.StartedAt, FinishedAt: r.FinishedAt, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
		}, r.ResultCount)
	}
	return out, nil
}

// Create inserts a new draft attack.
func (s *Store) Create(ctx context.Context, projectID uuid.UUID, name, raw string, cfg Config, origin string) (Attack, error) {
	raw = normalizeNewlines(raw)
	cfgJSON, _ := json.Marshal(cfg)
	a, err := s.q.CreateIntruderAttack(ctx, db.CreateIntruderAttackParams{
		ID: uuid.New(), ProjectID: projectID, Name: name, RawTemplate: raw, Config: cfgJSON, Origin: origin,
	})
	if err != nil {
		return Attack{}, err
	}
	return attackFrom(a, 0), nil
}

// Update changes name, template and/or config of a draft/finished attack.
func (s *Store) Update(ctx context.Context, id uuid.UUID, name, raw *string, cfg *Config) (Attack, error) {
	a, err := s.get(ctx, id)
	if err != nil {
		return Attack{}, err
	}
	if name != nil {
		n := strings.TrimSpace(*name)
		if n == "" {
			return Attack{}, fmt.Errorf("name is required")
		}
		a.Name = truncate(n, 80)
	}
	if raw != nil {
		a.RawTemplate = normalizeNewlines(*raw)
	}
	if cfg != nil {
		a.Config, _ = json.Marshal(cfg)
	}
	u, err := s.q.UpdateIntruderAttack(ctx, db.UpdateIntruderAttackParams{
		ID: id, Name: a.Name, RawTemplate: a.RawTemplate, Config: a.Config,
	})
	if err != nil {
		return Attack{}, err
	}
	n, _ := s.resultCount(ctx, id)
	return attackFrom(u, n), nil
}

func (s *Store) Delete(ctx context.Context, id uuid.UUID) error {
	n, err := s.q.DeleteIntruderAttack(ctx, id)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ResultFilter narrows and sorts a result listing.
type ResultFilter struct {
	Status      string // "", "2xx".."5xx", or exact code
	MinLength   *int64
	MaxLength   *int64
	OnlyMatched bool
	OnlyAnomaly bool
	Search      string // payload text
	Sort        string // idx|status|length|words|lines|duration|anomaly
	Order       string // asc|desc
	Page        int
	Limit       int
}

// ResultRow is one row of the results table (no bodies).
type ResultRow struct {
	Idx        int64    `json:"idx"`
	Payloads   []string `json:"payloads"`
	Status     *int32   `json:"status"`
	Length     int64    `json:"length"`
	Words      int32    `json:"words"`
	Lines      int32    `json:"lines"`
	DurationMs int32    `json:"duration_ms"`
	Error      string   `json:"error"`
	Matches    []bool   `json:"matches"`
	Extracts   []string `json:"extracts"`
	Anomaly    int32    `json:"anomaly"`
	Redirects  int32    `json:"redirects"`
}

var sortColumns = map[string]string{
	"idx": "idx", "status": "status", "length": "length", "words": "words",
	"lines": "lines", "duration": "duration_ms", "anomaly": "anomaly",
}

// Results lists filtered, sorted, paged rows plus the filtered total.
func (s *Store) Results(ctx context.Context, attackID uuid.UUID, f ResultFilter) ([]ResultRow, int64, error) {
	where := []string{"attack_id = $1"}
	args := []any{attackID}
	add := func(cond string, val any) {
		args = append(args, val)
		where = append(where, fmt.Sprintf(cond, len(args)))
	}
	switch {
	case f.Status == "":
	case len(f.Status) == 3 && strings.HasSuffix(f.Status, "xx"):
		if d, err := strconv.Atoi(f.Status[:1]); err == nil {
			add("status >= $%d", d*100)
			add("status < $%d", d*100+100)
		}
	default:
		if code, err := strconv.Atoi(f.Status); err == nil {
			add("status = $%d", code)
		}
	}
	if f.MinLength != nil {
		add("length >= $%d", *f.MinLength)
	}
	if f.MaxLength != nil {
		add("length <= $%d", *f.MaxLength)
	}
	if f.OnlyMatched {
		where = append(where, "array_position(matches, true) IS NOT NULL")
	}
	if f.OnlyAnomaly {
		where = append(where, "anomaly > 0")
	}
	if f.Search != "" {
		add("array_to_string(payloads, ' ') ILIKE $%d", "%"+f.Search+"%")
	}
	whereSQL := strings.Join(where, " AND ")

	var total int64
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM intruder_results WHERE `+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	col := sortColumns[f.Sort]
	if col == "" {
		col = "idx"
	}
	order := "ASC"
	if strings.EqualFold(f.Order, "desc") {
		order = "DESC"
	}
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	page := f.Page
	if page < 1 {
		page = 1
	}
	// idx as a tiebreaker keeps paging stable.
	q := fmt.Sprintf(`SELECT idx, payloads, status, length, words, lines, duration_ms, error, matches, extracts, anomaly, redirects
		FROM intruder_results WHERE %s ORDER BY %s %s, idx ASC LIMIT $%d OFFSET $%d`,
		whereSQL, col, order, len(args)+1, len(args)+2)
	args = append(args, limit, (page-1)*limit)
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []ResultRow{}
	for rows.Next() {
		var r ResultRow
		var st pgtype.Int4
		if err := rows.Scan(&r.Idx, &r.Payloads, &st, &r.Length, &r.Words, &r.Lines, &r.DurationMs, &r.Error, &r.Matches, &r.Extracts, &r.Anomaly, &r.Redirects); err != nil {
			return nil, 0, err
		}
		if st.Valid {
			v := st.Int32
			r.Status = &v
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// Result is one full result with request and response.
type Result struct {
	ResultRow
	FinalURL        string          `json:"final_url"`
	RawRequest      string          `json:"raw_request"`
	ResponseHeaders json.RawMessage `json:"response_headers"`
	ResponseBody    *Body           `json:"response_body,omitempty"`
}

// Body mirrors repeater.Body (text or base64).
type Body struct {
	Encoding  string `json:"encoding"`
	Data      string `json:"data"`
	Truncated bool   `json:"truncated"`
}

// Result returns one full result.
func (s *Store) Result(ctx context.Context, attackID uuid.UUID, idx int64) (Result, error) {
	r, err := s.q.GetIntruderResult(ctx, db.GetIntruderResultParams{AttackID: attackID, Idx: idx})
	if errors.Is(err, pgx.ErrNoRows) {
		return Result{}, ErrResultNotFound
	}
	if err != nil {
		return Result{}, err
	}
	out := Result{
		ResultRow: ResultRow{
			Idx: r.Idx, Payloads: r.Payloads, Length: r.Length, Words: r.Words, Lines: r.Lines,
			DurationMs: r.DurationMs, Error: r.Error, Matches: r.Matches, Extracts: r.Extracts,
			Anomaly: r.Anomaly, Redirects: r.Redirects,
		},
		FinalURL: r.FinalUrl, RawRequest: r.RawRequest, ResponseHeaders: r.ResponseHeaders,
	}
	if r.Status.Valid {
		v := r.Status.Int32
		out.Status = &v
	}
	out.ResponseBody = toBody(r.ResponseBody, r.ResponseBodyTruncated)
	return out, nil
}

// ExportRows streams every result (no bodies) for CSV/JSON export.
func (s *Store) ExportRows(ctx context.Context, attackID uuid.UUID, fn func(ResultRow) error) error {
	rows, err := s.pool.Query(ctx, `SELECT idx, payloads, status, length, words, lines, duration_ms, error, matches, extracts, anomaly, redirects
		FROM intruder_results WHERE attack_id = $1 ORDER BY idx ASC`, attackID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var r ResultRow
		var st pgtype.Int4
		if err := rows.Scan(&r.Idx, &r.Payloads, &st, &r.Length, &r.Words, &r.Lines, &r.DurationMs, &r.Error, &r.Matches, &r.Extracts, &r.Anomaly, &r.Redirects); err != nil {
			return err
		}
		if st.Valid {
			v := st.Int32
			r.Status = &v
		}
		if err := fn(r); err != nil {
			return err
		}
	}
	return rows.Err()
}

// --- run lifecycle writes (used by the engine) ---

func (s *Store) startRun(ctx context.Context, id uuid.UUID, total int64, matchNames, extractNames []string) error {
	return s.q.StartIntruderRun(ctx, db.StartIntruderRunParams{ID: id, Total: total, MatchNames: matchNames, ExtractNames: extractNames})
}
func (s *Store) setStatus(ctx context.Context, id uuid.UUID, status, errMsg string) error {
	return s.q.SetIntruderStatus(ctx, db.SetIntruderStatusParams{ID: id, Status: status, Error: errMsg})
}
func (s *Store) progress(ctx context.Context, id uuid.UUID, sent, errs int64) error {
	return s.q.UpdateIntruderProgress(ctx, db.UpdateIntruderProgressParams{ID: id, Sent: sent, Errors: errs})
}
func (s *Store) finish(ctx context.Context, id uuid.UUID, status string, sent, errs int64, errMsg string) error {
	return s.q.FinishIntruderAttack(ctx, db.FinishIntruderAttackParams{ID: id, Status: status, Sent: sent, Errors: errs, Error: errMsg})
}
func (s *Store) clearResults(ctx context.Context, id uuid.UUID) error {
	return s.q.DeleteIntruderResults(ctx, id)
}
func (s *Store) maxIdx(ctx context.Context, id uuid.UUID) (int64, error) {
	return s.q.MaxIntruderIdx(ctx, id)
}
func (s *Store) insertResults(ctx context.Context, rows []db.InsertIntruderResultsParams) error {
	_, err := s.q.InsertIntruderResults(ctx, rows)
	return err
}

// MarkInterrupted flips attacks left running by a crash to "interrupted".
func (s *Store) MarkInterrupted(ctx context.Context) error {
	return s.q.InterruptRunningIntruder(ctx)
}

func toBody(b []byte, truncated bool) *Body {
	if len(b) == 0 {
		return nil
	}
	if isText(b) {
		return &Body{Encoding: "text", Data: string(b), Truncated: truncated}
	}
	return &Body{Encoding: "base64", Data: base64Encode(b), Truncated: truncated}
}

func normalizeNewlines(s string) string { return strings.ReplaceAll(s, "\r\n", "\n") }

func isText(b []byte) bool      { return utf8.Valid(b) && !bytesHasNul(b) }
func bytesHasNul(b []byte) bool { return bytes.IndexByte(b, 0) >= 0 }
func base64Encode(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}
