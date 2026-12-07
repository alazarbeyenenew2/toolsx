// Package testbench implements a per-project triage worklist: URLs/requests
// suspected of one or more vulnerability classes, which can be filtered and
// sent on to Repeater or Intruder.
package testbench

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrNotFound = errors.New("test item not found")
	ErrNoRaw    = errors.New("this source has no resendable request")
)

// Sources resolves a creation origin to a raw request, mirroring Repeater and
// Intruder so the same right-click origins work here.
type Sources struct {
	History     func(ctx context.Context, id uuid.UUID) (projectID uuid.UUID, raw string, err error)
	Endpoint    func(ctx context.Context, id uuid.UUID) (projectID uuid.UUID, raw string, err error)
	Intercept   func(id uuid.UUID) (raw string, err error)
	RepeaterRun func(ctx context.Context, id uuid.UUID) (projectID uuid.UUID, raw string, err error)
}

// Item is one worklist entry.
type Item struct {
	ID         uuid.UUID `json:"id"`
	ProjectID  uuid.UUID `json:"project_id"`
	Name       string    `json:"name"`
	Method     string    `json:"method"`
	URL        string    `json:"url"`
	RawRequest string    `json:"raw_request"`
	Origin     string    `json:"origin"`
	Vulns      []string  `json:"vulns"`
	Severity   string    `json:"severity"`
	Status     string    `json:"status"`
	Note       string    `json:"note"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// CreateInput mirrors Repeater/Intruder origins plus triage metadata.
type CreateInput struct {
	Name            string     `json:"name"`
	Raw             string     `json:"raw"`
	FromHistory     *uuid.UUID `json:"from_history"`
	FromEndpoint    *uuid.UUID `json:"from_endpoint"`
	FromIntercept   *uuid.UUID `json:"from_intercept"`
	FromRepeaterRun *uuid.UUID `json:"from_repeater_run"`
	Vulns           []string   `json:"vulns"`
	Severity        string     `json:"severity"`
	Status          string     `json:"status"`
	Note            string     `json:"note"`
}

// UpdateInput carries the editable fields; nil leaves a field unchanged.
type UpdateInput struct {
	Name     *string   `json:"name"`
	Vulns    *[]string `json:"vulns"`
	Severity *string   `json:"severity"`
	Status   *string   `json:"status"`
	Note     *string   `json:"note"`
}

var (
	severities = map[string]bool{"critical": true, "high": true, "medium": true, "low": true, "info": true}
	statuses   = map[string]bool{"open": true, "testing": true, "confirmed": true, "dismissed": true}
)

// Service is the Testbench facade.
type Service struct {
	pool    *pgxpool.Pool
	sources Sources
}

func NewService(pool *pgxpool.Pool, sources Sources) *Service {
	return &Service{pool: pool, sources: sources}
}

// List returns a project's worklist, newest first.
func (s *Service) List(ctx context.Context, projectID uuid.UUID) ([]Item, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, project_id, name, method, url, raw_request, origin, vulns, severity, status, note, created_at, updated_at
		FROM test_items WHERE project_id = $1 ORDER BY created_at DESC`, projectID)
	if err != nil {
		return nil, err
	}
	items, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Item, error) {
		var it Item
		err := r.Scan(&it.ID, &it.ProjectID, &it.Name, &it.Method, &it.URL, &it.RawRequest, &it.Origin,
			&it.Vulns, &it.Severity, &it.Status, &it.Note, &it.CreatedAt, &it.UpdatedAt)
		if it.Vulns == nil {
			it.Vulns = []string{}
		}
		return it, err
	})
	return items, err
}

// Get returns one item.
func (s *Service) Get(ctx context.Context, id uuid.UUID) (Item, error) {
	var it Item
	err := s.pool.QueryRow(ctx, `SELECT id, project_id, name, method, url, raw_request, origin, vulns, severity, status, note, created_at, updated_at
		FROM test_items WHERE id = $1`, id).Scan(&it.ID, &it.ProjectID, &it.Name, &it.Method, &it.URL, &it.RawRequest,
		&it.Origin, &it.Vulns, &it.Severity, &it.Status, &it.Note, &it.CreatedAt, &it.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Item{}, ErrNotFound
	}
	if it.Vulns == nil {
		it.Vulns = []string{}
	}
	return it, err
}

// Create resolves an origin to a raw request and inserts a worklist item.
func (s *Service) Create(ctx context.Context, projectID uuid.UUID, in CreateInput) (Item, error) {
	raw, origin := in.Raw, "manual"
	resolve := func(pid uuid.UUID, r, label string, err error) (string, string, error) {
		if err != nil {
			return "", "", err
		}
		if pid != projectID {
			return "", "", fmt.Errorf("%s belongs to another project", label)
		}
		return r, label, nil
	}
	var err error
	switch {
	case in.FromHistory != nil && s.sources.History != nil:
		pid, r, e := s.sources.History(ctx, *in.FromHistory)
		raw, origin, err = resolve(pid, r, "history", e)
	case in.FromEndpoint != nil && s.sources.Endpoint != nil:
		pid, r, e := s.sources.Endpoint(ctx, *in.FromEndpoint)
		raw, origin, err = resolve(pid, r, "endpoint", e)
	case in.FromRepeaterRun != nil && s.sources.RepeaterRun != nil:
		pid, r, e := s.sources.RepeaterRun(ctx, *in.FromRepeaterRun)
		raw, origin, err = resolve(pid, r, "repeater", e)
	case in.FromIntercept != nil && s.sources.Intercept != nil:
		r, e := s.sources.Intercept(*in.FromIntercept)
		raw, origin, err = r, "intercept", e
	}
	if err != nil {
		return Item{}, err
	}
	if strings.TrimSpace(raw) == "" {
		return Item{}, ErrNoRaw
	}
	method, url := parseRequestLine(raw)
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = strings.TrimSpace(method + " " + url)
	}

	it := Item{
		ID: uuid.New(), ProjectID: projectID, Name: truncate(name, 200), Method: method, URL: truncate(url, 2000),
		RawRequest: raw, Origin: origin, Vulns: cleanVulns(in.Vulns),
		Severity: normSeverity(in.Severity), Status: normStatus(in.Status), Note: in.Note,
	}
	err = s.pool.QueryRow(ctx, `INSERT INTO test_items (id, project_id, name, method, url, raw_request, origin, vulns, severity, status, note)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING created_at, updated_at`,
		it.ID, it.ProjectID, it.Name, it.Method, it.URL, it.RawRequest, it.Origin, it.Vulns, it.Severity, it.Status, it.Note).
		Scan(&it.CreatedAt, &it.UpdatedAt)
	return it, err
}

// Update applies the set fields of in and returns the updated item.
func (s *Service) Update(ctx context.Context, id uuid.UUID, in UpdateInput) (Item, error) {
	var sets []string
	var args []any
	arg := func(v any) string { args = append(args, v); return fmt.Sprintf("$%d", len(args)) }
	if in.Name != nil {
		sets = append(sets, "name = "+arg(truncate(strings.TrimSpace(*in.Name), 200)))
	}
	if in.Vulns != nil {
		sets = append(sets, "vulns = "+arg(cleanVulns(*in.Vulns)))
	}
	if in.Severity != nil {
		sets = append(sets, "severity = "+arg(normSeverity(*in.Severity)))
	}
	if in.Status != nil {
		sets = append(sets, "status = "+arg(normStatus(*in.Status)))
	}
	if in.Note != nil {
		sets = append(sets, "note = "+arg(*in.Note))
	}
	if len(sets) == 0 {
		return s.Get(ctx, id)
	}
	sets = append(sets, "updated_at = now()")
	q := "UPDATE test_items SET " + strings.Join(sets, ", ") + " WHERE id = " + arg(id)
	tag, err := s.pool.Exec(ctx, q, args...)
	if err != nil {
		return Item{}, err
	}
	if tag.RowsAffected() == 0 {
		return Item{}, ErrNotFound
	}
	return s.Get(ctx, id)
}

// Delete removes an item.
func (s *Service) Delete(ctx context.Context, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM test_items WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// --- helpers ---

func normSeverity(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if severities[s] {
		return s
	}
	return "medium"
}

func normStatus(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if statuses[s] {
		return s
	}
	return "open"
}

// cleanVulns trims, drops blanks, de-duplicates (case-insensitively, keeping the
// first spelling) and caps the count and length.
func cleanVulns(in []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || len(out) >= 24 {
			continue
		}
		k := strings.ToLower(v)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, truncate(v, 60))
	}
	return out
}

func parseRequestLine(raw string) (method, url string) {
	line := raw
	if i := strings.IndexAny(raw, "\r\n"); i >= 0 {
		line = raw[:i]
	}
	fields := strings.Fields(line)
	if len(fields) >= 2 {
		method, url = fields[0], fields[1]
	} else if len(fields) == 1 {
		method = fields[0]
	}
	// Relative request-line target: fold in the Host header for a usable URL.
	if url != "" && !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		if host := headerValue(raw, "Host"); host != "" {
			url = "https://" + host + url
		}
	}
	return method, url
}

func headerValue(raw, name string) string {
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			break // end of headers
		}
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), name) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
