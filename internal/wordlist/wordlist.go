// Package wordlist stores imported wordlists used for content discovery.
package wordlist

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"wsw/internal/storage/db"
)

const (
	MaxUploadBytes = 10 << 20 // raw upload size
	MaxEntries     = 200000
	MaxEntryLen    = 512
)

var (
	ErrNotFound = errors.New("wordlist not found")
	ErrInvalid  = errors.New("invalid wordlist")
)

type Wordlist struct {
	ID          uuid.UUID `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	EntryCount  int32     `json:"entry_count"`
	SizeBytes   int32     `json:"size_bytes"`
	CreatedAt   time.Time `json:"created_at"`
	Preview     []string  `json:"preview,omitempty"`
}

// ParseResult reports what happened to the raw lines.
type ParseResult struct {
	Entries    []string `json:"-"`
	Lines      int      `json:"lines"`
	Skipped    int      `json:"skipped"`
	Duplicates int      `json:"duplicates"`
	Truncated  bool     `json:"truncated"`
}

// Parse normalises raw wordlist text: one entry per line, comments (#) and
// blank lines ignored, leading slashes removed, duplicates dropped. Entries
// that are absolute URLs, contain whitespace/control characters or path
// traversal are skipped: a wordlist can only name paths relative to the
// scan target, never other hosts.
func Parse(raw string) ParseResult {
	var r ParseResult
	seen := map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(raw))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		r.Lines++
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		e, ok := normalizeEntry(line)
		if !ok {
			r.Skipped++
			continue
		}
		if seen[e] {
			r.Duplicates++
			continue
		}
		if len(r.Entries) >= MaxEntries {
			r.Truncated = true
			break
		}
		seen[e] = true
		r.Entries = append(r.Entries, e)
	}
	return r
}

func normalizeEntry(s string) (string, bool) {
	if len(s) > MaxEntryLen || strings.Contains(s, "://") || strings.HasPrefix(s, "//") {
		return "", false
	}
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", false
		}
	}
	s = strings.TrimLeft(s, "/")
	if s == "" {
		return "", false
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == ".." {
			return "", false
		}
	}
	return s, true
}

type Service struct {
	q *db.Queries
}

func NewService(pool *pgxpool.Pool) *Service { return &Service{q: db.New(pool)} }

func (s *Service) Create(ctx context.Context, name, description, raw string) (Wordlist, ParseResult, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 200 || len(description) > 2000 {
		return Wordlist{}, ParseResult{}, fmt.Errorf("%w: name is required (max 200 chars)", ErrInvalid)
	}
	if len(raw) > MaxUploadBytes {
		return Wordlist{}, ParseResult{}, fmt.Errorf("%w: file exceeds %d MB", ErrInvalid, MaxUploadBytes>>20)
	}
	pr := Parse(raw)
	if len(pr.Entries) == 0 {
		return Wordlist{}, pr, fmt.Errorf("%w: no usable entries", ErrInvalid)
	}
	content := strings.Join(pr.Entries, "\n")
	row, err := s.q.CreateWordlist(ctx, db.CreateWordlistParams{
		ID: uuid.New(), Name: name, Description: description,
		EntryCount: int32(len(pr.Entries)), SizeBytes: int32(len(content)), Content: content,
	})
	if err != nil {
		return Wordlist{}, pr, err
	}
	w := Wordlist{ID: row.ID, Name: row.Name, Description: row.Description, EntryCount: row.EntryCount, SizeBytes: row.SizeBytes, CreatedAt: row.CreatedAt}
	w.Preview = preview(pr.Entries)
	return w, pr, nil
}

func preview(entries []string) []string {
	if len(entries) > 20 {
		return entries[:20]
	}
	return entries
}

func (s *Service) List(ctx context.Context) ([]Wordlist, error) {
	rows, err := s.q.ListWordlists(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Wordlist, len(rows))
	for i, r := range rows {
		out[i] = Wordlist{ID: r.ID, Name: r.Name, Description: r.Description, EntryCount: r.EntryCount, SizeBytes: r.SizeBytes, CreatedAt: r.CreatedAt}
	}
	return out, nil
}

// Get returns metadata plus a preview.
func (s *Service) Get(ctx context.Context, id uuid.UUID) (Wordlist, error) {
	w, entries, err := s.Entries(ctx, id)
	if err != nil {
		return w, err
	}
	w.Preview = preview(entries)
	return w, nil
}

// Entries returns the wordlist with all its entries.
func (s *Service) Entries(ctx context.Context, id uuid.UUID) (Wordlist, []string, error) {
	r, err := s.q.GetWordlist(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return Wordlist{}, nil, ErrNotFound
	}
	if err != nil {
		return Wordlist{}, nil, err
	}
	w := Wordlist{ID: r.ID, Name: r.Name, Description: r.Description, EntryCount: r.EntryCount, SizeBytes: r.SizeBytes, CreatedAt: r.CreatedAt}
	return w, strings.Split(r.Content, "\n"), nil
}

func (s *Service) Delete(ctx context.Context, id uuid.UUID) error {
	n, err := s.q.DeleteWordlist(ctx, id)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
