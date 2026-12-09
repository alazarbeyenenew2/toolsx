// Package project manages projects and their authorised scope entries.
package project

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.uber.org/zap"

	"wsw/internal/storage/db"
)

var (
	ErrNotFound = errors.New("project not found")
	ErrInvalid  = errors.New("invalid project")
)

type ScopeInput struct {
	Host string `json:"host"`
	Type string `json:"type"` // exact | subdomains
}

type CreateInput struct {
	Name        string       `json:"name"`
	Description string       `json:"description"`
	Scopes      []ScopeInput `json:"scopes"`
}

type Project struct {
	ID            uuid.UUID         `json:"id"`
	Name          string            `json:"name"`
	Description   string            `json:"description"`
	Scopes        []db.ProjectScope `json:"scopes"`
	EndpointCount int64             `json:"endpoint_count"`
	ScanCount     int64             `json:"scan_count"`
	CreatedAt     time.Time         `json:"created_at"`
	UpdatedAt     time.Time         `json:"updated_at"`
}

type Service struct {
	pool *pgxpool.Pool
	q    *db.Queries
	log  *zap.Logger
}

func NewService(pool *pgxpool.Pool) *Service {
	return &Service{pool: pool, q: db.New(pool), log: zap.NewNop()}
}

// SetLogger sets the logger used for background purge errors.
func (s *Service) SetLogger(l *zap.Logger) { s.log = l }

// NormalizeScopeHost validates a scope host entry ("example.com",
// "example.com:8443"). Schemes and paths are stripped.
func NormalizeScopeHost(h string) (string, error) {
	h = strings.ToLower(strings.TrimSpace(h))
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	h = strings.TrimPrefix(h, "*.")
	host := h
	if hh, _, err := net.SplitHostPort(h); err == nil {
		host = hh
	}
	if host == "" || strings.ContainsAny(host, " *@") {
		return "", ErrInvalid
	}
	return h, nil
}

func (s *Service) Create(ctx context.Context, in CreateInput) (Project, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 200 || len(in.Description) > 5000 {
		return Project{}, ErrInvalid
	}
	id := uuid.New()
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		if _, err := q.CreateProject(ctx, db.CreateProjectParams{ID: id, Name: in.Name, Description: in.Description}); err != nil {
			return err
		}
		for _, sc := range in.Scopes {
			host, err := NormalizeScopeHost(sc.Host)
			if err != nil {
				return ErrInvalid
			}
			typ := sc.Type
			if typ != "subdomains" {
				typ = "exact"
			}
			if typ == "subdomains" && !strings.Contains(host, ".") {
				return ErrInvalid
			}
			if err := q.AddProjectScope(ctx, db.AddProjectScopeParams{ID: uuid.New(), ProjectID: id, AllowedHost: host, ScopeType: typ}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return Project{}, err
	}
	return s.Get(ctx, id)
}

func (s *Service) Get(ctx context.Context, id uuid.UUID) (Project, error) {
	p, err := s.q.GetProject(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return Project{}, ErrNotFound
	}
	if err != nil {
		return Project{}, err
	}
	return s.enrich(ctx, p)
}

func (s *Service) enrich(ctx context.Context, p db.Project) (Project, error) {
	out := Project{ID: p.ID, Name: p.Name, Description: p.Description, CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt}
	var err error
	if out.Scopes, err = s.q.ListProjectScopes(ctx, p.ID); err != nil {
		return out, err
	}
	sum, err := s.q.ProjectSummary(ctx, p.ID)
	if err != nil {
		return out, err
	}
	out.EndpointCount, out.ScanCount = sum.EndpointCount, sum.ScanCount
	return out, nil
}

func (s *Service) List(ctx context.Context) ([]Project, error) {
	rows, err := s.q.ListProjects(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Project, 0, len(rows))
	for _, r := range rows {
		p, err := s.enrich(ctx, r)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// Delete hides the project immediately and removes its data in the
// background: a large project's cascade takes minutes, far longer than a
// request may run. An interrupted purge is resumed by PurgeDeleted at startup.
func (s *Service) Delete(ctx context.Context, id uuid.UUID) error {
	n, err := s.q.MarkProjectDeleted(ctx, id)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	go func() {
		if err := s.purge(context.Background(), id); err != nil {
			s.log.Error("purge deleted project", zap.Stringer("project_id", id), zap.Error(err))
		}
	}()
	return nil
}

// PurgeDeleted finishes purging projects whose deletion was interrupted.
// It runs in the background and returns immediately.
func (s *Service) PurgeDeleted(ctx context.Context) error {
	ids, err := s.q.ListDeletedProjectIDs(ctx)
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	go func() {
		for _, id := range ids {
			if err := s.purge(ctx, id); err != nil {
				s.log.Error("purge deleted project", zap.Stringer("project_id", id), zap.Error(err))
			}
		}
	}()
	return nil
}

// purge removes a soft-deleted project's rows. Each step is idempotent so an
// interrupted purge can simply be rerun. The bulk child deletes come first so
// the final DELETE's per-row cascades have nothing left to do.
func (s *Service) purge(ctx context.Context, id uuid.UUID) error {
	start := time.Now()
	steps := []func(context.Context, uuid.UUID) error{
		s.q.PurgeProjectSourcesByScan,
		s.q.PurgeProjectSourcesByEndpoint,
		s.q.PurgeProjectObservations,
		s.q.PurgeProjectFormFields,
		s.q.PurgeProjectForms,
		s.q.PurgeProjectParameters,
	}
	for _, step := range steps {
		if err := step(ctx, id); err != nil {
			return err
		}
	}
	if _, err := s.q.DeleteProject(ctx, id); err != nil {
		return err
	}
	s.log.Info("purged deleted project", zap.Stringer("project_id", id), zap.Duration("took", time.Since(start)))
	return nil
}

// AllowedHosts converts project scope rows into spider allowed-host entries.
func AllowedHosts(scopes []db.ProjectScope) []string {
	out := make([]string, 0, len(scopes))
	for _, s := range scopes {
		if s.ScopeType == "subdomains" {
			out = append(out, "*."+s.AllowedHost)
		} else {
			out = append(out, s.AllowedHost)
		}
	}
	return out
}
