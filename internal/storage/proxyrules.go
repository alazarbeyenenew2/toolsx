package storage

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"wsw/internal/proxy"
)

// ProxyRules persists proxy match/replace rules per project.
type ProxyRules struct {
	pool *pgxpool.Pool
}

func NewProxyRules(pool *pgxpool.Pool) *ProxyRules { return &ProxyRules{pool: pool} }

var _ proxy.RuleStore = (*ProxyRules)(nil)

// LoadRules returns the project's rules (empty when none are saved).
func (s *ProxyRules) LoadRules(ctx context.Context, projectID uuid.UUID) ([]proxy.MatchRule, error) {
	var raw []byte
	err := s.pool.QueryRow(ctx, `SELECT rules FROM proxy_match_rules WHERE project_id = $1`, projectID).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return []proxy.MatchRule{}, nil
	}
	if err != nil {
		return nil, err
	}
	rules := []proxy.MatchRule{}
	if err := json.Unmarshal(raw, &rules); err != nil {
		return nil, err
	}
	return rules, nil
}

// SaveRules replaces the project's rules.
func (s *ProxyRules) SaveRules(ctx context.Context, projectID uuid.UUID, rules []proxy.MatchRule) error {
	raw, err := json.Marshal(rules)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO proxy_match_rules (project_id, rules, updated_at) VALUES ($1, $2, now())
		ON CONFLICT (project_id) DO UPDATE SET rules = EXCLUDED.rules, updated_at = now()`, projectID, raw)
	return err
}
