package intruder

import (
	"context"
	"fmt"
	"math/big"
	"strings"

	"github.com/google/uuid"
)

// PayloadKind names a payload source type.
type PayloadKind string

const (
	KindList     PayloadKind = "list"
	KindWordlist PayloadKind = "wordlist"
	KindNumbers  PayloadKind = "numbers"
	KindCharset  PayloadKind = "charset"
	KindNull     PayloadKind = "null"
	KindFile     PayloadKind = "file" // runtime-uploaded list, stored with the attack
)

// PayloadSet is one configured source plus its processing rules.
type PayloadSet struct {
	Kind  PayloadKind `json:"kind"`
	Rules []Rule      `json:"rules,omitempty"`

	// list / file
	Items []string `json:"items,omitempty"`
	// wordlist
	WordlistID *uuid.UUID `json:"wordlist_id,omitempty"`
	// numbers
	From    string `json:"from,omitempty"`
	To      string `json:"to,omitempty"`
	Step    string `json:"step,omitempty"`
	Hex     bool   `json:"hex,omitempty"`
	Padding int    `json:"padding,omitempty"`
	// charset
	Charset string `json:"charset,omitempty"`
	MinLen  int    `json:"min_len,omitempty"`
	MaxLen  int    `json:"max_len,omitempty"`
	// null
	Count int `json:"count,omitempty"`
}

// BodyMode controls which response bodies are stored.
type BodyMode string

const (
	BodyAll         BodyMode = "all"
	BodyNone        BodyMode = "none"
	BodyInteresting BodyMode = "interesting" // matched or anomalous only
)

// Config is the full, persisted attack configuration (JSONB column).
type Config struct {
	Attack          AttackType    `json:"attack"`
	Sets            []PayloadSet  `json:"sets"`
	Match           []MatchRule   `json:"match,omitempty"`
	Extract         []ExtractRule `json:"extract,omitempty"`
	Concurrency     int           `json:"concurrency"`
	RequestsPerSec  float64       `json:"requests_per_sec"`
	DelayMs         int           `json:"delay_ms"`
	JitterMs        int           `json:"jitter_ms"`
	TimeoutSec      int           `json:"timeout_sec"`
	Retries         int           `json:"retries"`
	FollowRedirects bool          `json:"follow_redirects"`
	BodyMode        BodyMode      `json:"body_mode"`
	MaxBodyBytes    int           `json:"max_body_bytes"`
	Anomaly         bool          `json:"anomaly"`
}

// Defaults fills unset fields with sensible values.
func (c *Config) Defaults() {
	if c.Attack == "" {
		c.Attack = Sniper
	}
	if c.Concurrency <= 0 {
		c.Concurrency = 20
	}
	if c.Concurrency > MaxConcurrency {
		c.Concurrency = MaxConcurrency
	}
	if c.TimeoutSec <= 0 {
		c.TimeoutSec = 30
	}
	if c.BodyMode == "" {
		c.BodyMode = BodyInteresting
	}
	if c.MaxBodyBytes <= 0 {
		c.MaxBodyBytes = 64 << 10
	}
	if c.MaxBodyBytes > maxStoredBody {
		c.MaxBodyBytes = maxStoredBody
	}
}

const (
	// MaxConcurrency bounds the worker pool.
	MaxConcurrency = 200
	maxStoredBody  = 1 << 20
)

// WordlistEntries resolves a saved wordlist to its entries.
type WordlistEntries func(ctx context.Context, id uuid.UUID) ([]string, error)

// Build validates the config and constructs the generator and analyzer.
// wl may be nil when no wordlist sets are used.
func (c *Config) Build(ctx context.Context, positions int, wl WordlistEntries) (*Generator, *Analyzer, error) {
	if len(c.Sets) == 0 {
		return nil, nil, fmt.Errorf("configure at least one payload set")
	}
	// Sniper and battering ram use only the first set; the others need one
	// per position.
	need := positions
	if c.Attack == Sniper || c.Attack == BatteringRam {
		need = 1
	}
	if len(c.Sets) < need {
		return nil, nil, fmt.Errorf("%s needs %d payload set(s), %d configured", c.Attack, need, len(c.Sets))
	}
	sets := make([]PayloadSource, 0, len(c.Sets))
	for i, ps := range c.Sets {
		src, err := ps.source(ctx, wl)
		if err != nil {
			return nil, nil, fmt.Errorf("payload set %d: %w", i+1, err)
		}
		proc, err := NewProcessed(src, ps.Rules)
		if err != nil {
			return nil, nil, fmt.Errorf("payload set %d: %w", i+1, err)
		}
		sets = append(sets, proc)
	}
	gen, err := NewGenerator(c.Attack, positions, sets)
	if err != nil {
		return nil, nil, err
	}
	an, err := NewAnalyzer(c.Match, c.Extract)
	if err != nil {
		return nil, nil, err
	}
	return gen, an, nil
}

func (ps PayloadSet) source(ctx context.Context, wl WordlistEntries) (PayloadSource, error) {
	switch ps.Kind {
	case KindList, KindFile:
		return NewList(ps.Items), nil
	case KindNull:
		n := ps.Count
		if n <= 0 {
			n = 1
		}
		return nullSource{n: int64(n)}, nil
	case KindWordlist:
		if ps.WordlistID == nil {
			return nil, fmt.Errorf("no wordlist selected")
		}
		if wl == nil {
			return nil, fmt.Errorf("wordlists are unavailable")
		}
		items, err := wl(ctx, *ps.WordlistID)
		if err != nil {
			return nil, err
		}
		return NewList(items), nil
	case KindNumbers:
		from, ok1 := new(big.Int).SetString(strings.TrimSpace(orZero(ps.From)), base(ps.Hex))
		to, ok2 := new(big.Int).SetString(strings.TrimSpace(orZero(ps.To)), base(ps.Hex))
		step := big.NewInt(1)
		if s := strings.TrimSpace(ps.Step); s != "" {
			v, ok := new(big.Int).SetString(s, base(ps.Hex))
			if !ok {
				return nil, fmt.Errorf("invalid step %q", ps.Step)
			}
			step = v
		}
		if !ok1 || !ok2 {
			return nil, fmt.Errorf("invalid number range")
		}
		return NewNumbers(from, to, step, ps.Hex, ps.Padding)
	case KindCharset:
		return NewCharset(ps.Charset, ps.MinLen, ps.MaxLen)
	default:
		return nil, fmt.Errorf("unknown payload kind %q", ps.Kind)
	}
}

func base(hex bool) int {
	if hex {
		return 16
	}
	return 10
}
func orZero(s string) string {
	if strings.TrimSpace(s) == "" {
		return "0"
	}
	return s
}
