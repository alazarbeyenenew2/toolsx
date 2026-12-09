package subdomain

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.uber.org/zap"

	"wsw/internal/event"
)

// Event types published while a scan runs.
const (
	EventProgress = "subdomain.progress"
	EventFound    = "subdomain.found"
	EventStatus   = "subdomain.status"
)

const (
	StatusRunning     = "running"
	StatusCompleted   = "completed"
	StatusStopped     = "stopped"
	StatusInterrupted = "interrupted"

	MaxConcurrency = 500
	MaxCandidates  = 250_000
)

// Options control one discovery run.
type Options struct {
	// Wordlist is "builtin", "none", or the id of an imported wordlist.
	Wordlist    string `json:"wordlist"`
	CT          *bool  `json:"ct,omitempty"`
	Concurrency int    `json:"concurrency"`
}

// StartRequest is the body of a new run.
type StartRequest struct {
	Domain  string  `json:"domain"`
	Options Options `json:"options"`
}

// Scan is one discovery run.
type Scan struct {
	ID          uuid.UUID  `json:"id"`
	ProjectID   uuid.UUID  `json:"project_id"`
	Domain      string     `json:"domain"`
	Options     Options    `json:"options"`
	Status      string     `json:"status"`
	Total       int        `json:"total"`
	Done        int        `json:"done"`
	Found       int        `json:"found"`
	WildcardIPs []string   `json:"wildcard_ips"`
	Notes       []string   `json:"notes"`
	CreatedAt   time.Time  `json:"created_at"`
	FinishedAt  *time.Time `json:"finished_at,omitempty"`
	Results     []Result   `json:"results,omitempty"`
}

// Result is one discovered name.
type Result struct {
	Name    string    `json:"name"`
	IPs     []string  `json:"ips"`
	CNAME   string    `json:"cname,omitempty"`
	Sources []string  `json:"sources"`
	FoundAt time.Time `json:"found_at"`
}

// DNS is the resolver interface (net.DefaultResolver satisfies it).
type DNS interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
}

// EntriesFunc loads an imported wordlist.
type EntriesFunc func(ctx context.Context, id uuid.UUID) ([]string, error)

// Publisher receives live events.
type Publisher interface{ Publish(event.Event) }

// Service runs discovery and stores results.
type Service struct {
	pool    *pgxpool.Pool
	bus     Publisher
	log     *zap.Logger
	entries EntriesFunc
	dns     DNS
	ct      CTFetcher
	maxRuns int

	mu      sync.Mutex
	running map[uuid.UUID]context.CancelFunc
	wg      sync.WaitGroup
}

func NewService(pool *pgxpool.Pool, bus Publisher, log *zap.Logger, entries EntriesFunc) *Service {
	return &Service{pool: pool, bus: bus, log: log, entries: entries, dns: net.DefaultResolver,
		ct: CrtSh(&http.Client{Timeout: 90 * time.Second}), maxRuns: 2, running: map[uuid.UUID]context.CancelFunc{}}
}

// RecoverInterrupted marks runs left running by a previous process.
func (s *Service) RecoverInterrupted(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `UPDATE subdomain_scans SET status=$1, finished_at=now(),
		notes = array_append(notes, 'server restarted during the scan') WHERE status=$2`, StatusInterrupted, StatusRunning)
	return err
}

func (o *Options) normalize() error {
	if o.Wordlist == "" {
		o.Wordlist = "builtin"
	}
	if o.CT == nil {
		t := true
		o.CT = &t
	}
	if o.Concurrency == 0 {
		o.Concurrency = 50
	}
	if o.Concurrency < 1 || o.Concurrency > MaxConcurrency {
		return invalid("concurrency must be 1–%d", MaxConcurrency)
	}
	if o.Wordlist == "none" && !*o.CT {
		return invalid("choose a wordlist, certificate transparency, or both")
	}
	return nil
}

// Start validates the request and runs discovery in the background.
func (s *Service) Start(ctx context.Context, projectID uuid.UUID, req StartRequest) (Scan, error) {
	domain, err := NormalizeDomain(req.Domain)
	if err != nil {
		return Scan{}, err
	}
	if err := req.Options.normalize(); err != nil {
		return Scan{}, err
	}
	var words []string
	switch req.Options.Wordlist {
	case "none":
	case "builtin":
		words = Builtin
	default:
		id, err := uuid.Parse(req.Options.Wordlist)
		if err != nil {
			return Scan{}, invalid("unknown wordlist")
		}
		if s.entries == nil {
			return Scan{}, invalid("wordlists are unavailable")
		}
		if words, err = s.entries(ctx, id); err != nil {
			return Scan{}, err
		}
	}
	labels := labelsFrom(words)
	if len(labels) > MaxCandidates {
		return Scan{}, invalid("wordlist has %d usable entries; the limit is %d", len(labels), MaxCandidates)
	}

	s.mu.Lock()
	if len(s.running) >= s.maxRuns {
		s.mu.Unlock()
		return Scan{}, fmt.Errorf("%w (max %d at a time)", ErrTooMany, s.maxRuns)
	}
	sc := Scan{ID: uuid.New(), ProjectID: projectID, Domain: domain, Options: req.Options, Status: StatusRunning,
		WildcardIPs: []string{}, Notes: []string{}, CreatedAt: time.Now().UTC()}
	opts, _ := json.Marshal(sc.Options)
	if _, err := s.pool.Exec(ctx, `INSERT INTO subdomain_scans (id, project_id, domain, options, status, created_at) VALUES ($1,$2,$3,$4,$5,$6)`,
		sc.ID, projectID, domain, opts, sc.Status, sc.CreatedAt); err != nil {
		s.mu.Unlock()
		return Scan{}, err
	}
	runCtx, cancel := context.WithCancel(context.Background())
	s.running[sc.ID] = cancel
	s.wg.Add(1)
	s.mu.Unlock()

	go func() {
		defer s.wg.Done()
		s.run(runCtx, sc, labels)
	}()
	return sc, nil
}

func (s *Service) publish(sc Scan, typ string, data map[string]any) {
	if s.bus == nil {
		return
	}
	data["scan_id"] = sc.ID.String()
	s.bus.Publish(event.Event{Type: typ, ScanID: sc.ID.String(), ProjectID: sc.ProjectID.String(), Data: data})
}

func (s *Service) note(sc Scan, msg string) {
	if _, err := s.pool.Exec(context.Background(), `UPDATE subdomain_scans SET notes = array_append(notes, $2) WHERE id=$1`, sc.ID, msg); err != nil {
		s.log.Warn("subdomain: note", zap.Error(err))
	}
}

func randomLabel() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "tx-" + hex.EncodeToString(b)
}

// lookup resolves name; ok is false when it does not exist.
func (s *Service) lookup(ctx context.Context, name string) (ips []string, cname string, ok bool) {
	lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := s.dns.LookupHost(lctx, name)
	if err != nil || len(addrs) == 0 {
		return nil, "", false
	}
	if c, err := s.dns.LookupCNAME(lctx, name); err == nil {
		c = strings.TrimSuffix(strings.ToLower(c), ".")
		if c != name {
			cname = c
		}
	}
	sortIPs(addrs)
	return addrs, cname, true
}

func sortIPs(ips []string) {
	sort.Slice(ips, func(i, j int) bool {
		a, e1 := netip.ParseAddr(ips[i])
		b, e2 := netip.ParseAddr(ips[j])
		if e1 != nil || e2 != nil {
			return ips[i] < ips[j]
		}
		return a.Less(b)
	})
}

// detectWildcard resolves two random names; any answer means wildcard DNS.
func (s *Service) detectWildcard(ctx context.Context, domain string) map[string]bool {
	set := map[string]bool{}
	for i := 0; i < 2; i++ {
		if ips, _, ok := s.lookup(ctx, randomLabel()+"."+domain); ok {
			for _, ip := range ips {
				set[ip] = true
			}
		}
	}
	return set
}

func (s *Service) run(ctx context.Context, sc Scan, labels []string) {
	defer func() {
		s.mu.Lock()
		if c, ok := s.running[sc.ID]; ok {
			c()
			delete(s.running, sc.ID)
		}
		s.mu.Unlock()
	}()
	s.publish(sc, EventStatus, map[string]any{"status": StatusRunning})

	wild := s.detectWildcard(ctx, sc.Domain)
	if len(wild) > 0 {
		ips := make([]string, 0, len(wild))
		for ip := range wild {
			ips = append(ips, ip)
		}
		sortIPs(ips)
		_, _ = s.pool.Exec(context.Background(), `UPDATE subdomain_scans SET wildcard_ips=$2 WHERE id=$1`, sc.ID, ips)
		s.note(sc, "Wildcard DNS detected: brute-force names that only resolve to "+strings.Join(ips, ", ")+" are ignored")
	}

	// Candidates and where each came from.
	sources := map[string][]string{sc.Domain: {"apex"}}
	order := []string{sc.Domain}
	add := func(name, src string) {
		if _, ok := sources[name]; !ok {
			order = append(order, name)
		}
		for _, x := range sources[name] {
			if x == src {
				return
			}
		}
		sources[name] = append(sources[name], src)
	}
	if *sc.Options.CT && s.ct != nil {
		names, err := s.ct(ctx, sc.Domain)
		if err != nil {
			s.note(sc, "Certificate transparency lookup failed: "+err.Error())
		} else {
			for _, n := range names {
				add(n, "ct")
			}
			s.note(sc, fmt.Sprintf("Certificate transparency listed %d names", len(names)))
		}
	}
	for _, l := range labels {
		add(l+"."+sc.Domain, "wordlist")
	}

	total := len(order)
	_, _ = s.pool.Exec(context.Background(), `UPDATE subdomain_scans SET total=$2 WHERE id=$1`, sc.ID, total)
	var done, found atomic.Int64
	snapshot := func() map[string]any {
		return map[string]any{"total": total, "done": done.Load(), "found": found.Load()}
	}
	flush := func() {
		_, err := s.pool.Exec(context.Background(), `UPDATE subdomain_scans SET done=$2, found=$3 WHERE id=$1`, sc.ID, done.Load(), found.Load())
		if err != nil {
			s.log.Warn("subdomain: progress", zap.Error(err))
		}
	}
	stopTick := make(chan struct{})
	tickDone := make(chan struct{})
	go func() {
		defer close(tickDone)
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-stopTick:
				return
			case <-t.C:
				flush()
				s.publish(sc, EventProgress, snapshot())
			}
		}
	}()

	jobs := make(chan string)
	var wg sync.WaitGroup
	for i := 0; i < sc.Options.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for name := range jobs {
				src := sources[name]
				ips, cname, ok := s.lookup(ctx, name)
				if ctx.Err() != nil {
					return
				}
				done.Add(1)
				fromCT := contains(src, "ct")
				if !ok && !fromCT {
					continue // brute-force miss
				}
				if ok && !fromCT && len(wild) > 0 && allIn(ips, wild) {
					continue // wildcard answer
				}
				if ips == nil {
					ips = []string{}
				}
				r := Result{Name: name, IPs: ips, CNAME: cname, Sources: src, FoundAt: time.Now().UTC()}
				if err := s.save(sc.ID, r); err != nil {
					s.log.Warn("subdomain: save", zap.Error(err))
					continue
				}
				found.Add(1)
				s.publish(sc, EventFound, map[string]any{"result": r})
			}
		}()
	}
feed:
	for _, n := range order {
		select {
		case jobs <- n:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	close(stopTick)
	<-tickDone

	status := StatusCompleted
	if ctx.Err() != nil {
		status = StatusStopped
	}
	flush()
	if _, err := s.pool.Exec(context.Background(), `UPDATE subdomain_scans SET status=$2, finished_at=now() WHERE id=$1`, sc.ID, status); err != nil {
		s.log.Warn("subdomain: finish", zap.Error(err))
	}
	data := snapshot()
	data["status"] = status
	s.publish(sc, EventStatus, data)
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func allIn(ips []string, set map[string]bool) bool {
	for _, ip := range ips {
		if !set[ip] {
			return false
		}
	}
	return true
}

func (s *Service) save(scanID uuid.UUID, r Result) error {
	_, err := s.pool.Exec(context.Background(), `INSERT INTO subdomain_results (scan_id, name, ips, cname, sources, found_at)
		VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (scan_id, name) DO UPDATE SET ips=EXCLUDED.ips, cname=EXCLUDED.cname, sources=EXCLUDED.sources`,
		scanID, r.Name, r.IPs, r.CNAME, r.Sources, r.FoundAt)
	return err
}

// Stop cancels a running scan.
func (s *Service) Stop(id uuid.UUID) error {
	s.mu.Lock()
	cancel, ok := s.running[id]
	s.mu.Unlock()
	if !ok {
		return ErrNotRunning
	}
	cancel()
	return nil
}

// Shutdown stops all runs and waits for them to record their state.
func (s *Service) Shutdown(ctx context.Context) {
	s.mu.Lock()
	for _, c := range s.running {
		c()
	}
	s.mu.Unlock()
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

const cols = `id, project_id, domain, options, status, total, done, found, wildcard_ips, notes, created_at, finished_at`

func row(r pgx.Row) (Scan, error) {
	var sc Scan
	var opts []byte
	err := r.Scan(&sc.ID, &sc.ProjectID, &sc.Domain, &opts, &sc.Status, &sc.Total, &sc.Done, &sc.Found, &sc.WildcardIPs, &sc.Notes,
		&sc.CreatedAt, &sc.FinishedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return sc, ErrNotFound
	}
	if err != nil {
		return sc, err
	}
	_ = json.Unmarshal(opts, &sc.Options)
	return sc, nil
}

// List returns a project's runs, newest first.
func (s *Service) List(ctx context.Context, projectID uuid.UUID) ([]Scan, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+cols+` FROM subdomain_scans WHERE project_id=$1 ORDER BY created_at DESC LIMIT 200`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Scan{}
	for rows.Next() {
		sc, err := row(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sc)
	}
	return out, rows.Err()
}

// Get returns a run with its results, sorted by name.
func (s *Service) Get(ctx context.Context, id uuid.UUID) (Scan, error) {
	sc, err := row(s.pool.QueryRow(ctx, `SELECT `+cols+` FROM subdomain_scans WHERE id=$1`, id))
	if err != nil {
		return sc, err
	}
	rows, err := s.pool.Query(ctx, `SELECT name, ips, cname, sources, found_at FROM subdomain_results WHERE scan_id=$1`, id)
	if err != nil {
		return sc, err
	}
	defer rows.Close()
	sc.Results = []Result{}
	for rows.Next() {
		var r Result
		if err := rows.Scan(&r.Name, &r.IPs, &r.CNAME, &r.Sources, &r.FoundAt); err != nil {
			return sc, err
		}
		sc.Results = append(sc.Results, r)
	}
	sort.Slice(sc.Results, func(i, j int) bool { return reverseKey(sc.Results[i].Name) < reverseKey(sc.Results[j].Name) })
	return sc, rows.Err()
}

// reverseKey sorts names hierarchically (a.b.example.com after b.example.com).
func reverseKey(n string) string {
	p := strings.Split(n, ".")
	for i, j := 0, len(p)-1; i < j; i, j = i+1, j-1 {
		p[i], p[j] = p[j], p[i]
	}
	return strings.Join(p, ".")
}

// Delete stops (if needed) and removes a run.
func (s *Service) Delete(ctx context.Context, id uuid.UUID) error {
	_ = s.Stop(id)
	tag, err := s.pool.Exec(ctx, `DELETE FROM subdomain_scans WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
