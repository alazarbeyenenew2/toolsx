// Package scan orchestrates crawler runs: it persists scan records, routes
// events to the bus, and exposes pause/resume/stop and live statistics.
package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.uber.org/zap"

	"wsw/internal/event"
	"wsw/internal/project"
	"wsw/internal/spider"
	"wsw/internal/storage"
	"wsw/internal/storage/db"
	"wsw/internal/wordlist"
)

const (
	StatusPending     = "pending"
	StatusQueued      = "queued"
	StatusRunning     = "running"
	StatusPaused      = "paused"
	StatusCompleted   = "completed"
	StatusStopped     = "stopped"
	StatusFailed      = "failed"
	StatusInterrupted = "interrupted"
)

// MaxBatchTargets bounds how many targets one request may queue (scans
// beyond the concurrency limit wait as "queued").
const MaxBatchTargets = 500

var (
	ErrNotFound       = errors.New("scan not found")
	ErrNotActive      = errors.New("scan is not active")
	ErrTooManyScans   = errors.New("too many concurrent scans")
	ErrNoScope        = errors.New("target host is not in the project's authorised scope")
	ErrInvalidTargets = errors.New("invalid targets")
)

// Scan is the API representation of a scan.
type Scan struct {
	ID            uuid.UUID       `json:"id"`
	ProjectID     uuid.UUID       `json:"project_id"`
	TargetURL     string          `json:"target_url"`
	Status        string          `json:"status"`
	Configuration json.RawMessage `json:"configuration"`
	Statistics    json.RawMessage `json:"statistics"`
	Error         string          `json:"error"`
	StartedAt     *time.Time      `json:"started_at"`
	CompletedAt   *time.Time      `json:"completed_at"`
	CreatedAt     time.Time       `json:"created_at"`
	Live          bool            `json:"live"`
}

func fromRow(s db.Scan) Scan {
	return Scan{ID: s.ID, ProjectID: s.ProjectID, TargetURL: s.TargetUrl, Status: s.Status,
		Configuration: s.Configuration, Statistics: s.Statistics, Error: s.Error,
		StartedAt: s.StartedAt, CompletedAt: s.CompletedAt, CreatedAt: s.CreatedAt}
}

type run struct {
	crawler *spider.Crawler
	ctx     context.Context
	cancel  context.CancelFunc
	stopped bool
	queued  bool // waiting for a free slot
	done    chan struct{}
}

// Options configure the manager.
type Options struct {
	MaxConcurrentScans int
	// RequireProjectScope rejects targets whose host is not listed in the
	// project's scope entries (when the project has any).
	RequireProjectScope bool
	// AllowPrivateNetworks is the server-wide permission for scans to
	// request private/loopback addresses. Scans can only enable
	// allow_private_networks if this is true.
	AllowPrivateNetworks bool
}

type Manager struct {
	pool     *pgxpool.Pool
	q        *db.Queries
	projects *project.Service
	words    *wordlist.Service
	bus      *event.Bus
	log      *zap.Logger
	opts     Options

	mu      sync.Mutex
	active  map[uuid.UUID]*run // running and queued scans
	waiting []uuid.UUID        // FIFO of queued scans
	base    context.Context
	stop    context.CancelFunc
	wg      sync.WaitGroup
}

func NewManager(pool *pgxpool.Pool, projects *project.Service, words *wordlist.Service, bus *event.Bus, log *zap.Logger, opts Options) *Manager {
	if opts.MaxConcurrentScans <= 0 {
		opts.MaxConcurrentScans = 3
	}
	base, stop := context.WithCancel(context.Background())
	return &Manager{pool: pool, q: db.New(pool), projects: projects, words: words, bus: bus, log: log, opts: opts,
		active: map[uuid.UUID]*run{}, base: base, stop: stop}
}

// RecoverInterrupted marks scans left active by a previous process.
func (m *Manager) RecoverInterrupted(ctx context.Context) error {
	n, err := m.q.MarkInterruptedScans(ctx)
	if n > 0 {
		m.log.Info("marked interrupted scans", zap.Int64("count", n))
	}
	return err
}

// Start validates cfg against the project scope, persists a scan and
// starts crawling in the background.
func (m *Manager) Start(ctx context.Context, projectID uuid.UUID, cfg spider.Config) (Scan, error) {
	p, err := m.projects.Get(ctx, projectID)
	if err != nil {
		return Scan{}, err
	}
	// A target that is itself a private/lab address was chosen explicitly
	// by the user; when the server permits private scanning, enable it for
	// this scan instead of failing. Public targets keep the default block,
	// so they cannot pivot into internal networks via links or redirects.
	if !cfg.AllowPrivateNetworks && m.opts.AllowPrivateNetworks {
		if u, err := url.Parse(cfg.TargetURL); err == nil && spider.IsPrivateTarget(ctx, u.Hostname()) {
			cfg.AllowPrivateNetworks = true
			m.log.Info("private target: enabling allow_private_networks for scan", zap.String("host", u.Hostname()))
		}
	}
	if cfg.AllowPrivateNetworks && !m.opts.AllowPrivateNetworks {
		return Scan{}, fmt.Errorf("%w: private network scanning is disabled on this server (WSW_SPIDER_ALLOW_PRIVATE_NETWORKS)", spider.ErrBlockedDestination)
	}
	projectHosts := project.AllowedHosts(p.Scopes)
	if len(projectHosts) > 0 {
		target, err := url.Parse(cfg.TargetURL)
		if err != nil {
			return Scan{}, err
		}
		tmp, _ := spider.NewScope(&url.URL{Scheme: "https", Host: "scope.invalid"}, projectHosts, nil, nil)
		if m.opts.RequireProjectScope && !tmp.Allowed(target) {
			return Scan{}, ErrNoScope
		}
		cfg.AllowedHosts = append(cfg.AllowedHosts, projectHosts...)
	}

	// Resolve the wordlist; only its id/name/size go into the stored config.
	cfg.Wordlist, cfg.WordlistName, cfg.WordlistEntries = nil, "", 0
	if cfg.WordlistID != "" {
		wid, err := uuid.Parse(cfg.WordlistID)
		if err != nil {
			return Scan{}, fmt.Errorf("%w: invalid wordlist_id", wordlist.ErrInvalid)
		}
		w, entries, err := m.words.Entries(ctx, wid)
		if err != nil {
			return Scan{}, err
		}
		cfg.Wordlist, cfg.WordlistName, cfg.WordlistEntries = entries, w.Name, len(entries)
	}

	scanID := uuid.New()
	store := storage.NewSpiderStore(m.pool, projectID)
	pub := event.Func(func(e event.Event) { m.publish(e) })
	persistEvery := 0
	crawler, err := spider.New(scanID, projectID, cfg, store, pub, m.log,
		spider.WithProgress(time.Second, func(st spider.Statistics) {
			persistEvery++
			if persistEvery%5 == 0 {
				m.saveStats(scanID, st)
			}
		}))
	if err != nil {
		return Scan{}, err
	}
	conf, _ := json.Marshal(cfg.Redacted())
	row, err := m.q.CreateScan(ctx, db.CreateScanParams{ID: scanID, ProjectID: projectID, TargetUrl: cfg.TargetURL, Status: StatusPending, Configuration: conf})
	if err != nil {
		return Scan{}, err
	}

	runCtx, cancel := context.WithCancel(m.base)
	r := &run{crawler: crawler, ctx: runCtx, cancel: cancel, done: make(chan struct{})}
	m.mu.Lock()
	full := m.runningLocked() >= m.opts.MaxConcurrentScans // counted before adding r
	m.active[scanID] = r
	if full {
		// No free slot: wait in FIFO order instead of failing.
		// The status is written before the lock is released so a slot
		// freeing concurrently cannot launch the scan first.
		r.queued = true
		_ = m.q.UpdateScanStatus(ctx, db.UpdateScanStatusParams{ID: scanID, Status: StatusQueued})
		m.waiting = append(m.waiting, scanID)
		pos := len(m.waiting)
		m.mu.Unlock()
		m.publish(event.Event{Type: event.ScanQueued, ScanID: scanID.String(), ProjectID: projectID.String(), Data: map[string]any{"target_url": cfg.TargetURL, "position": pos}})
		row.Status = StatusQueued
	} else {
		m.launchLocked(scanID, r)
		m.mu.Unlock()
	}

	out := fromRow(row)
	out.Live = true
	return out, nil
}

// StartBatch starts one scan per target with a shared configuration.
// Every target is validated first, so either all are created or none.
func (m *Manager) StartBatch(ctx context.Context, projectID uuid.UUID, cfg spider.Config, targets []string) ([]Scan, error) {
	if len(targets) == 0 {
		return nil, fmt.Errorf("%w: at least one target URL is required", ErrInvalidTargets)
	}
	if len(targets) > MaxBatchTargets {
		return nil, fmt.Errorf("%w: at most %d targets per batch", ErrInvalidTargets, MaxBatchTargets)
	}
	seen := map[string]bool{}
	for i, t := range targets {
		t = strings.TrimSpace(t)
		c := cfg
		c.TargetURL = t
		if _, err := c.Validate(); err != nil {
			return nil, fmt.Errorf("%w: target %d (%s): %v", ErrInvalidTargets, i+1, t, err)
		}
		if seen[t] {
			return nil, fmt.Errorf("%w: duplicate target %s", ErrInvalidTargets, t)
		}
		seen[t] = true
		targets[i] = t
	}
	out := make([]Scan, 0, len(targets))
	for _, t := range targets {
		c := cfg
		c.TargetURL = t
		// Copy slices/maps so scans never share mutable config.
		c.AllowedHosts = append([]string(nil), cfg.AllowedHosts...)
		c.WordlistExtensions = append([]string(nil), cfg.WordlistExtensions...)
		sc, err := m.Start(ctx, projectID, c)
		if err != nil {
			return out, fmt.Errorf("target %s: %w", t, err)
		}
		out = append(out, sc)
	}
	return out, nil
}

func (m *Manager) runningLocked() int {
	n := 0
	for _, r := range m.active {
		if !r.queued {
			n++
		}
	}
	return n
}

func (m *Manager) launchLocked(id uuid.UUID, r *run) {
	r.queued = false
	m.wg.Add(1)
	go m.execute(r.ctx, id, r)
}

// startNext launches queued scans while slots are free.
func (m *Manager) startNext() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for len(m.waiting) > 0 && m.runningLocked() < m.opts.MaxConcurrentScans && m.base.Err() == nil {
		id := m.waiting[0]
		m.waiting = m.waiting[1:]
		if r, ok := m.active[id]; ok && r.queued {
			m.launchLocked(id, r)
		}
	}
}

func (m *Manager) execute(ctx context.Context, id uuid.UUID, r *run) {
	defer m.wg.Done()
	defer m.startNext()
	defer close(r.done)
	defer func() {
		m.mu.Lock()
		delete(m.active, id)
		m.mu.Unlock()
	}()
	bg := context.Background()
	if err := m.q.MarkScanStarted(bg, id); err != nil {
		m.log.Error("mark scan started", zap.Error(err))
	}

	var runErr error
	func() {
		defer func() {
			if p := recover(); p != nil {
				runErr = fmt.Errorf("crawler panic: %v", p)
				m.log.Error("crawler panic", zap.Any("panic", p), zap.String("scan_id", id.String()))
			}
		}()
		runErr = r.crawler.Run(ctx)
	}()

	st := r.crawler.Stats()
	stats, _ := json.Marshal(st)
	m.mu.Lock()
	stopped := r.stopped
	m.mu.Unlock()

	status, errMsg, evt := StatusCompleted, "", event.ScanCompleted
	switch {
	case stopped:
		status, evt = StatusStopped, event.ScanStopped
	case runErr != nil && errors.Is(runErr, context.Canceled):
		status, errMsg, evt = StatusInterrupted, "server shutting down", event.ScanFailed
	case runErr != nil:
		status, errMsg, evt = StatusFailed, runErr.Error(), event.ScanFailed
	}
	if err := m.q.FinishScan(bg, db.FinishScanParams{ID: id, Status: status, Error: errMsg, Statistics: stats}); err != nil {
		m.log.Error("finish scan", zap.Error(err))
	}
	m.publish(event.Event{Type: evt, ScanID: id.String(), ProjectID: m.projectOf(id), Data: map[string]any{"status": status, "error": errMsg, "statistics": st}})
	m.log.Info("scan finished", zap.String("scan_id", id.String()), zap.String("status", status),
		zap.Int64("requests", st.Completed+st.Failed), zap.Int64("endpoints", st.TotalEndpoints))
}

func (m *Manager) projectOf(id uuid.UUID) string {
	s, err := m.q.GetScan(context.Background(), id)
	if err != nil {
		return ""
	}
	return s.ProjectID.String()
}

// publish forwards to the bus and persists lifecycle events.
func (m *Manager) publish(e event.Event) {
	m.bus.Publish(e)
	if !event.Lifecycle(e.Type) {
		return
	}
	id, err := uuid.Parse(e.ScanID)
	if err != nil {
		return
	}
	payload, _ := json.Marshal(e.Data)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := m.q.InsertScanEvent(ctx, db.InsertScanEventParams{ScanID: id, EventType: e.Type, Payload: payload}); err != nil {
		m.log.Warn("persist scan event", zap.Error(err))
	}
	switch e.Type {
	case event.ScanPaused:
		_ = m.q.UpdateScanStatus(ctx, db.UpdateScanStatusParams{ID: id, Status: StatusPaused})
	case event.ScanResumed:
		_ = m.q.UpdateScanStatus(ctx, db.UpdateScanStatusParams{ID: id, Status: StatusRunning})
	}
}

func (m *Manager) saveStats(id uuid.UUID, st spider.Statistics) {
	b, _ := json.Marshal(st)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := m.q.SaveScanStatistics(ctx, db.SaveScanStatisticsParams{ID: id, Statistics: b}); err != nil {
		m.log.Warn("save scan statistics", zap.Error(err))
	}
}

func (m *Manager) get(id uuid.UUID) *run {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active[id]
}

func (m *Manager) Pause(id uuid.UUID) error {
	r := m.get(id)
	if r == nil || m.isQueued(r) {
		return ErrNotActive
	}
	r.crawler.Pause()
	return nil
}

func (m *Manager) Resume(id uuid.UUID) error {
	r := m.get(id)
	if r == nil || m.isQueued(r) {
		return ErrNotActive
	}
	r.crawler.Resume()
	return nil
}

func (m *Manager) isQueued(r *run) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return r.queued
}

// Stop cancels a scan (or removes it from the queue) and waits for
// workers to exit.
func (m *Manager) Stop(ctx context.Context, id uuid.UUID) error {
	r := m.get(id)
	if r == nil {
		return ErrNotActive
	}
	m.mu.Lock()
	if r.queued {
		for i, w := range m.waiting {
			if w == id {
				m.waiting = append(m.waiting[:i], m.waiting[i+1:]...)
				break
			}
		}
		delete(m.active, id)
		m.mu.Unlock()
		r.cancel()
		close(r.done)
		_ = m.q.FinishScan(ctx, db.FinishScanParams{ID: id, Status: StatusStopped, Error: "removed from queue", Statistics: []byte("{}")})
		m.publish(event.Event{Type: event.ScanStopped, ScanID: id.String(), ProjectID: m.projectOf(id), Data: map[string]any{"status": StatusStopped}})
		return nil
	}
	r.stopped = true
	m.mu.Unlock()
	r.crawler.Resume() // unblock paused workers so they observe cancellation
	r.cancel()
	select {
	case <-r.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// StopProject stops all scans of a project (used before deletion).
func (m *Manager) StopProject(ctx context.Context, projectID uuid.UUID) {
	m.mu.Lock()
	var ids []uuid.UUID
	for id := range m.active {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	for _, id := range ids {
		if s, err := m.q.GetScan(ctx, id); err == nil && s.ProjectID == projectID {
			_ = m.Stop(ctx, id)
		}
	}
}

// Get returns a scan with live status if it is running.
func (m *Manager) Get(ctx context.Context, id uuid.UUID) (Scan, error) {
	row, err := m.q.GetScan(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return Scan{}, ErrNotFound
	}
	if err != nil {
		return Scan{}, err
	}
	s := fromRow(row)
	if r := m.get(id); r != nil {
		s.Live = true
		if m.isQueued(r) {
			s.Status = StatusQueued
			return s, nil
		}
		if r.crawler.Paused() {
			s.Status = StatusPaused
		}
		b, _ := json.Marshal(r.crawler.Stats())
		s.Statistics = b
	}
	return s, nil
}

func (m *Manager) List(ctx context.Context, projectID uuid.UUID, limit int32) ([]Scan, error) {
	rows, err := m.q.ListScansByProject(ctx, db.ListScansByProjectParams{ProjectID: projectID, Limit: limit})
	if err != nil {
		return nil, err
	}
	out := make([]Scan, len(rows))
	for i, r := range rows {
		out[i] = fromRow(r)
		if run := m.get(r.ID); run != nil {
			out[i].Live = true
			if m.isQueued(run) {
				out[i].Status = StatusQueued
				continue
			}
			if run.crawler.Paused() {
				out[i].Status = StatusPaused
			}
		}
	}
	return out, nil
}

// Statistics returns live stats for active scans or the persisted final
// stats otherwise.
func (m *Manager) Statistics(ctx context.Context, id uuid.UUID) (json.RawMessage, error) {
	if r := m.get(id); r != nil {
		return json.Marshal(r.crawler.Stats())
	}
	s, err := m.q.GetScan(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return s.Statistics, nil
}

type StoredEvent struct {
	ID        int64           `json:"id"`
	Type      string          `json:"event"`
	Payload   json.RawMessage `json:"data"`
	CreatedAt time.Time       `json:"time"`
}

func (m *Manager) Events(ctx context.Context, id uuid.UUID, after int64, limit int32) ([]StoredEvent, error) {
	if _, err := m.q.GetScan(ctx, id); errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	rows, err := m.q.ListScanEvents(ctx, db.ListScanEventsParams{ScanID: id, ID: after, Limit: limit})
	if err != nil {
		return nil, err
	}
	out := make([]StoredEvent, len(rows))
	for i, r := range rows {
		out[i] = StoredEvent{ID: r.ID, Type: r.EventType, Payload: r.Payload, CreatedAt: r.CreatedAt}
	}
	return out, nil
}

// Shutdown cancels all scans (they are marked interrupted) and waits.
func (m *Manager) Shutdown(ctx context.Context) {
	m.mu.Lock()
	for _, r := range m.active {
		r.crawler.Resume()
	}
	m.mu.Unlock()
	m.stop()
	done := make(chan struct{})
	go func() { m.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// Target summarises all scans of one target URL in a project.
type Target struct {
	TargetURL     string    `json:"target_url"`
	LatestScanID  uuid.UUID `json:"latest_scan_id"`
	LatestStatus  string    `json:"latest_status"`
	LatestAt      time.Time `json:"latest_at"`
	ScanCount     int64     `json:"scan_count"`
	EndpointCount int64     `json:"endpoint_count"`
	Live          bool      `json:"live"`
}

func (m *Manager) Targets(ctx context.Context, projectID uuid.UUID) ([]Target, error) {
	rows, err := m.q.ListProjectTargets(ctx, projectID)
	if err != nil {
		return nil, err
	}
	out := make([]Target, len(rows))
	for i, r := range rows {
		t := Target{TargetURL: r.TargetUrl, LatestScanID: r.LatestScanID, LatestStatus: r.LatestStatus,
			LatestAt: r.LatestAt, ScanCount: r.ScanCount, EndpointCount: r.EndpointCount}
		if run := m.get(r.LatestScanID); run != nil {
			t.Live = true
			switch {
			case m.isQueued(run):
				t.LatestStatus = StatusQueued
			case run.crawler.Paused():
				t.LatestStatus = StatusPaused
			default:
				t.LatestStatus = StatusRunning
			}
		}
		out[i] = t
	}
	return out, nil
}
