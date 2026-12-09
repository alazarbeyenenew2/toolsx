package intruder

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.uber.org/zap"

	"wsw/internal/event"
	"wsw/internal/storage/db"
)

// Publisher receives real-time events (the event bus).
type Publisher interface{ Publish(event.Event) }

// Sources resolve "send to Intruder" origins into raw requests (shared with
// Repeater's origins).
type Sources struct {
	History     func(ctx context.Context, id uuid.UUID) (projectID uuid.UUID, raw string, err error)
	Endpoint    func(ctx context.Context, id uuid.UUID) (projectID uuid.UUID, raw string, err error)
	Intercept   func(id uuid.UUID) (raw string, err error)
	RepeaterRun func(ctx context.Context, id uuid.UUID) (projectID uuid.UUID, raw string, err error)
}

// sink is the subset of storage the running engine writes through; a stub
// stands in for it in unit tests so the engine needs no database.
type sink interface {
	progress(ctx context.Context, id uuid.UUID, sent, errs int64) error
	finish(ctx context.Context, id uuid.UUID, status string, sent, errs int64, errMsg string) error
	insertResults(ctx context.Context, rows []db.InsertIntruderResultsParams) error
}

// Service is the Intruder facade: attack CRUD plus the running engine.
type Service struct {
	store   *Store
	sink    sink
	sender  Sender
	wl      WordlistEntries
	sources Sources
	pub     Publisher
	log     *zap.Logger

	maxRunningPerProject int

	mu   sync.Mutex
	runs map[uuid.UUID]*run
}

// NewService builds the Intruder service.
func NewService(pool *pgxpool.Pool, sender Sender, wl WordlistEntries, sources Sources, pub Publisher, log *zap.Logger) *Service {
	if log == nil {
		log = zap.NewNop()
	}
	st := NewStore(pool)
	return &Service{
		store: st, sink: st, sender: sender, wl: wl, sources: sources, pub: pub, log: log,
		maxRunningPerProject: 3, runs: map[uuid.UUID]*run{},
	}
}

// RecoverInterrupted flags attacks left running by a crash. Call at startup.
func (e *Service) RecoverInterrupted(ctx context.Context) error {
	return e.store.MarkInterrupted(ctx)
}

// --- CRUD passthrough (with origin resolution) ---

const blankRequest = "GET https://example.com/?q=§test§ HTTP/1.1\nUser-Agent: ToolsX-Intruder\nAccept: */*\n\n"

// CreateInput mirrors Repeater's create origins plus a raw template.
type CreateInput struct {
	Name            string     `json:"name"`
	Raw             string     `json:"raw"`
	FromHistory     *uuid.UUID `json:"from_history"`
	FromEndpoint    *uuid.UUID `json:"from_endpoint"`
	FromIntercept   *uuid.UUID `json:"from_intercept"`
	FromRepeaterRun *uuid.UUID `json:"from_repeater_run"`
}

// Create makes a draft attack, resolving an origin to a raw request.
func (e *Service) Create(ctx context.Context, projectID uuid.UUID, in CreateInput) (Attack, error) {
	raw, origin := in.Raw, "manual"
	resolve := func(pid uuid.UUID, r string, label string, err error) (string, string, error) {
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
	case in.FromHistory != nil && e.sources.History != nil:
		pid, r, e2 := e.sources.History(ctx, *in.FromHistory)
		raw, origin, err = resolve(pid, r, "history", e2)
	case in.FromEndpoint != nil && e.sources.Endpoint != nil:
		pid, r, e2 := e.sources.Endpoint(ctx, *in.FromEndpoint)
		raw, origin, err = resolve(pid, r, "endpoint", e2)
	case in.FromRepeaterRun != nil && e.sources.RepeaterRun != nil:
		pid, r, e2 := e.sources.RepeaterRun(ctx, *in.FromRepeaterRun)
		raw, origin, err = resolve(pid, r, "repeater", e2)
	case in.FromIntercept != nil && e.sources.Intercept != nil:
		r, e2 := e.sources.Intercept(*in.FromIntercept)
		raw, origin, err = r, "intercept", e2
	case raw == "":
		raw = blankRequest
	}
	if err != nil {
		return Attack{}, err
	}
	name := in.Name
	if name == "" {
		name = DefaultName(raw)
	}
	cfg := Config{}
	cfg.Defaults()
	return e.store.Create(ctx, projectID, truncate(name, 80), raw, cfg, origin)
}

// DefaultName derives "Intruder: METHOD /path".
func DefaultName(raw string) string {
	return "Intruder: " + requestLineName(raw)
}

func (e *Service) List(ctx context.Context, projectID uuid.UUID) ([]Attack, error) {
	return e.store.List(ctx, projectID)
}
func (e *Service) Get(ctx context.Context, id uuid.UUID) (Attack, error) { return e.store.Get(ctx, id) }

func (e *Service) Update(ctx context.Context, id uuid.UUID, name, raw *string, cfg *Config) (Attack, error) {
	a, err := e.store.get(ctx, id)
	if err != nil {
		return Attack{}, err
	}
	if a.Status == "running" || a.Status == "paused" {
		return Attack{}, fmt.Errorf("stop the attack before editing it")
	}
	if cfg != nil {
		cfg.Defaults()
	}
	return e.store.Update(ctx, id, name, raw, cfg)
}

func (e *Service) Delete(ctx context.Context, id uuid.UUID) error {
	e.stopRun(id)
	return e.store.Delete(ctx, id)
}

// Duplicate copies an attack's template and config into a new draft.
func (e *Service) Duplicate(ctx context.Context, id uuid.UUID) (Attack, error) {
	a, err := e.store.Get(ctx, id)
	if err != nil {
		return Attack{}, err
	}
	return e.store.Create(ctx, a.ProjectID, truncate(a.Name+" (copy)", 80), a.RawTemplate, a.Config, a.Origin)
}

func (e *Service) Results(ctx context.Context, id uuid.UUID, f ResultFilter) ([]ResultRow, int64, error) {
	return e.store.Results(ctx, id, f)
}
func (e *Service) Result(ctx context.Context, id uuid.UUID, idx int64) (Result, error) {
	return e.store.Result(ctx, id, idx)
}
func (e *Service) ExportRows(ctx context.Context, id uuid.UUID, fn func(ResultRow) error) error {
	return e.store.ExportRows(ctx, id, fn)
}

// Preview validates the config and returns the request count plus the first
// few payload tuples, without sending anything.
type Preview struct {
	Positions int        `json:"positions"`
	Total     int64      `json:"total"`
	Sample    [][]string `json:"sample"`
}

func (e *Service) Preview(ctx context.Context, id uuid.UUID) (Preview, error) {
	a, err := e.store.Get(ctx, id)
	if err != nil {
		return Preview{}, err
	}
	tpl, err := ParseTemplate(a.RawTemplate)
	if err != nil {
		return Preview{}, err
	}
	gen, _, err := a.Config.Build(ctx, tpl.Positions(), e.wl)
	if err != nil {
		return Preview{}, err
	}
	p := Preview{Positions: tpl.Positions(), Total: gen.Total()}
	for i := int64(0); i < gen.Total() && i < 20; i++ {
		sent, _ := gen.RenderPayloads(tpl, i)
		p.Sample = append(p.Sample, sent)
	}
	return p, nil
}

// --- lifecycle ---

// Start validates and launches an attack from scratch (clears old results).
func (e *Service) Start(ctx context.Context, id uuid.UUID) (Attack, error) {
	return e.launch(ctx, id, true)
}

// Resume continues an interrupted/stopped attack after its last stored index.
func (e *Service) Resume(ctx context.Context, id uuid.UUID) (Attack, error) {
	return e.launch(ctx, id, false)
}

func (e *Service) launch(ctx context.Context, id uuid.UUID, fresh bool) (Attack, error) {
	a, err := e.store.Get(ctx, id)
	if err != nil {
		return Attack{}, err
	}
	// Unpause a paused run instead of relaunching.
	if a.Status == "paused" {
		if e.unpause(id) {
			a.Status = "running"
			return a, nil
		}
	}
	e.mu.Lock()
	if _, live := e.runs[id]; live {
		e.mu.Unlock()
		return Attack{}, fmt.Errorf("attack is already running")
	}
	running := 0
	for _, r := range e.runs {
		if r.projectID == a.ProjectID {
			running++
		}
	}
	e.mu.Unlock()
	if running >= e.maxRunningPerProject {
		return Attack{}, fmt.Errorf("already running %d attacks in this project (max %d)", running, e.maxRunningPerProject)
	}

	tpl, err := ParseTemplate(a.RawTemplate)
	if err != nil {
		return Attack{}, err
	}
	gen, an, err := a.Config.Build(ctx, tpl.Positions(), e.wl)
	if err != nil {
		return Attack{}, err
	}

	resumeFrom := int64(-1)
	if !fresh {
		if max, err := e.store.maxIdx(ctx, id); err == nil {
			resumeFrom = max
		}
		if resumeFrom >= gen.Total()-1 {
			return Attack{}, fmt.Errorf("nothing left to resume")
		}
	} else {
		if err := e.store.clearResults(ctx, id); err != nil {
			return Attack{}, err
		}
	}
	if err := e.store.startRun(ctx, id, gen.Total(), an.MatchNames(), an.ExtractNames()); err != nil {
		return Attack{}, err
	}
	e.start(ctx, a, gen, an, tpl, resumeFrom)
	e.publishStatusByID(a.ProjectID, id, "running", gen.Total(), resumeFrom+1, 0)

	out, _ := e.store.Get(context.Background(), id)
	return out, nil
}

// Pause halts dispatch; workers finish in-flight requests.
func (e *Service) Pause(ctx context.Context, id uuid.UUID) error {
	e.mu.Lock()
	r := e.runs[id]
	e.mu.Unlock()
	if r == nil {
		return fmt.Errorf("attack is not running")
	}
	r.mu.Lock()
	if !r.paused {
		r.paused = true
		r.resume = make(chan struct{})
	}
	r.mu.Unlock()
	r.status.Store("paused")
	_ = e.store.setStatus(ctx, id, "paused", "")
	e.publishStatus(r.projectID, id, "paused", r)
	return nil
}

func (e *Service) unpause(id uuid.UUID) bool {
	e.mu.Lock()
	r := e.runs[id]
	e.mu.Unlock()
	if r == nil {
		return false
	}
	r.mu.Lock()
	if r.paused {
		r.paused = false
		close(r.resume)
	}
	r.mu.Unlock()
	r.status.Store("running")
	_ = e.store.setStatus(context.Background(), id, "running", "")
	e.publishStatus(r.projectID, id, "running", r)
	return true
}

// Stop cancels a running or paused attack; stored results are kept.
func (e *Service) Stop(ctx context.Context, id uuid.UUID) error {
	if !e.stopRun(id) {
		// Not live: just mark stopped if it was interrupted/paused in DB.
		_ = e.store.setStatus(ctx, id, "stopped", "")
		return nil
	}
	return nil
}

func (e *Service) stopRun(id uuid.UUID) bool {
	e.mu.Lock()
	r := e.runs[id]
	e.mu.Unlock()
	if r == nil {
		return false
	}
	r.status.Store("stopping")
	// Wake it if paused, then cancel.
	r.mu.Lock()
	if r.paused {
		r.paused = false
		close(r.resume)
	}
	r.mu.Unlock()
	r.cancel()
	return true
}

// --- events ---

func (e *Service) publishStatus(projectID, id uuid.UUID, status string, r *run) {
	e.publishStatusByID(projectID, id, status, r.total, r.sent.Load(), r.errors.Load())
}

func (e *Service) publishStatusByID(projectID, id uuid.UUID, status string, total, sent, errs int64) {
	if e.pub == nil {
		return
	}
	e.pub.Publish(event.Event{
		Type: "intruder.status", ProjectID: projectID.String(), Time: time.Now().UTC(),
		Data: map[string]any{"attack_id": id.String(), "status": status, "total": total, "sent": sent, "errors": errs},
	})
}

func (e *Service) publishProgress(projectID, id uuid.UUID, r *run) {
	if e.pub == nil {
		return
	}
	e.pub.Publish(event.Event{
		Type: "intruder.progress", ProjectID: projectID.String(), Time: time.Now().UTC(),
		Data: map[string]any{"attack_id": id.String(), "total": r.total, "sent": r.sent.Load(), "errors": r.errors.Load()},
	})
}

// --- batch writer ---

// batchWriter buffers results and flushes them with CopyFrom so the DB
// never throttles the engine. It also drives progress persistence/events.
type batchWriter struct {
	e        *Service
	attackID uuid.UUID
	buf      []db.InsertIntruderResultsParams
	mu       sync.Mutex
	last     time.Time
	lastPub  time.Time
}

const (
	batchSize     = 400
	flushInterval = 250 * time.Millisecond
)

func newBatchWriter(e *Service, id uuid.UUID, _ *Analyzer) *batchWriter {
	return &batchWriter{e: e, attackID: id, last: time.Now()}
}

func (w *batchWriter) add(ctx context.Context, row db.InsertIntruderResultsParams) {
	w.mu.Lock()
	w.buf = append(w.buf, row)
	full := len(w.buf) >= batchSize || time.Since(w.last) >= flushInterval
	w.mu.Unlock()
	if full {
		w.flush(ctx)
	}
}

func (w *batchWriter) flush(ctx context.Context) {
	w.mu.Lock()
	rows := w.buf
	w.buf = nil
	w.last = time.Now()
	w.mu.Unlock()
	if len(rows) == 0 {
		return
	}
	bg, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := w.e.sink.insertResults(bg, rows); err != nil {
		w.e.log.Warn("intruder: store results", zap.Error(err), zap.Int("rows", len(rows)))
	}
	e := w.e
	e.mu.Lock()
	r := e.runs[w.attackID]
	e.mu.Unlock()
	if r != nil {
		_ = e.sink.progress(bg, w.attackID, r.sent.Load(), r.errors.Load())
		if time.Since(w.lastPub) >= flushInterval {
			w.lastPub = time.Now()
			e.publishProgress(r.projectID, w.attackID, r)
		}
	}
}

// requestLineName derives "METHOD /path" from a raw request's first line,
// ignoring payload markers.
func requestLineName(raw string) string {
	line, _, _ := strings.Cut(StripMarkers(raw), "\n")
	f := strings.Fields(line)
	if len(f) < 2 {
		return "request"
	}
	target := f[1]
	if u, err := url.Parse(target); err == nil && u.Path != "" {
		target = u.Path
	}
	return truncate(f[0]+" "+target, 50)
}
