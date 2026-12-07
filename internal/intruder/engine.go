package intruder

import (
	"context"
	"encoding/json"
	"math/rand"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"golang.org/x/time/rate"

	"wsw/internal/proxy"
	"wsw/internal/storage/db"
)

// Sender sends one raw request (implemented by *proxy.Proxy).
type Sender interface {
	Send(ctx context.Context, projectID uuid.UUID, raw string, o proxy.SendOptions) (*proxy.Exchange, error)
}

// run is a live attack.
type run struct {
	id        uuid.UUID
	projectID uuid.UUID
	cancel    context.CancelFunc

	mu     sync.Mutex
	paused bool
	resume chan struct{} // closed to wake workers when unpaused

	sent   atomic.Int64
	errors atomic.Int64
	total  int64
	status atomic.Value // string
}

func (r *run) gate(ctx context.Context) bool {
	for {
		r.mu.Lock()
		if !r.paused {
			r.mu.Unlock()
			return true
		}
		ch := r.resume
		r.mu.Unlock()
		select {
		case <-ctx.Done():
			return false
		case <-ch:
		}
	}
}

// start launches the attack in its own goroutine. resumeFrom < 0 clears any
// previous results; otherwise it continues after the highest stored index.
func (e *Service) start(parent context.Context, a Attack, gen *Generator, an *Analyzer, tpl *Template, resumeFrom int64) {
	ctx, cancel := context.WithCancel(context.Background())
	_ = parent
	r := &run{id: a.ID, projectID: a.ProjectID, cancel: cancel, resume: make(chan struct{}), total: gen.Total()}
	r.status.Store("running")
	r.sent.Store(resumeFrom + 1)

	e.mu.Lock()
	e.runs[a.ID] = r
	e.mu.Unlock()

	go e.loop(ctx, r, a, gen, an, tpl, resumeFrom)
}

func (e *Service) loop(ctx context.Context, r *run, a Attack, gen *Generator, an *Analyzer, tpl *Template, resumeFrom int64) {
	defer func() {
		e.mu.Lock()
		delete(e.runs, a.ID)
		e.mu.Unlock()
		r.cancel()
	}()

	cfg := a.Config
	limiter := (*rate.Limiter)(nil)
	if cfg.RequestsPerSec > 0 {
		limiter = rate.NewLimiter(rate.Limit(cfg.RequestsPerSec), 1)
	}

	// Baseline (index -1 conceptually): the request with no payloads. Only
	// computed on a fresh run; on resume we trust the stored results.
	var base Baseline
	if resumeFrom < 0 && cfg.Anomaly {
		if ex := e.sendOnce(ctx, r, StripMarkers(a.RawTemplate), cfg); ex != nil && ex.Error == "" {
			base = Baseline{Status: ex.Status, Length: ex.ResponseSize, Set: true}
		}
	}

	writer := newBatchWriter(e, a.ID, an)
	jobs := make(chan int64, cfg.Concurrency*2)
	var wg sync.WaitGroup
	for w := 0; w < cfg.Concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if !r.gate(ctx) {
					return
				}
				if limiter != nil {
					if err := limiter.Wait(ctx); err != nil {
						return
					}
				}
				if cfg.DelayMs > 0 || cfg.JitterMs > 0 {
					d := time.Duration(cfg.DelayMs) * time.Millisecond
					if cfg.JitterMs > 0 {
						d += time.Duration(rand.Intn(cfg.JitterMs)) * time.Millisecond
					}
					select {
					case <-ctx.Done():
						return
					case <-time.After(d):
					}
				}
				e.runOne(ctx, r, a, gen, an, tpl, base, writer, idx)
			}
		}()
	}

	feed := func() {
		for idx := resumeFrom + 1; idx < gen.Total(); idx++ {
			select {
			case <-ctx.Done():
				return
			default:
			}
			if !r.gate(ctx) {
				return
			}
			select {
			case <-ctx.Done():
				return
			case jobs <- idx:
			}
		}
	}
	feed()
	close(jobs)
	wg.Wait()
	writer.flush(context.Background())

	// Final status.
	status := "finished"
	switch s, _ := r.status.Load().(string); s {
	case "stopping":
		status = "stopped"
	}
	if ctx.Err() != nil && status == "finished" {
		status = "stopped"
	}
	bg, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = e.sink.finish(bg, a.ID, status, r.sent.Load(), r.errors.Load(), "")
	e.publishStatus(a.ProjectID, a.ID, status, r)
}

// runOne sends one request and queues the analyzed result.
func (e *Service) runOne(ctx context.Context, r *run, a Attack, gen *Generator, an *Analyzer, tpl *Template, base Baseline, writer *batchWriter, idx int64) {
	sent, raw := gen.RenderPayloads(tpl, idx)
	ex := e.sendWithRetry(ctx, r, raw, a.Config)
	r.sent.Add(1)
	row := db.InsertIntruderResultsParams{
		AttackID: a.ID, Idx: idx, Payloads: nonNilStrings(sent), RawRequest: raw,
		Matches: []bool{}, Extracts: []string{}, ResponseHeaders: []byte("{}"), ResponseBody: []byte{},
	}
	if ex == nil { // cancelled
		return
	}
	if ex.Error != "" {
		r.errors.Add(1)
		row.Error = ex.Error
	}
	row.FinalUrl = ex.FinalURL
	row.Redirects = int32(ex.Redirects)
	if ex.Status > 0 {
		row.Status = pgtype.Int4{Int32: int32(ex.Status), Valid: true}
	}
	row.Length = ex.ResponseSize
	headerText := headerLines(ex.ResponseHeaders)
	res := an.Analyze(headerText, ex.ResponseBody)
	row.Words = int32(res.Words)
	row.Lines = int32(res.Lines)
	row.Matches = nonNilBools(res.Matches)
	row.Extracts = nonNilStrings(res.Extracts)
	anyMatch := false
	for _, m := range res.Matches {
		if m {
			anyMatch = true
			break
		}
	}
	row.Anomaly = int32(base.Anomaly(ex.Status, ex.ResponseSize, anyMatch))

	interesting := anyMatch || row.Anomaly > 0 || ex.Error != ""
	if shouldStoreBody(a.Config.BodyMode, interesting) {
		hdr, _ := json.Marshal(nonNilHeader(ex.ResponseHeaders))
		row.ResponseHeaders = hdr
		body, truncated := clip(ex.ResponseBody, a.Config.MaxBodyBytes)
		row.ResponseBody = body
		row.ResponseBodyTruncated = truncated
	}
	writer.add(ctx, row)
}

func (e *Service) sendWithRetry(ctx context.Context, r *run, raw string, cfg Config) *proxy.Exchange {
	attempts := cfg.Retries + 1
	var ex *proxy.Exchange
	for i := 0; i < attempts; i++ {
		ex = e.sendOnce(ctx, r, raw, cfg)
		if ex == nil {
			return nil
		}
		if ex.Error == "" {
			return ex
		}
		if i < attempts-1 {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(time.Duration(i+1) * 100 * time.Millisecond):
			}
		}
	}
	return ex
}

func (e *Service) sendOnce(ctx context.Context, r *run, raw string, cfg Config) *proxy.Exchange {
	if ctx.Err() != nil {
		return nil
	}
	ex, err := e.sender.Send(ctx, r.projectID, raw, proxy.SendOptions{
		Source: "intruder", FollowRedirects: cfg.FollowRedirects, SkipHistory: true, SkipRecord: true,
		Timeout: time.Duration(cfg.TimeoutSec) * time.Second,
	})
	if err != nil {
		// Invalid request text, etc. — record as an error exchange.
		return &proxy.Exchange{Error: err.Error()}
	}
	return ex
}

func shouldStoreBody(mode BodyMode, interesting bool) bool {
	switch mode {
	case BodyAll:
		return true
	case BodyNone:
		return false
	default:
		return interesting
	}
}

func headerLines(h http.Header) string {
	if len(h) == 0 {
		return ""
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		for _, v := range h[k] {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func nonNilHeader(h http.Header) http.Header {
	if h == nil {
		return http.Header{}
	}
	return h
}
func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
func nonNilBools(b []bool) []bool {
	if b == nil {
		return []bool{}
	}
	return b
}

func clip(b []byte, n int) ([]byte, bool) {
	if n > 0 && len(b) > n {
		return append([]byte(nil), b[:n]...), true
	}
	return b, false
}
