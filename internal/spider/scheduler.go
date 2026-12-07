package spider

import (
	"context"
	"sync"

	"golang.org/x/time/rate"
)

// Gate implements pause/resume. Workers call Wait before each job.
type Gate struct {
	mu     sync.Mutex
	paused bool
	ch     chan struct{} // closed while running
}

func NewGate() *Gate {
	ch := make(chan struct{})
	close(ch)
	return &Gate{ch: ch}
}

func (g *Gate) Pause() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.paused {
		return false
	}
	g.paused = true
	g.ch = make(chan struct{})
	return true
}

func (g *Gate) Resume() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.paused {
		return false
	}
	g.paused = false
	close(g.ch)
	return true
}

func (g *Gate) Paused() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.paused
}

// Wait blocks while paused.
func (g *Gate) Wait(ctx context.Context) error {
	g.mu.Lock()
	ch := g.ch
	g.mu.Unlock()
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Scheduler combines the pause gate and the request rate limit.
type Scheduler struct {
	gate    *Gate
	limiter *rate.Limiter
}

func NewScheduler(rps float64) *Scheduler {
	lim := rate.NewLimiter(rate.Inf, 1)
	if rps > 0 {
		lim = rate.NewLimiter(rate.Limit(rps), 1)
	}
	return &Scheduler{gate: NewGate(), limiter: lim}
}

// Acquire waits until the crawl is running and a request slot is free.
func (s *Scheduler) Acquire(ctx context.Context) error {
	if err := s.gate.Wait(ctx); err != nil {
		return err
	}
	if err := s.limiter.Wait(ctx); err != nil {
		return err
	}
	// Re-check: a pause may have happened while waiting for the limiter.
	return s.gate.Wait(ctx)
}
