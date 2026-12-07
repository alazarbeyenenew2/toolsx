package intruder

import (
	"context"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"wsw/internal/storage/db"
)

// noopSink satisfies the engine's persistence seam without a database.
type noopSink struct{}

func (noopSink) progress(context.Context, uuid.UUID, int64, int64) error { return nil }
func (noopSink) finish(context.Context, uuid.UUID, string, int64, int64, string) error {
	return nil
}
func (noopSink) insertResults(context.Context, []db.InsertIntruderResultsParams) error { return nil }

func newTestService(s Sender) *Service {
	return &Service{sender: s, sink: noopSink{}, log: zap.NewNop(), maxRunningPerProject: 3, runs: map[uuid.UUID]*run{}}
}

// runSync starts an attack loop and returns a channel closed when it ends.
func (e *Service) runSync(a Attack, gen *Generator, an *Analyzer, tpl *Template, resumeFrom int64) <-chan struct{} {
	e.start(context.Background(), a, gen, an, tpl, resumeFrom)
	e.mu.Lock()
	r := e.runs[a.ID]
	e.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			e.mu.Lock()
			_, live := e.runs[a.ID]
			e.mu.Unlock()
			if !live {
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()
	_ = r
	return done
}
