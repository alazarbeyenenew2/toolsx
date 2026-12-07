// Package event defines real-time scan events and an in-process pub/sub bus
// used to fan events out to WebSocket clients and persistence.
package event

import (
	"sync"
	"time"
)

const (
	ScanStarted   = "scan.started"
	ScanProgress  = "scan.progress"
	ScanCompleted = "scan.completed"
	ScanFailed    = "scan.failed"
	ScanPaused    = "scan.paused"
	ScanResumed   = "scan.resumed"
	ScanStopped   = "scan.stopped"
	ScanQueued    = "scan.queued"

	EndpointDiscovered = "endpoint.discovered"
	EndpointUpdated    = "endpoint.updated"

	RequestStarted   = "request.started"
	RequestCompleted = "request.completed"
	RequestFailed    = "request.failed"

	QueueUpdated  = "crawler.queue.updated"
	WorkerUpdated = "crawler.worker.updated"
)

// Lifecycle reports whether an event type should be persisted to
// scan_events (high-volume request/endpoint events are not).
func Lifecycle(t string) bool {
	switch t {
	case ScanStarted, ScanCompleted, ScanFailed, ScanPaused, ScanResumed, ScanStopped, ScanQueued:
		return true
	}
	return false
}

// Event is the wire format sent over WebSocket.
type Event struct {
	Type      string    `json:"event"`
	ScanID    string    `json:"scan_id,omitempty"`
	ProjectID string    `json:"project_id,omitempty"`
	Data      any       `json:"data,omitempty"`
	Time      time.Time `json:"time"`
}

// Filter selects events for a subscriber; empty fields match everything.
type Filter struct {
	ScanID    string
	ProjectID string
}

func (f Filter) match(e Event) bool {
	return (f.ScanID == "" || f.ScanID == e.ScanID) && (f.ProjectID == "" || f.ProjectID == e.ProjectID)
}

type subscriber struct {
	ch      chan Event
	filter  Filter
	dropped uint64
}

// Bus is a non-blocking fan-out bus. Slow subscribers drop events rather
// than stalling the crawler.
type Bus struct {
	mu   sync.RWMutex
	subs map[*subscriber]struct{}
}

func NewBus() *Bus { return &Bus{subs: map[*subscriber]struct{}{}} }

// Publish delivers e to all matching subscribers without blocking.
func (b *Bus) Publish(e Event) {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	for s := range b.subs {
		if !s.filter.match(e) {
			continue
		}
		select {
		case s.ch <- e:
		default:
			s.dropped++
		}
	}
}

// Subscribe returns a channel of matching events and a cancel function.
func (b *Bus) Subscribe(f Filter, buffer int) (<-chan Event, func()) {
	s := &subscriber{ch: make(chan Event, buffer), filter: f}
	b.mu.Lock()
	b.subs[s] = struct{}{}
	b.mu.Unlock()
	var once sync.Once
	return s.ch, func() {
		once.Do(func() {
			b.mu.Lock()
			delete(b.subs, s)
			b.mu.Unlock()
			close(s.ch)
		})
	}
}

// Func adapts a function to a publisher.
type Func func(Event)

func (f Func) Publish(e Event) { f(e) }
