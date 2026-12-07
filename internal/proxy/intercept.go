package proxy

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"
)

// Interception holds requests or responses until the user decides.

type InterceptKind string

const (
	KindRequest  InterceptKind = "request"
	KindResponse InterceptKind = "response"
)

// Pending is an intercepted message waiting for a decision.
type Pending struct {
	ID        uuid.UUID     `json:"id"`
	Kind      InterceptKind `json:"kind"`
	Method    string        `json:"method"`
	URL       string        `json:"url"`
	Host      string        `json:"host"`
	Status    int           `json:"status,omitempty"` // responses only
	Raw       string        `json:"raw"`              // editable raw HTTP (empty if not editable)
	Editable  bool          `json:"editable"`
	Note      string        `json:"note,omitempty"`
	CreatedAt time.Time     `json:"created_at"`

	decision chan Decision
}

// Action is the user's choice for a pending message.
type Action string

const (
	ActionForward Action = "forward"
	ActionDrop    Action = "drop"
)

// Decision resolves a pending message. Raw, when non-empty, replaces the
// message (edited request/response).
type Decision struct {
	Action Action `json:"action"`
	Raw    string `json:"raw,omitempty"`
}

var (
	ErrPendingNotFound = errors.New("intercepted item not found (already resolved or client disconnected)")
	ErrBadAction       = errors.New("action must be forward or drop")
)

// Interceptor is a concurrency-safe queue of pending messages.
type Interceptor struct {
	mu      sync.Mutex
	pending map[uuid.UUID]*Pending
	notify  func(event string, p *Pending)
}

func NewInterceptor(notify func(string, *Pending)) *Interceptor {
	if notify == nil {
		notify = func(string, *Pending) {}
	}
	return &Interceptor{pending: map[uuid.UUID]*Pending{}, notify: notify}
}

// Hold queues p and blocks until a decision, ctx cancellation (client gone)
// or ReleaseAll. A cancelled context yields a drop.
func (i *Interceptor) Hold(ctx context.Context, p *Pending) Decision {
	p.ID = uuid.New()
	p.CreatedAt = time.Now().UTC()
	p.decision = make(chan Decision, 1)
	i.mu.Lock()
	i.pending[p.ID] = p
	i.mu.Unlock()
	i.notify("proxy.intercept.new", p)

	select {
	case d := <-p.decision:
		i.notify("proxy.intercept.resolved", p)
		return d
	case <-ctx.Done():
		i.mu.Lock()
		delete(i.pending, p.ID)
		i.mu.Unlock()
		i.notify("proxy.intercept.resolved", p)
		return Decision{Action: ActionDrop}
	}
}

// Resolve delivers a decision for id.
func (i *Interceptor) Resolve(id uuid.UUID, d Decision) error {
	if d.Action != ActionForward && d.Action != ActionDrop {
		return ErrBadAction
	}
	i.mu.Lock()
	p, ok := i.pending[id]
	if ok {
		delete(i.pending, id)
	}
	i.mu.Unlock()
	if !ok {
		return ErrPendingNotFound
	}
	if !p.Editable {
		d.Raw = ""
	}
	p.decision <- d
	return nil
}

// ReleaseAll forwards every pending message unchanged (used when
// interception is switched off or the proxy stops).
func (i *Interceptor) ReleaseAll() {
	i.mu.Lock()
	items := make([]*Pending, 0, len(i.pending))
	for id, p := range i.pending {
		items = append(items, p)
		delete(i.pending, id)
	}
	i.mu.Unlock()
	for _, p := range items {
		p.decision <- Decision{Action: ActionForward}
	}
}

// List returns pending messages, oldest first.
func (i *Interceptor) List() []*Pending {
	i.mu.Lock()
	defer i.mu.Unlock()
	out := make([]*Pending, 0, len(i.pending))
	for _, p := range i.pending {
		out = append(out, p)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].CreatedAt.Before(out[b].CreatedAt) })
	return out
}

func (i *Interceptor) Len() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return len(i.pending)
}
