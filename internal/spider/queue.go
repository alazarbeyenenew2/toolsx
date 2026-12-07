package spider

import (
	"context"
	"sync"
)

// Queue is an unbounded FIFO work queue with outstanding-work tracking.
// The crawl is complete when no job is queued and none is in progress;
// at that point the queue closes itself and Pop returns false.
type Queue struct {
	mu          sync.Mutex
	cond        *sync.Cond
	items       []job
	outstanding int // queued + in progress
	closed      bool
	total       int
}

func NewQueue() *Queue {
	q := &Queue{}
	q.cond = sync.NewCond(&q.mu)
	return q
}

// Push adds a job. It returns false if the queue is closed.
func (q *Queue) Push(j job) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return false
	}
	q.items = append(q.items, j)
	q.outstanding++
	q.total++
	q.cond.Signal()
	return true
}

// Pop blocks until a job is available, the queue is closed or ctx ends.
func (q *Queue) Pop(ctx context.Context) (job, bool) {
	stop := context.AfterFunc(ctx, func() {
		q.mu.Lock()
		q.cond.Broadcast()
		q.mu.Unlock()
	})
	defer stop()

	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.items) == 0 && !q.closed && ctx.Err() == nil {
		q.cond.Wait()
	}
	if q.closed || ctx.Err() != nil || len(q.items) == 0 {
		return job{}, false
	}
	j := q.items[0]
	q.items[0] = job{}
	q.items = q.items[1:]
	return j, true
}

// Done marks a popped job finished. Children must be pushed before Done
// is called so the queue never drains prematurely.
func (q *Queue) Done() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.outstanding--
	if q.outstanding <= 0 {
		q.closed = true
		q.cond.Broadcast()
	}
}

// Close stops the queue immediately (cancellation).
func (q *Queue) Close() {
	q.mu.Lock()
	q.closed = true
	q.cond.Broadcast()
	q.mu.Unlock()
}

// Len returns the number of queued (not in-progress) jobs.
func (q *Queue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items)
}

// Total returns how many jobs were ever accepted.
func (q *Queue) Total() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.total
}
