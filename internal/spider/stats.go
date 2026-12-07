package spider

import (
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"

	"wsw/internal/classifier"
)

// Statistics is a snapshot of live crawl metrics. Every number is derived
// from requests actually made and endpoints actually recorded.
type Statistics struct {
	TotalEndpoints  int64            `json:"total_endpoints"`
	APIEndpoints    int64            `json:"api_endpoints"`
	Webpages        int64            `json:"webpages"`
	StaticResources int64            `json:"static_resources"`
	OtherEndpoints  int64            `json:"other_endpoints"`
	ByClass         map[string]int64 `json:"by_class"`
	StatusCodes     map[string]int64 `json:"status_codes"`
	Status2xx       int64            `json:"status_2xx"`
	Status3xx       int64            `json:"status_3xx"`
	Status4xx       int64            `json:"status_4xx"`
	Status5xx       int64            `json:"status_5xx"`
	Pending         int64            `json:"pending"`
	Queued          int64            `json:"queued_total"`
	Completed       int64            `json:"completed_requests"`
	Failed          int64            `json:"failed_requests"`
	ActiveWorkers   int64            `json:"active_workers"`
	Workers         int64            `json:"workers"`
	AvgResponseMs   float64          `json:"avg_response_ms"`
	BytesReceived   int64            `json:"bytes_received"`
	BytesSent       int64            `json:"bytes_sent"`
	OutOfScope      int64            `json:"out_of_scope"`
	RobotsBlocked   int64            `json:"robots_blocked"`
	PolicyBlocked   int64            `json:"policy_blocked"`
	LimitSkipped    int64            `json:"limit_skipped"`
	WordlistTested  int64            `json:"wordlist_tested"`
	WordlistFound   int64            `json:"wordlist_found"`
	StartedAt       *time.Time       `json:"started_at,omitempty"`
	ElapsedSeconds  float64          `json:"elapsed_seconds"`
	RequestsPerSec  float64          `json:"requests_per_second"`
}

type stats struct {
	mu        sync.Mutex
	classes   map[uuid.UUID]classifier.Class // unique endpoints touched by this scan
	status    map[int]int64
	completed int64
	failed    int64
	totalMs   int64
	timed     int64
	rx, tx    int64
	active    int64
	workers   int64
	oos       int64
	robots    int64
	blocked   int64
	limit     int64
	wlTested  int64
	wlFound   int64
	started   time.Time
}

func newStats(workers int) *stats {
	return &stats{classes: map[uuid.UUID]classifier.Class{}, status: map[int]int64{}, workers: int64(workers)}
}

func (s *stats) endpoint(id uuid.UUID, c classifier.Class) {
	s.mu.Lock()
	s.classes[id] = c
	s.mu.Unlock()
}

// endpointIfAbsent records a discovered endpoint without overriding the
// classification from an observation. It reports whether it was new.
func (s *stats) endpointIfAbsent(id uuid.UUID, c classifier.Class) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.classes[id]; ok {
		return false
	}
	s.classes[id] = c
	return true
}

func (s *stats) request(o *Observation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tx += o.RequestSize
	s.rx += o.ResponseSize
	if o.StatusCode == 0 {
		s.failed++
		return
	}
	s.completed++
	s.status[o.StatusCode]++
	s.totalMs += o.Duration.Milliseconds()
	s.timed++
}

// requestMiss counts a wordlist probe that found nothing: it is real
// traffic (bytes, timing) but not part of the status distribution.
func (s *stats) requestMiss(o *Observation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tx += o.RequestSize
	s.rx += o.ResponseSize
	s.completed++
	s.totalMs += o.Duration.Milliseconds()
	s.timed++
}

func (s *stats) add(field *int64, n int64) {
	s.mu.Lock()
	*field += n
	s.mu.Unlock()
}

func (s *stats) snapshot(pending, queued int) Statistics {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Statistics{
		ByClass:        map[string]int64{},
		StatusCodes:    map[string]int64{},
		Pending:        int64(pending),
		Queued:         int64(queued),
		Completed:      s.completed,
		Failed:         s.failed,
		ActiveWorkers:  s.active,
		Workers:        s.workers,
		BytesReceived:  s.rx,
		BytesSent:      s.tx,
		OutOfScope:     s.oos,
		RobotsBlocked:  s.robots,
		PolicyBlocked:  s.blocked,
		LimitSkipped:   s.limit,
		WordlistTested: s.wlTested,
		WordlistFound:  s.wlFound,
	}
	for _, c := range s.classes {
		st.TotalEndpoints++
		st.ByClass[string(c)]++
		switch c {
		case classifier.API:
			st.APIEndpoints++
		case classifier.Webpage:
			st.Webpages++
		case classifier.Static, classifier.JavaScript, classifier.CSS, classifier.Image, classifier.Document:
			st.StaticResources++
		default:
			st.OtherEndpoints++
		}
	}
	for code, n := range s.status {
		st.StatusCodes[strconv.Itoa(code)] = n
		switch {
		case code >= 500:
			st.Status5xx += n
		case code >= 400:
			st.Status4xx += n
		case code >= 300:
			st.Status3xx += n
		case code >= 200:
			st.Status2xx += n
		}
	}
	if s.timed > 0 {
		st.AvgResponseMs = float64(s.totalMs) / float64(s.timed)
	}
	if !s.started.IsZero() {
		t := s.started
		st.StartedAt = &t
		st.ElapsedSeconds = time.Since(s.started).Seconds()
		if st.ElapsedSeconds > 0 {
			st.RequestsPerSec = float64(s.completed+s.failed) / st.ElapsedSeconds
		}
	}
	return st
}
