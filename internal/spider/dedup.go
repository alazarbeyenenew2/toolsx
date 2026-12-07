package spider

import (
	"sync"

	"wsw/internal/normalize"
)

// Dedup tracks which URLs were accepted for fetching. It also bounds the
// number of query-string variants per path, which stops infinite URL
// spaces (calendars, session tokens, sort permutations).
type Dedup struct {
	mu          sync.Mutex
	seen        map[string]struct{}
	variants    map[string]int
	maxURLs     int
	maxVariants int
}

type DedupResult int

const (
	Accepted DedupResult = iota
	Duplicate
	LimitReached
	TooManyVariants
)

func NewDedup(maxURLs, maxVariants int) *Dedup {
	return &Dedup{seen: map[string]struct{}{}, variants: map[string]int{}, maxURLs: maxURLs, maxVariants: maxVariants}
}

// Add tries to accept method+URL for crawling.
func (d *Dedup) Add(method string, u normalize.Result) DedupResult {
	key := method + " " + u.String
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.seen[key]; ok {
		return Duplicate
	}
	if len(d.seen) >= d.maxURLs {
		return LimitReached
	}
	pathKey := method + " " + u.Scheme + "://" + u.Host + u.Path
	if u.Query != "" && d.maxVariants > 0 {
		if d.variants[pathKey] >= d.maxVariants {
			return TooManyVariants
		}
		d.variants[pathKey]++
	}
	d.seen[key] = struct{}{}
	return Accepted
}

// Len returns the number of accepted URLs.
func (d *Dedup) Len() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.seen)
}
