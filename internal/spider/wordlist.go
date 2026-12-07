package spider

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/google/uuid"

	"wsw/internal/normalize"
)

// notFoundBaseline describes how the target answers for a path that
// certainly does not exist, so "soft 404" pages (200 with an error page,
// or redirects to a landing page) are not reported as discoveries.
type notFoundBaseline struct {
	ok          bool
	status      int
	contentType string
	body        []byte // with the probe path removed
	location    string
}

const baselineBodyLimit = 256 << 10

// calibrate requests a random path under the wordlist base directory.
func (c *Crawler) calibrate(ctx context.Context, base *url.URL) {
	name := "wsw-" + uuid.NewString()
	probe := base.ResolveReference(&url.URL{Path: name})
	if err := c.sched.Acquire(ctx); err != nil {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, probe.String(), nil)
	if err != nil {
		return
	}
	c.applyHeaders(req)
	resp, err := c.client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, baselineBodyLimit))
	c.baseline = notFoundBaseline{
		ok:          true,
		status:      resp.StatusCode,
		contentType: mediaType(resp.Header.Get("Content-Type")),
		body:        stripPath(body, probe.Path, name),
		location:    stripLocation(resp.Header.Get("Location"), probe.Path, name),
	}
}

// stripPath removes echoes of the requested path from a page so pages that
// only differ by the path they mention compare equal.
func stripPath(body []byte, path, last string) []byte {
	out := bytes.ReplaceAll(body, []byte(path), nil)
	if last != "" {
		out = bytes.ReplaceAll(out, []byte(last), nil)
	}
	return out
}

func stripLocation(loc, path, last string) string {
	return string(stripPath([]byte(loc), path, last))
}

// isNotFound decides whether a wordlist probe missed.
func (c *Crawler) isNotFound(j job, resp *http.Response, body []byte) bool {
	status := resp.StatusCode
	if status == http.StatusNotFound || status == http.StatusGone {
		return true
	}
	b := c.baseline
	if !b.ok || b.status == http.StatusNotFound || status != b.status {
		return false
	}
	last := j.url.Path[strings.LastIndex(strings.TrimSuffix(j.url.Path, "/"), "/")+1:]
	last = strings.TrimSuffix(last, "/")
	if status >= 300 && status < 400 {
		// Redirecting every unknown path to the same place is a miss.
		return stripLocation(resp.Header.Get("Location"), j.url.Path, last) == b.location
	}
	if mediaType(resp.Header.Get("Content-Type")) != b.contentType {
		return false
	}
	if len(body) > baselineBodyLimit {
		body = body[:baselineBodyLimit]
	}
	got := stripPath(body, j.url.Path, last)
	// Allow tiny differences (timestamps, request IDs).
	d := len(got) - len(b.body)
	if d < 0 {
		d = -d
	}
	tol := len(b.body) / 50
	if tol < 8 {
		tol = 8
	}
	return d <= tol && similarPrefix(got, b.body)
}

// similarPrefix compares the first 512 bytes, which is where error pages
// and real pages almost always differ (title, headings).
func similarPrefix(a, b []byte) bool {
	n := 512
	if len(a) < n {
		n = len(a)
	}
	if len(b) < n {
		n = len(b)
	}
	diff := 0
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			diff++
		}
	}
	return diff <= n/20
}

// seedWordlist enqueues wordlist candidates relative to the target's
// directory. Candidates count towards max_urls and obey scope, include/
// exclude patterns and robots.txt like any other URL.
func (c *Crawler) seedWordlist(ctx context.Context) {
	base := *c.target
	base.RawQuery, base.Fragment = "", ""
	if i := strings.LastIndex(base.Path, "/"); i >= 0 {
		base.Path = base.Path[:i+1]
	} else {
		base.Path = "/"
	}
	base.RawPath = ""
	c.calibrate(ctx, &base)

	for _, w := range c.cfg.Wordlist {
		cands := []string{w}
		if !strings.HasSuffix(w, "/") {
			for _, e := range c.cfg.WordlistExtensions {
				cands = append(cands, w+e)
			}
		}
		for _, cand := range cands {
			if ctx.Err() != nil {
				return
			}
			r, err := normalize.Resolve(&base, cand, c.nopts)
			if err != nil || c.scope.Check(r.URL) != nil {
				continue
			}
			if c.dedup.Len() >= c.cfg.MaxURLs {
				c.stats.add(&c.stats.limit, 1)
				return
			}
			j, ok := c.prepareResolved(r, "wordlist", 1, "", uuid.Nil)
			if !ok {
				continue
			}
			j.kind = kindWordlist
			c.queue.Push(j)
		}
	}
}
