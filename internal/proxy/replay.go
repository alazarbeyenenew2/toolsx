package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/google/uuid"
)

// SendOptions control a direct (non-proxied) send.
type SendOptions struct {
	// Source labels the exchange: "replay" (HTTP History) or "repeater".
	Source string
	// FollowRedirects follows up to MaxRedirects redirects; every hop is
	// checked by the destination policy at connect time.
	FollowRedirects bool
	// SkipHistory keeps the exchange out of HTTP history. In-scope URLs
	// are still added to the endpoint inventory.
	SkipHistory bool
	// SkipRecord skips history, inventory and all events; used by Intruder
	// where thousands of requests must not touch the database or the bus.
	SkipRecord bool
	Timeout    time.Duration
}

const MaxRedirects = 10

// Replay re-sends a history request and records it as a "replay".
func (p *Proxy) Replay(ctx context.Context, projectID uuid.UUID, raw string) (*Exchange, error) {
	return p.Send(ctx, projectID, raw, SendOptions{Source: "replay"})
}

// Send issues a raw request directly (the listener need not be running)
// under the same destination policy as proxied traffic. A transport error
// is reported in Exchange.Error, not as an error return; err is only
// returned for an invalid request.
func (p *Proxy) Send(ctx context.Context, projectID uuid.UUID, raw string, o SendOptions) (*Exchange, error) {
	pr, err := ParseRequest(raw)
	if err != nil {
		return nil, err
	}
	var scope *HostMatcher
	if !o.SkipRecord {
		s, err := p.opts.Scope(ctx, projectID)
		if err != nil {
			return nil, err
		}
		scope = s
	}
	if o.Source == "" {
		o.Source = "replay"
	}
	if o.Timeout <= 0 {
		o.Timeout = 60 * time.Second
	}
	settings, _, transport := p.snapshot()
	settings.ProjectID = projectID
	stripHop(pr.Header)
	pr.Header.Del("Accept-Encoding")

	start := time.Now()
	ex := &Exchange{ID: uuid.New(), ProjectID: projectID, Source: o.Source, Method: pr.Method, URL: pr.URL.String(),
		Host: pr.URL.Host, TLS: pr.URL.Scheme == "https", CreatedAt: start.UTC(), SkipHistory: o.SkipHistory, SkipRecord: o.SkipRecord}
	inScope := scope != nil && scope.Match(pr.URL)

	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()

	method, target, body, header := pr.Method, pr.URL, pr.Body, pr.Header
	var resp *http.Response
	for {
		req, err := http.NewRequestWithContext(ctx, method, target.String(), bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header = header.Clone()
		req.ContentLength = int64(len(body))
		resp, err = transport.RoundTrip(req)
		if err != nil {
			ex.Error = upstreamError(err)
			ex.FinalURL = target.String()
			p.finish(ex, pr.Header, pr.Body, nil, nil, start, inScope, settings)
			return ex, nil
		}
		loc := resp.Header.Get("Location")
		if !o.FollowRedirects || resp.StatusCode < 300 || resp.StatusCode > 399 || loc == "" || resp.StatusCode == http.StatusNotModified {
			break
		}
		if ex.Redirects >= MaxRedirects {
			ex.Error = fmt.Sprintf("stopped after %d redirects", MaxRedirects)
			break
		}
		next, err := target.Parse(loc)
		if err != nil || (next.Scheme != "http" && next.Scheme != "https") {
			break
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		ex.Redirects++
		// Browser semantics: 303 always, and 301/302 for non-GET, become GET without a body.
		if resp.StatusCode == http.StatusSeeOther || ((resp.StatusCode == 301 || resp.StatusCode == 302) && method != http.MethodGet && method != http.MethodHead) {
			method, body = http.MethodGet, nil
			header = header.Clone()
			header.Del("Content-Type")
			header.Del("Content-Length")
		}
		if !sameOrigin(target, next) {
			header = header.Clone()
			header.Del("Authorization")
			header.Del("Cookie")
		}
		target = next
	}
	defer resp.Body.Close()
	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBufferedBody))
	if readErr != nil && !errors.Is(readErr, context.Canceled) {
		ex.Error = "reading response: " + readErr.Error()
	}
	h := resp.Header.Clone()
	stripHop(h)
	ex.FinalURL = target.String()
	ex.ResponseSize = int64(len(respBody))
	if ex.Redirects > 0 {
		// The inventory/observation describes the final URL.
		ex.URL, ex.Host, ex.Method = target.String(), target.Host, method
		inScope = scope != nil && scope.Match(target)
	}
	p.finish(ex, pr.Header, pr.Body, h, respBody, start, inScope, settings, resp.StatusCode)
	return ex, nil
}

func sameOrigin(a, b *url.URL) bool {
	return a.Scheme == b.Scheme && a.Host == b.Host
}
