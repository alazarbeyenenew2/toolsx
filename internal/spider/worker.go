package spider

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"go.uber.org/zap"

	"wsw/internal/classifier"
	"wsw/internal/event"
	"wsw/internal/extractor"
	"wsw/internal/normalize"
)

// handle fetches one job, records the observation and processes links.
// Network errors are recorded, never propagated: a failing request must
// not stop the worker.
func (c *Crawler) handle(ctx context.Context, j job) {
	if err := c.sched.Acquire(ctx); err != nil {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, j.url.String, nil)
	if err != nil {
		return
	}
	c.applyHeaders(req)
	reqSize := requestSize(req)

	c.emit(event.RequestStarted, map[string]any{"url": j.url.String, "method": "GET", "depth": j.depth, "endpoint_id": j.endpoint})
	start := time.Now()
	resp, err := c.client.Do(req)
	obs := Observation{
		Method: http.MethodGet, URL: j.url.String, RequestSize: reqSize,
		RequestHeaders: extractor.Flatten(redactHeaders(req.Header)), AuthContext: c.authCtx,
	}
	if err != nil {
		if ctx.Err() != nil {
			return // cancelled: not a target failure
		}
		obs.Duration = time.Since(start)
		obs.Error = requestError(err)
		if errors.Is(err, ErrBlockedDestination) {
			c.stats.add(&c.stats.blocked, 1)
		}
		obs.Class = classifier.Classify(classifier.Signals{Path: j.url.Path, Source: j.source})
		c.stats.request(&obs)
		if j.kind == kindWordlist {
			c.stats.add(&c.stats.wlTested, 1)
			c.emit(event.RequestFailed, map[string]any{"url": j.url.String, "error": obs.Error, "wordlist": true})
			return // speculative path: nothing to record
		}
		c.record(ctx, j, &obs)
		c.emit(event.RequestFailed, map[string]any{"url": j.url.String, "error": obs.Error, "endpoint_id": j.endpoint})
		return
	}
	defer resp.Body.Close()

	limit := c.cfg.MaxResponseBytes
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	truncated := int64(len(body)) > limit
	if truncated {
		body = body[:limit]
	}
	obs.Duration = time.Since(start)
	obs.StatusCode = resp.StatusCode
	obs.ContentType = resp.Header.Get("Content-Type")
	obs.ResponseHeaders = extractor.Flatten(resp.Header)
	obs.ResponseSize = int64(len(body))
	if truncated && resp.ContentLength > obs.ResponseSize {
		obs.ResponseSize = resp.ContentLength
	}
	if readErr != nil && ctx.Err() == nil {
		obs.Error = "read: " + readErr.Error()
	}
	obs.AuthStatus = authStatus(resp.StatusCode)

	if j.kind == kindWordlist {
		c.stats.add(&c.stats.wlTested, 1)
		if c.isNotFound(j, resp, body) {
			c.stats.requestMiss(&obs)
			c.emit(event.RequestCompleted, map[string]any{"url": j.url.String, "status": obs.StatusCode, "response_size": obs.ResponseSize, "duration_ms": obs.Duration.Milliseconds(), "wordlist": true, "miss": true})
			return
		}
		id, ok := c.discoverX(ctx, extractor.Link{URL: j.url.String, Source: "wordlist"}, nil, j.depth, "", false)
		if !ok {
			return
		}
		j.endpoint = id
		c.stats.add(&c.stats.wlFound, 1)
	}

	// Redirects are observations; the target is re-validated before use.
	var redirect *extractor.Link
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if loc := resp.Header.Get("Location"); loc != "" {
			if r, err := normalize.Resolve(j.url.URL, loc, c.nopts); err == nil {
				obs.RedirectURL = r.String
				redirect = &extractor.Link{URL: r.String, Source: "redirect"}
			}
		}
	}

	if ct := mediaType(obs.ContentType); c.cfg.BodyRetentionBytes > 0 && retainBody(ct, body) {
		keep := body
		if len(keep) > c.cfg.BodyRetentionBytes {
			keep = keep[:c.cfg.BodyRetentionBytes]
			obs.BodyTruncated = true
		}
		obs.Body = keep
	}
	obs.BodyTruncated = obs.BodyTruncated || truncated

	obs.Class = classifier.Classify(classifier.Signals{
		Path: j.url.Path, Query: j.url.Query, Method: http.MethodGet, ContentType: obs.ContentType,
		Body: body, Headers: obs.ResponseHeaders, Source: j.source,
	})
	c.stats.request(&obs)
	c.record(ctx, j, &obs)
	c.emit(event.RequestCompleted, map[string]any{
		"url": j.url.String, "status": obs.StatusCode, "response_size": obs.ResponseSize,
		"duration_ms": obs.Duration.Milliseconds(), "endpoint_id": j.endpoint,
	})

	if redirect != nil {
		if c.cfg.FollowRedirects {
			// Redirect targets keep the same depth; scope is re-checked in discover.
			c.discover(ctx, *redirect, nil, j.depth, j.url.String)
		} else {
			c.discoverX(ctx, *redirect, nil, j.depth, j.url.String, false)
		}
	}
	c.extract(ctx, j, resp, body)
}

func (c *Crawler) record(ctx context.Context, j job, obs *Observation) {
	c.stats.endpoint(j.endpoint, obs.Class.Class)
	if err := c.store.RecordObservation(ctx, c.scanID, j.endpoint, *obs); err != nil {
		if ctx.Err() == nil {
			c.log.Warn("record observation failed", zap.String("url", obs.URL), zap.Error(err))
		}
		return
	}
	c.emit(event.EndpointUpdated, map[string]any{
		"endpoint_id": j.endpoint, "url": obs.URL, "method": obs.Method, "status": obs.StatusCode,
		"type": obs.Class.Class, "confidence": obs.Class.Confidence, "content_type": obs.ContentType,
		"request_size": obs.RequestSize, "response_size": obs.ResponseSize,
		"duration_ms": obs.Duration.Milliseconds(), "source": j.source, "error": obs.Error,
	})
}

// extract dispatches the body to the right extractor.
func (c *Crawler) extract(ctx context.Context, j job, resp *http.Response, body []byte) {
	base := j.url.URL
	child := j.depth + 1
	from := j.url.String
	ct := mediaType(resp.Header.Get("Content-Type"))

	for _, l := range extractor.Headers(resp.Header) {
		if l.Source == "header:location" {
			continue // handled as redirect
		}
		c.discover(ctx, l, base, child, from)
	}
	if len(body) == 0 || resp.StatusCode == http.StatusNotModified {
		return
	}

	switch {
	case j.kind == kindRobots:
		if resp.StatusCode != http.StatusOK {
			return
		}
		rb, links, _ := extractor.ParseRobots(body, c.cfg.UserAgent)
		if c.cfg.RespectRobots {
			c.robots.Store(rb)
		}
		for _, l := range links {
			if !c.cfg.FetchSitemap && strings.Contains(strings.ToLower(l.URL), "sitemap") {
				continue
			}
			// Paths listed in robots.txt are recorded; Disallowed ones are
			// filtered by the robots check when crawling is enabled.
			c.discover(ctx, l, base, 1, from)
		}
	case extractor.IsSitemap(j.url.Path, ct, body):
		for _, l := range extractor.Sitemap(body) {
			d := child
			if l.Source == "sitemap-index" {
				d = j.depth // nested sitemaps do not consume depth
			}
			c.discover(ctx, l, base, d, from)
		}
	case ct == "text/html" || ct == "application/xhtml+xml" || ct == "" && looksHTML(body):
		res, effBase := extractor.HTML(body, base)
		for _, l := range res.Links {
			if l.Source == "form" {
				continue
			}
			c.discover(ctx, l, effBase, child, from)
		}
		for _, f := range res.Forms {
			id, ok := c.discover(ctx, extractor.Link{URL: f.Action, Source: "form", Method: f.Method, Params: formParams(f)}, effBase, child, from)
			if ok {
				if err := c.store.RecordForm(ctx, id, from, f); err != nil && ctx.Err() == nil {
					c.log.Warn("record form failed", zap.Error(err))
				}
			}
		}
	case strings.Contains(ct, "javascript") || ct == "application/ecmascript" || strings.HasSuffix(j.url.Path, ".js") && ct == "text/plain":
		for _, l := range extractor.JavaScript(body) {
			c.discover(ctx, l, base, child, from)
		}
	case ct == "text/css":
		for _, l := range extractor.CSS(body) {
			c.discover(ctx, l, base, child, from)
		}
	case extractor.IsOpenAPI(j.url.Path, ct, body):
		for _, l := range extractor.OpenAPI(body, base) {
			c.discover(ctx, l, base, child, from)
		}
	}
}

func formParams(f extractor.Form) []extractor.Param {
	loc := "body"
	if f.Method == http.MethodGet {
		loc = "query"
	}
	var ps []extractor.Param
	for _, fl := range f.Fields {
		ps = append(ps, extractor.Param{Name: fl.Name, Location: loc, Type: fl.Type, Required: fl.Required})
	}
	return ps
}

func (c *Crawler) applyHeaders(req *http.Request) {
	req.Header.Set("User-Agent", c.cfg.UserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8")
	for k, v := range c.cfg.Headers {
		req.Header.Set(k, v)
	}
	if c.cfg.Cookies != "" {
		req.Header.Set("Cookie", c.cfg.Cookies)
	}
	switch c.cfg.Auth.Type {
	case "basic":
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(c.cfg.Auth.Username+":"+c.cfg.Auth.Password)))
	case "bearer":
		req.Header.Set("Authorization", "Bearer "+c.cfg.Auth.Token)
	case "header":
		req.Header.Set(c.cfg.Auth.HeaderName, c.cfg.Auth.HeaderValue)
	}
}

// redactHeaders masks credentials before request headers are stored.
func redactHeaders(h http.Header) http.Header {
	out := h.Clone()
	for k := range out {
		lk := strings.ToLower(k)
		if lk == "authorization" || lk == "cookie" || lk == "proxy-authorization" || strings.Contains(lk, "token") || strings.Contains(lk, "api-key") || strings.Contains(lk, "secret") {
			out.Set(k, "[redacted]")
		}
	}
	return out
}

// requestSize approximates bytes on the wire for an HTTP/1.1 request.
func requestSize(req *http.Request) int64 {
	n := len(req.Method) + 1 + len(req.URL.RequestURI()) + len(" HTTP/1.1\r\n")
	n += len("Host: \r\n") + len(req.URL.Host)
	for k, vs := range req.Header {
		for _, v := range vs {
			n += len(k) + 2 + len(v) + 2
		}
	}
	n += len("Accept-Encoding: gzip\r\n") + 2
	return int64(n) + req.ContentLength
}

func authStatus(code int) string {
	switch {
	case code == http.StatusUnauthorized || code == http.StatusForbidden || code == 407:
		return "auth_required"
	case code >= 200 && code < 400:
		return "accessible"
	default:
		return "unknown"
	}
}

func mediaType(ct string) string {
	if ct == "" {
		return ""
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		mt, _, _ = strings.Cut(ct, ";")
	}
	return strings.ToLower(strings.TrimSpace(mt))
}

func looksHTML(b []byte) bool {
	head := bytes.ToLower(bytes.TrimSpace(b))
	if len(head) > 256 {
		head = head[:256]
	}
	return bytes.HasPrefix(head, []byte("<!doctype html")) || bytes.HasPrefix(head, []byte("<html"))
}

// retainBody decides whether a (bounded) body excerpt is worth storing.
func retainBody(ct string, body []byte) bool {
	if len(body) == 0 {
		return false
	}
	switch {
	case strings.HasPrefix(ct, "text/"), strings.Contains(ct, "json"), strings.Contains(ct, "xml"),
		strings.Contains(ct, "javascript"), strings.Contains(ct, "yaml"), ct == "application/x-www-form-urlencoded":
		return true
	case ct == "":
		return looksHTML(body)
	}
	return false
}
