package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"wsw/internal/spider"
)

// hopHeaders are connection-specific and never forwarded.
var hopHeaders = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

func stripHop(h http.Header) {
	for _, f := range h.Values("Connection") {
		for _, k := range strings.Split(f, ",") {
			if k = strings.TrimSpace(k); k != "" {
				h.Del(k)
			}
		}
	}
	for _, k := range hopHeaders {
		h.Del(k)
	}
}

var staticExt = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true, ".ico": true, ".webp": true, ".avif": true,
	".css": true, ".js": true, ".mjs": true, ".map": true, ".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
	".mp4": true, ".webm": true, ".mp3": true,
}

func isStatic(u *url.URL) bool { return staticExt[strings.ToLower(path.Ext(u.Path))] }

// handleHTTP proxies one request. connectHost is set for requests arriving
// inside a decrypted CONNECT tunnel.
func (p *Proxy) handleHTTP(w http.ResponseWriter, r *http.Request, isTLS bool, connectHost string) {
	p.requests.Add(1)
	settings, scope, transport := p.snapshot()
	start := time.Now()

	u := *r.URL
	if isTLS {
		u.Scheme = "https"
		u.Host = connectHost
		if r.Host != "" && sameHostname(r.Host, connectHost) {
			u.Host = r.Host
		}
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBody+1))
	if err != nil {
		http.Error(w, "proxy: cannot read request body", http.StatusBadRequest)
		return
	}
	if len(body) > maxRequestBody {
		http.Error(w, "proxy: request body too large", http.StatusRequestEntityTooLarge)
		return
	}

	ex := &Exchange{
		ID: uuid.New(), ProjectID: settings.ProjectID, Source: "proxy", Method: r.Method, URL: u.String(),
		Host: u.Host, TLS: isTLS, CreatedAt: start.UTC(),
	}
	header := r.Header.Clone()
	stripHop(header)
	header.Del("Accept-Encoding") // transport negotiates gzip and decodes it, so bodies are readable

	if isUpgrade(r) {
		p.handleUpgrade(w, r, &u, header, ex, scope, settings)
		return
	}

	method := r.Method
	inScope := scope.Match(&u)
	rules := p.liveRules()

	// Match/replace rules run before interception, so held messages show
	// the rewritten version.
	if applyRequestRules(rules, inScope, &method, &u, &header, &body) {
		ex.Modified = true
		stripHop(header)
		ex.Method, ex.URL, ex.Host = method, u.String(), u.Host
		inScope = scope.Match(&u)
	}
	matches := func(uu *url.URL) bool {
		return (scope.Match(uu) || !settings.InterceptInScopeOnly) && !(settings.InterceptSkipStatic && isStatic(uu))
	}

	// Request interception.
	if settings.InterceptRequests && matches(&u) {
		ex.Intercepted = true
		pd := &Pending{Kind: KindRequest, Method: method, URL: u.String(), Host: u.Host, Editable: IsText(body)}
		if pd.Editable {
			pd.Raw = FormatRequest(method, u.String(), header, body)
		} else {
			pd.Note = "binary body: can be forwarded or dropped but not edited"
		}
		d := p.icpt.Hold(r.Context(), pd)
		if d.Action == ActionDrop {
			ex.Error = "dropped by user"
			p.finish(ex, header, body, nil, nil, start, inScope, settings)
			if r.Context().Err() == nil {
				http.Error(w, "Request dropped by ToolsX proxy", http.StatusBadGateway)
			}
			return
		}
		if d.Raw != "" {
			pr, err := ParseRequest(d.Raw)
			if err != nil {
				http.Error(w, "proxy: edited request is invalid: "+err.Error(), http.StatusBadRequest)
				return
			}
			ex.Modified = true
			method, u, header, body = pr.Method, *pr.URL, pr.Header, pr.Body
			stripHop(header)
			ex.Method, ex.URL, ex.Host = method, u.String(), u.Host
			inScope = scope.Match(&u)
		}
	}

	out, err := http.NewRequestWithContext(r.Context(), method, u.String(), bytes.NewReader(body))
	if err != nil {
		http.Error(w, "proxy: bad request: "+err.Error(), http.StatusBadRequest)
		return
	}
	out.Header = header
	out.ContentLength = int64(len(body))
	if len(body) == 0 && (method == http.MethodGet || method == http.MethodHead) {
		out.Body = http.NoBody
	}

	resp, err := transport.RoundTrip(out)
	if err != nil {
		p.errors.Add(1)
		ex.Error = upstreamError(err)
		p.finish(ex, header, body, nil, nil, start, inScope, settings)
		if r.Context().Err() == nil {
			code := http.StatusBadGateway
			if errors.Is(err, spider.ErrBlockedDestination) {
				code = http.StatusForbidden
			}
			http.Error(w, "ToolsX proxy: "+ex.Error, code)
		}
		return
	}
	defer resp.Body.Close()

	respHeader := resp.Header.Clone()
	stripHop(respHeader)
	status := resp.StatusCode

	// Large or streaming responses are passed through without buffering
	// (and cannot be intercepted); only a bounded prefix is recorded.
	if streaming(resp) {
		if applyResponseRules(rules, inScope, &status, &respHeader, nil) {
			ex.Modified = true
			stripHop(respHeader)
		}
		for k, vs := range respHeader {
			w.Header()[k] = vs
		}
		w.WriteHeader(status)
		capture := &capWriter{limit: p.opts.BodyRetention}
		n, _ := io.Copy(io.MultiWriter(flushWriter{w}, capture), resp.Body)
		ex.ResponseSize = n
		p.finish(ex, header, body, respHeader, capture.buf.Bytes(), start, inScope, settings, status, capture.truncated)
		return
	}

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxBufferedBody))
	if err != nil && r.Context().Err() == nil {
		ex.Error = "reading upstream response: " + err.Error()
	}
	if applyResponseRules(rules, inScope, &status, &respHeader, &respBody) {
		ex.Modified = true
		stripHop(respHeader)
	}

	// Response interception.
	if settings.InterceptResponses && matches(&u) {
		ex.Intercepted = true
		pd := &Pending{Kind: KindResponse, Method: method, URL: u.String(), Host: u.Host, Status: status, Editable: IsText(respBody)}
		if pd.Editable {
			pd.Raw = FormatResponse(status, respHeader, respBody)
		} else {
			pd.Note = "binary body: can be forwarded or dropped but not edited"
		}
		d := p.icpt.Hold(r.Context(), pd)
		if d.Action == ActionDrop {
			ex.Error = "response dropped by user"
			p.finish(ex, header, body, respHeader, respBody, start, inScope, settings, status)
			if r.Context().Err() == nil {
				http.Error(w, "Response dropped by ToolsX proxy", http.StatusBadGateway)
			}
			return
		}
		if d.Raw != "" {
			code, h, b, err := ParseResponse(d.Raw)
			if err != nil {
				http.Error(w, "proxy: edited response is invalid: "+err.Error(), http.StatusBadGateway)
				return
			}
			ex.Modified = true
			status, respHeader, respBody = code, h, b
			stripHop(respHeader)
		}
	}

	respHeader.Del("Content-Length")
	for k, vs := range respHeader {
		w.Header()[k] = vs
	}
	if method != http.MethodHead && status != http.StatusNoContent && status != http.StatusNotModified && status >= 200 {
		w.Header().Set("Content-Length", fmt.Sprint(len(respBody)))
	}
	w.WriteHeader(status)
	if method != http.MethodHead {
		_, _ = w.Write(respBody)
	}
	ex.ResponseSize = int64(len(respBody))
	p.finish(ex, header, body, respHeader, respBody, start, inScope, settings, status)
}

func sameHostname(a, b string) bool {
	ha, _, err := net.SplitHostPort(a)
	if err != nil {
		ha = a
	}
	hb, _, err := net.SplitHostPort(b)
	if err != nil {
		hb = b
	}
	return strings.EqualFold(ha, hb)
}

func streaming(resp *http.Response) bool {
	if resp.ContentLength > maxBufferedBody {
		return true
	}
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	return ct == "text/event-stream" || strings.HasPrefix(ct, "video/") || strings.HasPrefix(ct, "audio/")
}

type capWriter struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (c *capWriter) Write(b []byte) (int, error) {
	room := c.limit - c.buf.Len()
	if room > 0 {
		if len(b) > room {
			c.buf.Write(b[:room])
			c.truncated = true
		} else {
			c.buf.Write(b)
		}
	} else if len(b) > 0 {
		c.truncated = true
	}
	return len(b), nil
}

type flushWriter struct{ w http.ResponseWriter }

func (f flushWriter) Write(b []byte) (int, error) {
	n, err := f.w.Write(b)
	if fl, ok := f.w.(http.Flusher); ok {
		fl.Flush()
	}
	return n, err
}

func upstreamError(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	var cve *tls.CertificateVerificationError
	switch {
	case errors.Is(err, spider.ErrBlockedDestination):
		return "blocked by destination policy: " + err.Error()
	case errors.As(err, &cve):
		return "upstream TLS certificate invalid: " + cve.Err.Error()
	case errors.Is(err, context.Canceled):
		return "client disconnected"
	default:
		return "upstream error: " + err.Error()
	}
}

// finish records the exchange in history and the endpoint inventory, then
// publishes it. extra = [status, truncated?].
func (p *Proxy) finish(ex *Exchange, reqH http.Header, reqBody []byte, respH http.Header, respBody []byte, start time.Time, inScope bool, s Settings, extra ...any) {
	ex.Duration = time.Since(start)
	ex.InScope = inScope
	ex.RequestHeaders = reqH
	ex.RequestSize = int64(len(reqBody))
	ex.RequestBody, ex.RequestBodyTruncated = clip(reqBody, p.opts.BodyRetention)
	if respH != nil {
		ex.ResponseHeaders = respH
		ex.ContentType = respH.Get("Content-Type")
	}
	if len(extra) > 0 {
		ex.Status = extra[0].(int)
	}
	if ex.ResponseSize == 0 {
		ex.ResponseSize = int64(len(respBody))
	}
	if ex.SkipRecord {
		// Intruder analyses and clips the body itself; give it the full
		// buffered response and write/publish nothing.
		ex.ResponseBody = respBody
		ex.ResponseBodyTruncated = len(extra) > 1 && extra[1].(bool)
		return
	}
	var truncated bool
	ex.ResponseBody, truncated = clip(respBody, p.opts.BodyRetention)
	ex.ResponseBodyTruncated = truncated || (len(extra) > 1 && extra[1].(bool))
	p.record(ex, s)
}

func clip(b []byte, n int) ([]byte, bool) {
	if len(b) > n {
		return append([]byte(nil), b[:n]...), true
	}
	return b, false
}

// record stores the exchange (detached from the client's context so a
// closed browser tab does not lose history).
func (p *Proxy) record(ex *Exchange, s Settings) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if p.opts.Inventory != nil && ex.Status > 0 && !ex.Tunneled && (ex.InScope || s.InventoryScope == "all") {
		id, created, err := p.opts.Inventory.RecordExchange(ctx, ex)
		if err != nil {
			p.log.Warn("proxy inventory", zap.Error(err))
		} else {
			ex.EndpointID, ex.EndpointNew = &id, created
			evt := "endpoint.updated"
			if created {
				evt = "endpoint.discovered"
			}
			p.emit(evt, map[string]any{"endpoint_id": id, "url": ex.URL, "method": ex.Method, "status": ex.Status, "source": ex.Source, "new": created})
		}
	}
	if ex.SkipHistory || (s.HistoryScope == "in_scope" && !ex.InScope) {
		return
	}
	if p.opts.Recorder != nil {
		if err := p.opts.Recorder.SaveExchange(ctx, ex); err != nil {
			p.log.Warn("proxy history", zap.Error(err))
			return
		}
	}
	p.emit("proxy.history.new", map[string]any{
		"id": ex.ID, "method": ex.Method, "url": ex.URL, "status": ex.Status, "in_scope": ex.InScope,
		"endpoint_new": ex.EndpointNew, "intercepted": ex.Intercepted, "modified": ex.Modified, "error": ex.Error,
		"response_size": ex.ResponseSize, "duration_ms": ex.Duration.Milliseconds(), "tls": ex.TLS, "tunneled": ex.Tunneled,
	})
}

func isUpgrade(r *http.Request) bool {
	return strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") && r.Header.Get("Upgrade") != ""
}

// handleUpgrade relays protocol upgrades (WebSocket) without inspection of
// the frames; the handshake is recorded.
func (p *Proxy) handleUpgrade(w http.ResponseWriter, r *http.Request, u *url.URL, header http.Header, ex *Exchange, scope *HostMatcher, s Settings) {
	start := time.Now()
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "proxy: upgrade not supported", http.StatusInternalServerError)
		return
	}
	host := u.Host
	if u.Port() == "" {
		if u.Scheme == "https" {
			host += ":443"
		} else {
			host += ":80"
		}
	}
	d := &net.Dialer{Timeout: 15 * time.Second, Control: p.control}
	var up net.Conn
	var err error
	if u.Scheme == "https" {
		up, err = (&tls.Dialer{NetDialer: d, Config: &tls.Config{ServerName: u.Hostname(), InsecureSkipVerify: !s.VerifyUpstreamTLS, NextProtos: []string{"http/1.1"}}}).DialContext(r.Context(), "tcp", host) //nolint:gosec
	} else {
		up, err = d.DialContext(r.Context(), "tcp", host)
	}
	if err != nil {
		ex.Error = upstreamError(err)
		p.finish(ex, header, nil, nil, nil, start, scope.Match(u), s)
		http.Error(w, "ToolsX proxy: "+ex.Error, http.StatusBadGateway)
		return
	}
	defer up.Close()
	out := r.Clone(r.Context())
	out.URL = &url.URL{Path: u.Path, RawQuery: u.RawQuery}
	out.RequestURI = ""
	out.Host = u.Host
	out.Header = r.Header.Clone()
	out.Header.Del("Proxy-Connection")
	out.Header.Del("Proxy-Authorization")
	if err := out.Write(up); err != nil {
		http.Error(w, "ToolsX proxy: upstream write failed", http.StatusBadGateway)
		return
	}
	br := bufio.NewReader(up)
	resp, err := http.ReadResponse(br, out)
	if err != nil {
		http.Error(w, "ToolsX proxy: bad upstream handshake", http.StatusBadGateway)
		return
	}
	client, cbuf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	_ = resp.Write(client)
	p.finish(ex, header, nil, resp.Header, nil, start, scope.Match(u), s, resp.StatusCode)
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, cbuf); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, br); done <- struct{}{} }()
	<-done
}
