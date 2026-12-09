package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/google/uuid"
)

// handleConnect serves CONNECT. With HTTPS inspection enabled and a CA
// present, the tunnel is terminated with a per-host certificate and the
// inner HTTP requests go through handleHTTP. Otherwise the tunnel is relayed
// blindly; only the destination is recorded.
func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	p.requests.Add(1)
	settings, scope, _ := p.snapshot()
	host := r.Host
	if _, _, err := net.SplitHostPort(host); err != nil {
		host = net.JoinHostPort(host, "443")
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "proxy: CONNECT not supported", http.StatusInternalServerError)
		return
	}
	conn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	// Peek the first byte: 0x16 is a TLS handshake record.
	pc := &peekConn{Conn: conn, r: bufio.NewReader(conn)}
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	first, err := pc.r.Peek(1)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}

	if settings.InspectHTTPS && p.opts.CA != nil && p.opts.CA.Info().Exists && first[0] == 0x16 {
		p.mitm(pc, host, scope, settings)
		return
	}
	p.tunnel(r.Context(), pc, host, scope, settings)
}

func (p *Proxy) mitm(conn net.Conn, connectHost string, scope *HostMatcher, s Settings) {
	hostname, _, _ := net.SplitHostPort(connectHost)
	tconn := tls.Server(conn, &tls.Config{
		MinVersion: tls.VersionTLS10,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := hello.ServerName
			if name == "" {
				name = hostname
			}
			return p.opts.CA.LeafFor(name)
		},
	})
	_ = tconn.SetDeadline(time.Now().Add(30 * time.Second))
	if err := tconn.Handshake(); err != nil {
		// Most often the browser does not trust the CA yet.
		ex := &Exchange{ID: uuid.New(), ProjectID: s.ProjectID, Source: "proxy", Method: http.MethodConnect,
			URL: "https://" + connectHost, Host: connectHost, TLS: true, CreatedAt: time.Now().UTC(),
			Error: "TLS handshake with client failed (is the ToolsX CA trusted in this browser?): " + err.Error()}
		p.errors.Add(1)
		p.record(ex, s)
		return
	}
	_ = tconn.SetDeadline(time.Time{})

	// Serve the decrypted connection with net/http (keep-alive, pipelining).
	// The tunnel ends when the connection is closed, either by net/http or
	// by a handler that hijacked it (WebSocket relay).
	cc := &closeNotifyConn{Conn: tconn, closed: make(chan struct{})}
	ln := newOneConnListener(cc)
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p.handleHTTP(w, r, true, connectHost)
		}),
		ReadHeaderTimeout: 60 * time.Second,
		IdleTimeout:       90 * time.Second,
	}
	go func() { _ = srv.Serve(ln) }()
	<-cc.closed
	ln.Close()
}

type closeNotifyConn struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (c *closeNotifyConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.closed) })
	return err
}

// tunnel relays bytes between client and upstream without inspection.
func (p *Proxy) tunnel(ctx context.Context, client net.Conn, host string, scope *HostMatcher, s Settings) {
	start := time.Now()
	ex := &Exchange{ID: uuid.New(), ProjectID: s.ProjectID, Source: "proxy", Method: http.MethodConnect,
		URL: "https://" + host, Host: host, TLS: true, Tunneled: true, CreatedAt: start.UTC()}
	u := &url.URL{Scheme: "https", Host: host}
	ex.InScope = scope.Match(u)
	d := &net.Dialer{Timeout: 15 * time.Second, Control: p.control}
	up, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		ex.Error = upstreamError(err)
		p.errors.Add(1)
		ex.Duration = time.Since(start)
		p.record(ex, s)
		return
	}
	defer up.Close()
	var wg sync.WaitGroup
	var sent, recv int64
	wg.Add(2)
	go func() {
		defer wg.Done()
		sent, _ = io.Copy(up, client)
		if c, ok := up.(*net.TCPConn); ok {
			_ = c.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		recv, _ = io.Copy(client, up)
		_ = client.Close()
	}()
	wg.Wait()
	ex.Status = http.StatusOK
	ex.RequestSize, ex.ResponseSize = sent, recv
	ex.Duration = time.Since(start)
	if s.InspectHTTPS && (p.opts.CA == nil || !p.opts.CA.Info().Exists) {
		ex.Error = "tunnelled without inspection: no CA generated"
	}
	p.record(ex, s)
}

type peekConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *peekConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// oneConnListener hands a single connection to http.Server.
type oneConnListener struct {
	conn net.Conn
	once sync.Once
	ch   chan net.Conn
	done chan struct{}
	cl   sync.Once
}

func newOneConnListener(c net.Conn) *oneConnListener {
	l := &oneConnListener{conn: c, ch: make(chan net.Conn, 1), done: make(chan struct{})}
	l.ch <- c
	return l
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, errors.New("listener closed")
	}
}

func (l *oneConnListener) Close() error {
	l.cl.Do(func() { close(l.done) })
	return nil
}

func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }
