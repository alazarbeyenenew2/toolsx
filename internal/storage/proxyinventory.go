package storage

import (
	"context"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"wsw/internal/classifier"
	"wsw/internal/normalize"
	"wsw/internal/proxy"
	"wsw/internal/spider"
)

// ProxyInventory feeds proxied traffic into the endpoint inventory. The
// endpoint is created if the URL is new; every exchange is appended as an
// observation (source "proxy", no scan).
type ProxyInventory struct {
	pool *pgxpool.Pool
}

func NewProxyInventory(pool *pgxpool.Pool) *ProxyInventory { return &ProxyInventory{pool: pool} }

var _ proxy.Inventory = (*ProxyInventory)(nil)

func (p *ProxyInventory) RecordExchange(ctx context.Context, ex *proxy.Exchange) (uuid.UUID, bool, error) {
	r, err := normalize.Parse(ex.URL, normalize.DefaultOptions())
	if err != nil {
		return uuid.Nil, false, err
	}
	store := NewSpiderStore(p.pool, ex.ProjectID)
	ctHeader := ex.ContentType
	sig := classifier.Signals{Path: r.Path, Query: r.Query, Method: ex.Method, ContentType: ctHeader,
		Body: ex.ResponseBody, Headers: flat(ex.ResponseHeaders), Source: "proxy"}
	src := "proxy"
	if ex.Source == "repeater" {
		src = "repeater"
	}
	sig.Source = src
	cls := classifier.Classify(sig)
	hasBody := ex.RequestSize > 0
	referer := ""
	if ex.RequestHeaders != nil {
		referer = ex.RequestHeaders.Get("Referer")
	}
	id, created, err := store.RecordDiscovery(ctx, uuid.Nil, spider.Discovery{
		Method: ex.Method, URL: r, HasBody: hasBody, Class: cls, Source: src, SourceURL: referer,
	})
	if err != nil {
		return uuid.Nil, false, err
	}
	authCtx := "anonymous"
	if ex.RequestHeaders.Get("Cookie") != "" || ex.RequestHeaders.Get("Authorization") != "" {
		authCtx = "authenticated"
	}
	err = store.RecordObservation(ctx, uuid.Nil, id, spider.Observation{
		Method: ex.Method, URL: r.String, StatusCode: ex.Status, ContentType: ctHeader,
		RequestSize: ex.RequestSize, ResponseSize: ex.ResponseSize, Duration: ex.Duration, Error: ex.Error,
		RequestHeaders: flat(ex.RequestHeaders), ResponseHeaders: flat(ex.ResponseHeaders),
		Body: textOnly(ex.ResponseBody), BodyTruncated: ex.ResponseBodyTruncated,
		AuthContext: authCtx, AuthStatus: authStatus(ex.Status), Class: cls,
		RedirectURL: ex.ResponseHeaders.Get("Location"),
	})
	return id, created, err
}

func flat(h http.Header) map[string]string {
	m := map[string]string{}
	for k, v := range h {
		m[k] = strings.Join(v, ", ")
	}
	return m
}

func textOnly(b []byte) []byte {
	if proxy.IsText(b) {
		return b
	}
	return nil
}

func authStatus(code int) string {
	switch {
	case code == 401 || code == 403 || code == 407:
		return "auth_required"
	case code >= 200 && code < 400:
		return "accessible"
	default:
		return "unknown"
	}
}
