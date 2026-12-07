package extractor

import (
	"net/http"
	"regexp"
	"strings"
)

var linkHeaderRe = regexp.MustCompile(`<([^>]+)>`)

// InterestingHeaders are recorded for every observation in addition to
// being used for extraction.
var InterestingHeaders = []string{
	"Location", "Link", "Content-Type", "Content-Length", "Server",
	"Access-Control-Allow-Origin", "Content-Location", "Refresh",
	"WWW-Authenticate", "X-Powered-By", "Set-Cookie",
}

// Headers extracts URLs from response headers (Location, Link,
// Content-Location, Refresh).
func Headers(h http.Header) []Link {
	var out []Link
	if v := h.Get("Location"); v != "" {
		out = append(out, Link{URL: v, Source: "header:location"})
	}
	if v := h.Get("Content-Location"); v != "" {
		out = append(out, Link{URL: v, Source: "header:content-location"})
	}
	for _, v := range h.Values("Link") {
		for _, m := range linkHeaderRe.FindAllStringSubmatch(v, -1) {
			out = append(out, Link{URL: strings.TrimSpace(m[1]), Source: "header:link"})
		}
	}
	if v := h.Get("Refresh"); v != "" {
		if m := metaRefreshRe.FindStringSubmatch(v); m != nil {
			out = append(out, Link{URL: m[1], Source: "header:refresh"})
		}
	}
	return out
}

// Flatten converts headers into a map suitable for JSON storage, joining
// repeated values.
func Flatten(h http.Header) map[string]string {
	m := make(map[string]string, len(h))
	for k, v := range h {
		m[k] = strings.Join(v, ", ")
	}
	return m
}
