package proxy

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/textproto"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The interception editor works on raw HTTP/1.1 text so users can change
// anything: request line, headers and body. These helpers convert between
// that text and structured messages.

// FormatRequest renders a request as editable raw text. The request line
// uses the absolute URL so the destination is explicit and editable.
func FormatRequest(method, rawURL string, h http.Header, body []byte) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", method, rawURL)
	writeHeaders(&b, h)
	b.WriteString("\r\n")
	b.Write(body)
	return b.String()
}

// FormatResponse renders a response as editable raw text.
func FormatResponse(status int, h http.Header, body []byte) string {
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", status, http.StatusText(status))
	writeHeaders(&b, h)
	b.WriteString("\r\n")
	b.Write(body)
	return b.String()
}

func writeHeaders(b *strings.Builder, h http.Header) {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range h[k] {
			fmt.Fprintf(b, "%s: %s\r\n", k, v)
		}
	}
}

// ParsedRequest is the result of parsing edited raw request text.
type ParsedRequest struct {
	Method string
	URL    *url.URL
	Header http.Header
	Body   []byte
}

var errMalformed = errors.New("malformed HTTP message")

// splitMessage separates the head (start line + headers) from the body.
// Both CRLF and LF line endings are accepted because editors often
// normalise them.
func splitMessage(raw string) (start string, header http.Header, body []byte, err error) {
	sep := "\r\n\r\n"
	i := strings.Index(raw, sep)
	if j := strings.Index(raw, "\n\n"); j >= 0 && (i < 0 || j < i) {
		i, sep = j, "\n\n"
	}
	head, rest := raw, ""
	if i >= 0 {
		head, rest = raw[:i], raw[i+len(sep):]
	}
	head = strings.ReplaceAll(head, "\r\n", "\n")
	lines := strings.Split(head, "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return "", nil, nil, fmt.Errorf("%w: missing start line", errMalformed)
	}
	tp := textproto.NewReader(bufio.NewReader(strings.NewReader(strings.Join(lines[1:], "\r\n") + "\r\n\r\n")))
	mh, err := tp.ReadMIMEHeader()
	if err != nil {
		return "", nil, nil, fmt.Errorf("%w: headers: %v", errMalformed, err)
	}
	return strings.TrimSpace(lines[0]), http.Header(mh), []byte(rest), nil
}

// ParseRequest parses raw request text produced by FormatRequest (and
// possibly edited). Content-Length is recomputed from the body.
func ParseRequest(raw string) (*ParsedRequest, error) {
	start, h, body, err := splitMessage(raw)
	if err != nil {
		return nil, err
	}
	parts := strings.Fields(start)
	if len(parts) < 2 {
		return nil, fmt.Errorf("%w: request line %q", errMalformed, start)
	}
	method := strings.ToUpper(parts[0])
	if !validToken(method) {
		return nil, fmt.Errorf("%w: invalid method %q", errMalformed, parts[0])
	}
	u, err := url.Parse(parts[1])
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("%w: request target must be an absolute http(s) URL", errMalformed)
	}
	fixLength(h, body)
	return &ParsedRequest{Method: method, URL: u, Header: h, Body: body}, nil
}

// ParseResponse parses raw response text. The status line's code is used;
// the reason phrase is ignored.
func ParseResponse(raw string) (int, http.Header, []byte, error) {
	start, h, body, err := splitMessage(raw)
	if err != nil {
		return 0, nil, nil, err
	}
	parts := strings.Fields(start)
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/") {
		return 0, nil, nil, fmt.Errorf("%w: status line %q", errMalformed, start)
	}
	code, err := strconv.Atoi(parts[1])
	if err != nil || code < 100 || code > 999 {
		return 0, nil, nil, fmt.Errorf("%w: status code %q", errMalformed, parts[1])
	}
	fixLength(h, body)
	return code, h, body, nil
}

func fixLength(h http.Header, body []byte) {
	h.Del("Transfer-Encoding")
	if len(body) > 0 || h.Get("Content-Length") != "" {
		h.Set("Content-Length", strconv.Itoa(len(body)))
	}
}

func validToken(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '!' || r > '~' || strings.ContainsRune(`"(),/:;<=>?@[\]{}`, r) {
			return false
		}
	}
	return true
}

// IsText reports whether a body can be safely shown and edited as text.
func IsText(b []byte) bool {
	return utf8.Valid(b) && !bytes.ContainsRune(b, 0)
}
