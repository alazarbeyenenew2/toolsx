// Package classifier assigns a resource type to discovered endpoints by
// combining several weak signals (URL shape, content type, body sniffing,
// headers, discovery source) into a score per class.
package classifier

import (
	"bytes"
	"mime"
	"path"
	"regexp"
	"strings"
)

type Class string

const (
	API        Class = "api"
	Webpage    Class = "webpage"
	Static     Class = "static"
	JavaScript Class = "javascript"
	CSS        Class = "css"
	Image      Class = "image"
	Document   Class = "document"
	Other      Class = "other"
	Unknown    Class = "unknown"
)

// AllClasses lists every valid classification (used to validate overrides).
var AllClasses = []Class{API, Webpage, Static, JavaScript, CSS, Image, Document, Other, Unknown}

func Valid(c string) bool {
	for _, k := range AllClasses {
		if string(k) == c {
			return true
		}
	}
	return false
}

// Signals are the inputs available about a resource. Any field may be empty.
type Signals struct {
	Path        string
	Query       string
	Method      string
	ContentType string
	Body        []byte // a prefix of the body is enough
	Headers     map[string]string
	// Source is the discovery source, e.g. "html:a", "javascript:fetch",
	// "html:script", "sitemap", "openapi", "form".
	Source string
}

// Result is a classification with a confidence in [0,1].
type Result struct {
	Class      Class   `json:"class"`
	Confidence float64 `json:"confidence"`
}

var (
	apiPathRe = regexp.MustCompile(`(?i)(^|/)(api|apis|rest|graphql|gql|rpc|jsonrpc|v[0-9]+(\.[0-9]+)?|oauth2?|ajax|services?|ws)(/|$)`)
	apiSuffix = regexp.MustCompile(`(?i)\.(json|xml)$`)

	extClass = map[string]Class{
		".js": JavaScript, ".mjs": JavaScript, ".cjs": JavaScript, ".jsx": JavaScript, ".ts": JavaScript, ".map": Static,
		".css": CSS, ".scss": CSS, ".less": CSS,
		".png": Image, ".jpg": Image, ".jpeg": Image, ".gif": Image, ".svg": Image, ".webp": Image, ".ico": Image, ".bmp": Image, ".avif": Image,
		".pdf": Document, ".doc": Document, ".docx": Document, ".xls": Document, ".xlsx": Document, ".ppt": Document, ".pptx": Document, ".txt": Document, ".csv": Document, ".rtf": Document, ".odt": Document,
		".woff": Static, ".woff2": Static, ".ttf": Static, ".eot": Static, ".otf": Static,
		".mp4": Static, ".webm": Static, ".mp3": Static, ".ogg": Static, ".wav": Static,
		".zip": Static, ".gz": Static, ".tar": Static, ".wasm": Static,
		".html": Webpage, ".htm": Webpage, ".php": Webpage, ".asp": Webpage, ".aspx": Webpage, ".jsp": Webpage, ".cfm": Webpage,
	}
)

// Classify combines all signals. Each signal adds weight to candidate
// classes; the winner's share of total weight (scaled by total evidence)
// becomes the confidence.
func Classify(s Signals) Result {
	scores := map[Class]float64{}
	add := func(c Class, w float64) { scores[c] += w }

	// 1. URL pattern signals.
	p := strings.ToLower(s.Path)
	ext := path.Ext(p)
	if c, ok := extClass[ext]; ok {
		add(c, 2.0)
	}
	if apiPathRe.MatchString(p) {
		add(API, 2.0)
	}
	if apiSuffix.MatchString(p) && !strings.HasSuffix(p, "sitemap.xml") {
		add(API, 1.0)
	}
	if p != "" && ext == "" && !apiPathRe.MatchString(p) && s.ContentType == "" {
		add(Webpage, 0.5) // extensionless paths are commonly pages
	}
	if strings.HasSuffix(p, "/robots.txt") || strings.Contains(p, "sitemap") && ext == ".xml" {
		add(Document, 2.0)
	}

	// 2. Content type (strongest single signal when present).
	if ct := mediaType(s.ContentType); ct != "" {
		switch {
		case ct == "text/html" || ct == "application/xhtml+xml":
			add(Webpage, 4.0)
		case ct == "application/json" || strings.HasSuffix(ct, "+json") || ct == "application/graphql-response+json" ||
			ct == "application/x-ndjson" || ct == "text/event-stream" || ct == "application/grpc" || ct == "application/grpc-web":
			add(API, 4.0)
		case ct == "application/xml" || ct == "text/xml" || strings.HasSuffix(ct, "+xml"):
			if strings.Contains(p, "sitemap") || strings.HasSuffix(ct, "rss+xml") || strings.HasSuffix(ct, "atom+xml") {
				add(Document, 3.0)
			} else {
				add(API, 2.5)
			}
		case strings.Contains(ct, "javascript") || ct == "application/ecmascript":
			add(JavaScript, 4.0)
		case ct == "text/css":
			add(CSS, 4.0)
		case strings.HasPrefix(ct, "image/"):
			add(Image, 4.0)
		case ct == "application/pdf" || strings.Contains(ct, "officedocument") || ct == "application/msword" || ct == "text/plain" || ct == "text/csv":
			add(Document, 3.0)
		case strings.HasPrefix(ct, "font/") || strings.HasPrefix(ct, "video/") || strings.HasPrefix(ct, "audio/") ||
			ct == "application/octet-stream" || ct == "application/wasm" || ct == "application/zip":
			add(Static, 3.0)
		default:
			add(Other, 1.0)
		}
	}

	// 3. Body format sniffing.
	if len(s.Body) > 0 {
		b := bytes.TrimSpace(s.Body)
		if len(b) > 512 {
			b = b[:512]
		}
		lb := bytes.ToLower(b)
		switch {
		case bytes.HasPrefix(lb, []byte("<!doctype html")) || bytes.HasPrefix(lb, []byte("<html")) || bytes.Contains(lb, []byte("<body")):
			add(Webpage, 2.0)
		case len(b) > 0 && (b[0] == '{' || b[0] == '['):
			add(API, 2.0)
		}
	}

	// 4. Headers.
	for k, v := range s.Headers {
		lk := strings.ToLower(k)
		switch {
		case lk == "access-control-allow-origin" || lk == "x-ratelimit-limit" || lk == "x-ratelimit-remaining":
			add(API, 0.5)
		case lk == "www-authenticate" && strings.Contains(strings.ToLower(v), "bearer"):
			add(API, 1.0)
		}
	}

	// 5. Discovery source.
	src := strings.ToLower(s.Source)
	switch {
	case strings.HasPrefix(src, "javascript:fetch"), strings.HasPrefix(src, "javascript:xhr"),
		strings.HasPrefix(src, "javascript:axios"), strings.HasPrefix(src, "javascript:websocket"),
		strings.HasPrefix(src, "javascript:api"):
		add(API, 2.0) // 6. JavaScript API references
	case src == "openapi":
		add(API, 4.0) // 7. OpenAPI specification
	case src == "html:script":
		add(JavaScript, 1.0)
	case src == "html:stylesheet":
		add(CSS, 1.0)
	case src == "html:img":
		add(Image, 1.0)
	case src == "html:a" || src == "html:iframe" || src == "sitemap":
		add(Webpage, 0.75)
	case src == "form":
		add(Webpage, 0.25)
	}

	// Non-GET methods that don't map to a page are usually API calls.
	if m := strings.ToUpper(s.Method); m == "PUT" || m == "PATCH" || m == "DELETE" {
		add(API, 1.0)
	}

	return pick(scores)
}

func pick(scores map[Class]float64) Result {
	var best Class = Unknown
	var bestScore, total float64
	for _, c := range AllClasses { // deterministic order
		v := scores[c]
		total += v
		if v > bestScore {
			best, bestScore = c, v
		}
	}
	if bestScore == 0 {
		return Result{Class: Unknown, Confidence: 0}
	}
	// share of evidence, damped when the evidence is thin
	share := bestScore / total
	strength := bestScore / (bestScore + 2.0)
	conf := share * (0.4 + 0.6*strength)
	if conf > 0.99 {
		conf = 0.99
	}
	return Result{Class: best, Confidence: round2(conf)}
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

func round2(f float64) float64 { return float64(int(f*100+0.5)) / 100 }
