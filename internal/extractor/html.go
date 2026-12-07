package extractor

import (
	"bytes"
	"net/url"
	"regexp"
	"strings"

	"github.com/PuerkitoBio/goquery"
)

var (
	metaRefreshRe = regexp.MustCompile(`(?i)^\s*\d*\s*[;,]?\s*url\s*=\s*['"]?([^'"]+)`)
	cssURLRe      = regexp.MustCompile(`url\(\s*['"]?([^'")]+)['"]?\s*\)`)
)

// HTML extracts links, forms and inline-script references from an HTML
// document. base is the document URL; a <base href> overrides it and the
// effective base is returned so callers resolve relative links correctly.
func HTML(body []byte, base *url.URL) (Result, *url.URL) {
	var res Result
	doc, err := goquery.NewDocumentFromReader(bytes.NewReader(body))
	if err != nil {
		return res, base
	}

	if href, ok := doc.Find("base[href]").First().Attr("href"); ok {
		if b, err := url.Parse(strings.TrimSpace(href)); err == nil {
			base = base.ResolveReference(b)
		}
	}

	add := func(raw, source string) {
		raw = strings.TrimSpace(raw)
		if raw != "" {
			res.Links = append(res.Links, Link{URL: raw, Source: source})
		}
	}
	attr := func(sel, name, source string) {
		doc.Find(sel).Each(func(_ int, s *goquery.Selection) {
			if v, ok := s.Attr(name); ok {
				add(v, source)
			}
		})
	}

	attr("a[href]", "href", "html:a")
	attr("area[href]", "href", "html:a")
	attr("script[src]", "src", "html:script")
	attr("link[rel~='stylesheet'][href]", "href", "html:stylesheet")
	attr("link[rel='canonical'][href]", "href", "html:canonical")
	attr("link[rel~='preload'][href], link[rel~='modulepreload'][href], link[rel~='prefetch'][href], link[rel~='manifest'][href], link[rel~='icon'][href], link[rel~='alternate'][href]", "href", "html:link")
	attr("img[src]", "src", "html:img")
	attr("iframe[src], frame[src]", "src", "html:iframe")
	attr("video[src], audio[src], source[src], track[src], embed[src]", "src", "html:media")
	attr("video[poster]", "poster", "html:media")
	attr("object[data]", "data", "html:media")

	doc.Find("img[srcset], source[srcset]").Each(func(_ int, s *goquery.Selection) {
		v, _ := s.Attr("srcset")
		for _, part := range strings.Split(v, ",") {
			if f := strings.Fields(part); len(f) > 0 {
				add(f[0], "html:img")
			}
		}
	})

	doc.Find("meta[http-equiv]").Each(func(_ int, s *goquery.Selection) {
		if he, _ := s.Attr("http-equiv"); strings.EqualFold(he, "refresh") {
			c, _ := s.Attr("content")
			if m := metaRefreshRe.FindStringSubmatch(c); m != nil {
				add(m[1], "html:meta-refresh")
			}
		}
	})
	doc.Find("meta[property='og:url'][content]").Each(func(_ int, s *goquery.Selection) {
		v, _ := s.Attr("content")
		add(v, "html:meta")
	})

	// Inline scripts get the same static analysis as external JS files.
	doc.Find("script:not([src])").Each(func(_ int, s *goquery.Selection) {
		typ, _ := s.Attr("type")
		typ = strings.ToLower(typ)
		if typ == "" || strings.Contains(typ, "javascript") || typ == "module" {
			res.Links = append(res.Links, JavaScript([]byte(s.Text()))...)
		}
	})
	// Inline styles: url(...) references.
	doc.Find("style").Each(func(_ int, s *goquery.Selection) {
		res.Links = append(res.Links, CSS([]byte(s.Text()))...)
	})

	res.Forms = Forms(doc)
	for i := range res.Forms {
		if res.Forms[i].Action == "" {
			res.Forms[i].Action = base.String() // empty action submits to the page itself
		}
		f := res.Forms[i]
		res.Links = append(res.Links, Link{URL: f.Action, Source: "form", Method: f.Method, Params: fieldParams(f)})
	}
	return res, base
}

// CSS extracts url(...) references from a stylesheet.
func CSS(body []byte) []Link {
	var out []Link
	for _, m := range cssURLRe.FindAllSubmatch(body, -1) {
		u := strings.TrimSpace(string(m[1]))
		if u != "" && !strings.HasPrefix(strings.ToLower(u), "data:") {
			out = append(out, Link{URL: u, Source: "css"})
		}
	}
	return out
}

func fieldParams(f Form) []Param {
	loc := "body"
	if f.Method == "GET" {
		loc = "query"
	}
	ps := make([]Param, 0, len(f.Fields))
	for _, fl := range f.Fields {
		if fl.Name == "" {
			continue
		}
		ps = append(ps, Param{Name: fl.Name, Location: loc, Type: fl.Type, Required: fl.Required})
	}
	return ps
}
