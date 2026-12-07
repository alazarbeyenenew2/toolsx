package extractor

import (
	"bytes"
	"encoding/xml"
	"strings"
)

// Sitemap parses a sitemap or sitemap index. Child sitemaps are returned as
// links with source "sitemap-index" so the crawler can fetch them too.
// Plain-text sitemaps (one URL per line) are also supported.
func Sitemap(body []byte) []Link {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil
	}
	if trimmed[0] != '<' {
		var out []Link
		for _, line := range strings.Split(string(trimmed), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "http://") || strings.HasPrefix(line, "https://") {
				out = append(out, Link{URL: line, Source: "sitemap"})
			}
		}
		return out
	}

	var doc struct {
		XMLName xml.Name
		URLs    []struct {
			Loc string `xml:"loc"`
		} `xml:"url"`
		Sitemaps []struct {
			Loc string `xml:"loc"`
		} `xml:"sitemap"`
	}
	dec := xml.NewDecoder(bytes.NewReader(trimmed))
	dec.Strict = false
	if err := dec.Decode(&doc); err != nil {
		return nil
	}
	var out []Link
	for _, u := range doc.URLs {
		if loc := strings.TrimSpace(u.Loc); loc != "" {
			out = append(out, Link{URL: loc, Source: "sitemap"})
		}
	}
	for _, s := range doc.Sitemaps {
		if loc := strings.TrimSpace(s.Loc); loc != "" {
			out = append(out, Link{URL: loc, Source: "sitemap-index"})
		}
	}
	return out
}

// IsSitemap reports whether a response looks like a sitemap document.
func IsSitemap(path, contentType string, body []byte) bool {
	p := strings.ToLower(path)
	if strings.Contains(p, "sitemap") && (strings.HasSuffix(p, ".xml") || strings.HasSuffix(p, ".txt")) {
		return true
	}
	if strings.Contains(contentType, "xml") {
		head := body
		if len(head) > 1024 {
			head = head[:1024]
		}
		return bytes.Contains(head, []byte("<urlset")) || bytes.Contains(head, []byte("<sitemapindex"))
	}
	return false
}
