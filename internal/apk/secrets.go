package apk

import (
	"regexp"
	"sort"
	"strings"
)

// Endpoint is a URL or host discovered in the app's strings.
type Endpoint struct {
	URL    string `json:"url"`
	Host   string `json:"host"`
	Scheme string `json:"scheme"`
	Count  int    `json:"count"`
}

// Secret is a likely credential found in the app's strings. The value is
// masked; only a short prefix is kept so the finding is identifiable without
// fully exposing the secret in the UI or the database.
type Secret struct {
	Kind    string `json:"kind"`
	Preview string `json:"preview"`
	Context string `json:"context"` // the surrounding string, truncated
}

var (
	reURL = regexp.MustCompile(`\b(https?|wss?|ftp)://[^\s"'<>)\]}]{3,400}`)
	// Common high-signal secret shapes. These intentionally err toward
	// precision; broad entropy scanning produces too much noise to be useful.
	secretPatterns = []struct {
		kind string
		re   *regexp.Regexp
	}{
		{"Google API key", regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`)},
		{"AWS access key", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
		{"GitHub token", regexp.MustCompile(`\bgh[pousr]_[0-9A-Za-z]{36,}\b`)},
		{"Slack token", regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`)},
		{"Stripe secret key", regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{10,}\b`)},
		{"Firebase database", regexp.MustCompile(`\bhttps://[a-z0-9-]+\.firebaseio\.com`)},
		{"Private key block", regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----`)},
		{"JSON Web Token", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)},
		{"Bearer credential", regexp.MustCompile(`(?i)\b(?:authorization|bearer)\b[:=\s]+[A-Za-z0-9._\-]{16,}`)},
	}
)

// scanStrings finds URLs/hosts and likely secrets across a DEX/resource string
// pool. hostDenyList filters obvious framework noise (schema URLs etc.).
func scanStrings(strings_ []string) ([]Endpoint, []Secret) {
	byURL := map[string]*Endpoint{}
	var secrets []Secret
	secretSeen := map[string]bool{}

	for _, s := range strings_ {
		if len(s) > 8192 {
			s = s[:8192]
		}
		for _, m := range reURL.FindAllString(s, -1) {
			u := strings.TrimRight(m, ".,);")
			e, ok := byURL[u]
			if !ok {
				scheme, host := splitURL(u)
				if isNoiseHost(host) {
					continue
				}
				e = &Endpoint{URL: u, Host: host, Scheme: scheme}
				byURL[u] = e
			}
			e.Count++
		}
		for _, p := range secretPatterns {
			if loc := p.re.FindString(s); loc != "" {
				key := p.kind + "|" + loc
				if secretSeen[key] {
					continue
				}
				secretSeen[key] = true
				secrets = append(secrets, Secret{Kind: p.kind, Preview: mask(loc), Context: truncate(s, 160)})
			}
		}
	}

	endpoints := make([]Endpoint, 0, len(byURL))
	for _, e := range byURL {
		endpoints = append(endpoints, *e)
	}
	sort.Slice(endpoints, func(i, j int) bool {
		if endpoints[i].Count != endpoints[j].Count {
			return endpoints[i].Count > endpoints[j].Count
		}
		return endpoints[i].URL < endpoints[j].URL
	})
	sort.Slice(secrets, func(i, j int) bool {
		if secrets[i].Kind != secrets[j].Kind {
			return secrets[i].Kind < secrets[j].Kind
		}
		return secrets[i].Preview < secrets[j].Preview
	})
	return endpoints, secrets
}

func splitURL(u string) (scheme, host string) {
	i := strings.Index(u, "://")
	if i < 0 {
		return "", u
	}
	scheme = u[:i]
	rest := u[i+3:]
	if j := strings.IndexAny(rest, "/?#"); j >= 0 {
		rest = rest[:j]
	}
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		rest = rest[at+1:]
	}
	return scheme, rest
}

// isNoiseHost drops XML-namespace and schema hosts that are not real targets.
func isNoiseHost(host string) bool {
	host = strings.ToLower(host)
	switch {
	case host == "":
		return true
	case strings.HasSuffix(host, "w3.org"), strings.HasSuffix(host, "whatwg.org"):
		return true
	case strings.HasSuffix(host, "schemas.android.com"), strings.HasSuffix(host, "xmlpull.org"):
		return true
	case strings.HasSuffix(host, "apache.org"), strings.HasSuffix(host, "example.com"):
		return true
	}
	return false
}

func mask(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= 10 {
		return s[:len(s)/2] + "…"
	}
	return s[:6] + "…" + s[len(s)-4:]
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
