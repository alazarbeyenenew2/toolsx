package extractor

import (
	"bufio"
	"bytes"
	"regexp"
	"strings"
)

// Robots holds the robots.txt rules that apply to the crawler's user agent.
type Robots struct {
	rules []robotsRule
}

type robotsRule struct {
	allow   bool
	pattern string
	re      *regexp.Regexp
}

// ParseRobots parses robots.txt. Rules for the most specific group whose
// user-agent token is contained in agent are used, falling back to "*".
// Referenced sitemaps and every Allow/Disallow path are also returned as
// links because they frequently reveal interesting endpoints.
func ParseRobots(body []byte, agent string) (*Robots, []Link, []string) {
	agent = strings.ToLower(agent)
	type group struct {
		agents []string
		rules  []robotsRule
	}
	var groups []*group
	var cur *group
	lastWasAgent := false
	var links []Link
	var sitemaps []string

	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		switch k {
		case "user-agent":
			if cur == nil || !lastWasAgent {
				cur = &group{}
				groups = append(groups, cur)
			}
			cur.agents = append(cur.agents, strings.ToLower(v))
			lastWasAgent = true
			continue
		case "allow", "disallow":
			if cur != nil && v != "" {
				cur.rules = append(cur.rules, robotsRule{allow: k == "allow", pattern: v, re: robotsPattern(v)})
				if !strings.ContainsAny(v, "*$") {
					links = append(links, Link{URL: v, Source: "robots"})
				}
			}
		case "sitemap":
			if v != "" {
				sitemaps = append(sitemaps, v)
				links = append(links, Link{URL: v, Source: "robots"})
			}
		}
		lastWasAgent = false
	}

	var chosen, star *group
	best := 0
	for _, g := range groups {
		for _, a := range g.agents {
			if a == "*" {
				star = g
			} else if a != "" && strings.Contains(agent, a) && len(a) > best {
				chosen, best = g, len(a)
			}
		}
	}
	if chosen == nil {
		chosen = star
	}
	r := &Robots{}
	if chosen != nil {
		r.rules = chosen.rules
	}
	return r, links, sitemaps
}

func robotsPattern(p string) *regexp.Regexp {
	anchored := strings.HasSuffix(p, "$")
	p = strings.TrimSuffix(p, "$")
	q := regexp.QuoteMeta(p)
	q = strings.ReplaceAll(q, `\*`, ".*")
	if anchored {
		q += "$"
	}
	return regexp.MustCompile("^" + q)
}

// Allowed reports whether a path (with query) may be fetched. The longest
// matching rule wins; Allow wins ties (RFC 9309).
func (r *Robots) Allowed(pathAndQuery string) bool {
	if r == nil {
		return true
	}
	bestLen := -1
	allowed := true
	for _, rule := range r.rules {
		if rule.re.MatchString(pathAndQuery) {
			l := len(rule.pattern)
			if l > bestLen || (l == bestLen && rule.allow) {
				bestLen, allowed = l, rule.allow
			}
		}
	}
	return allowed
}
