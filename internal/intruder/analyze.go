package intruder

import (
	"fmt"
	"regexp"
	"strings"
)

// GrepTarget is where a grep rule looks.
type GrepTarget string

const (
	GrepBody    GrepTarget = "body"
	GrepHeaders GrepTarget = "headers"
	GrepBoth    GrepTarget = "both"
)

// MatchRule flags a response when a string or regex is found (or, when
// Negative, not found).
type MatchRule struct {
	Name          string     `json:"name"`
	Value         string     `json:"value"`
	Regex         bool       `json:"regex"`
	CaseSensitive bool       `json:"case_sensitive"`
	Target        GrepTarget `json:"target"`
	Negative      bool       `json:"negative"`

	re *regexp.Regexp
}

// ExtractRule pulls a value out of each response into its own column,
// either by regex (first group, else whole match) or between two literals.
type ExtractRule struct {
	Name  string `json:"name"`
	Regex string `json:"regex,omitempty"`
	Start string `json:"start,omitempty"`
	End   string `json:"end,omitempty"`

	re *regexp.Regexp
}

// Analyzer compiles grep rules once and applies them to each response.
type Analyzer struct {
	matches  []MatchRule
	extracts []ExtractRule
}

// NewAnalyzer validates and compiles the rules.
func NewAnalyzer(matches []MatchRule, extracts []ExtractRule) (*Analyzer, error) {
	a := &Analyzer{matches: make([]MatchRule, len(matches)), extracts: make([]ExtractRule, len(extracts))}
	copy(a.matches, matches)
	copy(a.extracts, extracts)
	for i := range a.matches {
		m := &a.matches[i]
		if m.Target == "" {
			m.Target = GrepBody
		}
		if m.Regex {
			flags := ""
			if !m.CaseSensitive {
				flags = "(?i)"
			}
			re, err := regexp.Compile(flags + m.Value)
			if err != nil {
				return nil, fmt.Errorf("match rule %q: %w", name(m.Name, i), err)
			}
			m.re = re
		}
	}
	for i := range a.extracts {
		e := &a.extracts[i]
		if e.Regex != "" {
			re, err := regexp.Compile(e.Regex)
			if err != nil {
				return nil, fmt.Errorf("extract rule %q: %w", name(e.Name, i), err)
			}
			e.re = re
		} else if e.Start == "" && e.End == "" {
			return nil, fmt.Errorf("extract rule %q needs a regex or start/end delimiters", name(e.Name, i))
		}
	}
	return a, nil
}

func name(n string, i int) string {
	if n != "" {
		return n
	}
	return fmt.Sprintf("#%d", i+1)
}

// MatchNames / ExtractNames label the result columns.
func (a *Analyzer) MatchNames() []string {
	out := make([]string, len(a.matches))
	for i, m := range a.matches {
		out[i] = name(m.Name, i)
	}
	return out
}
func (a *Analyzer) ExtractNames() []string {
	out := make([]string, len(a.extracts))
	for i, e := range a.extracts {
		out[i] = name(e.Name, i)
	}
	return out
}

// Analysis is the computed view of one response.
type Analysis struct {
	Words    int
	Lines    int
	Matches  []bool
	Extracts []string
}

// Analyze runs all rules against a response.
func (a *Analyzer) Analyze(headerText string, body []byte) Analysis {
	bodyStr := string(body)
	res := Analysis{
		Words:    len(strings.Fields(bodyStr)),
		Lines:    countLines(bodyStr),
		Matches:  make([]bool, len(a.matches)),
		Extracts: make([]string, len(a.extracts)),
	}
	for i := range a.matches {
		res.Matches[i] = a.matches[i].eval(headerText, bodyStr)
	}
	for i := range a.extracts {
		res.Extracts[i] = a.extracts[i].eval(headerText, bodyStr)
	}
	return res
}

func (m *MatchRule) eval(headers, body string) bool {
	hay := body
	switch m.Target {
	case GrepHeaders:
		hay = headers
	case GrepBoth:
		hay = headers + "\n" + body
	}
	var found bool
	if m.re != nil {
		found = m.re.MatchString(hay)
	} else if m.CaseSensitive {
		found = strings.Contains(hay, m.Value)
	} else {
		found = strings.Contains(strings.ToLower(hay), strings.ToLower(m.Value))
	}
	if m.Negative {
		return !found
	}
	return found
}

func (e *ExtractRule) eval(headers, body string) string {
	hay := headers + "\n" + body
	if e.re != nil {
		sm := e.re.FindStringSubmatch(hay)
		if sm == nil {
			return ""
		}
		if len(sm) > 1 {
			return sm[1]
		}
		return sm[0]
	}
	i := 0
	if e.Start != "" {
		i = strings.Index(hay, e.Start)
		if i < 0 {
			return ""
		}
		i += len(e.Start)
	}
	rest := hay[i:]
	if e.End == "" {
		return truncLine(rest)
	}
	j := strings.Index(rest, e.End)
	if j < 0 {
		return ""
	}
	return rest[:j]
}

func truncLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return strings.TrimRight(s, "\r")
}

func countLines(s string) int {
	if s == "" {
		return 0
	}
	n := strings.Count(s, "\n")
	if !strings.HasSuffix(s, "\n") {
		n++
	}
	return n
}

// Baseline is the unmodified request's response, used to flag anomalies.
type Baseline struct {
	Status int
	Length int64
	Set    bool
}

// Anomaly scores how much a result differs from the baseline: 0 none,
// higher is more interesting. A changed status or a large length delta is
// the strongest signal.
func (b Baseline) Anomaly(status int, length int64, anyMatch bool) int {
	if !b.Set {
		if anyMatch {
			return 1
		}
		return 0
	}
	score := 0
	if status != b.Status {
		score += 2
	}
	if d := length - b.Length; d > 64 || d < -64 {
		score++
	}
	if anyMatch {
		score++
	}
	return score
}
