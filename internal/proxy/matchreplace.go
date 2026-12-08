package proxy

import (
	"errors"
	"fmt"
	"net/http"
	"net/textproto"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/google/uuid"
)

// RuleTarget is the part of a message a match/replace rule rewrites.
type RuleTarget string

const (
	TargetRequestHeader     RuleTarget = "request_header"
	TargetRequestBody       RuleTarget = "request_body"
	TargetRequestFirstLine  RuleTarget = "request_first_line"
	TargetRequestParamName  RuleTarget = "request_param_name"
	TargetRequestParamValue RuleTarget = "request_param_value"
	TargetResponseHeader    RuleTarget = "response_header"
	TargetResponseBody      RuleTarget = "response_body"
	TargetResponseFirstLine RuleTarget = "response_first_line"
)

var validTargets = map[RuleTarget]bool{
	TargetRequestHeader: true, TargetRequestBody: true, TargetRequestFirstLine: true,
	TargetRequestParamName: true, TargetRequestParamValue: true,
	TargetResponseHeader: true, TargetResponseBody: true, TargetResponseFirstLine: true,
}

// IsRequest reports whether the target applies to requests.
func (t RuleTarget) IsRequest() bool { return strings.HasPrefix(string(t), "request_") }

// MatchRule is one match/replace rule applied to proxied traffic.
//
// Header rules work on "Name: value" lines: an empty Match adds Replace as
// a new header, and a line that becomes empty is removed. Body and first
// line rules replace every occurrence. Param rules rewrite query string
// parameter names or values (and urlencoded form bodies).
type MatchRule struct {
	ID          string     `json:"id"`
	Enabled     bool       `json:"enabled"`
	Target      RuleTarget `json:"target"`
	Match       string     `json:"match"`
	Replace     string     `json:"replace"`
	Regex       bool       `json:"regex"`
	IgnoreCase  bool       `json:"ignore_case"`
	InScopeOnly bool       `json:"in_scope_only"`
	Comment     string     `json:"comment"`
}

const maxRules = 200

// ErrInvalidRule wraps validation failures.
var ErrInvalidRule = errors.New("invalid match/replace rule")

// NormalizeRules validates rules, assigns missing ids and returns the
// cleaned list.
func NormalizeRules(rules []MatchRule) ([]MatchRule, error) {
	if len(rules) > maxRules {
		return nil, fmt.Errorf("%w: at most %d rules", ErrInvalidRule, maxRules)
	}
	out := make([]MatchRule, 0, len(rules))
	for i, r := range rules {
		if !validTargets[r.Target] {
			return nil, fmt.Errorf("%w %d: unknown target %q", ErrInvalidRule, i+1, r.Target)
		}
		if r.Match == "" && r.Target != TargetRequestHeader && r.Target != TargetResponseHeader {
			return nil, fmt.Errorf("%w %d: match is required (only header rules may add with an empty match)", ErrInvalidRule, i+1)
		}
		if len(r.Match) > 4096 || len(r.Replace) > 64<<10 || len(r.Comment) > 500 {
			return nil, fmt.Errorf("%w %d: too long", ErrInvalidRule, i+1)
		}
		if r.Regex && r.Match != "" {
			if _, err := regexp.Compile(r.Match); err != nil {
				return nil, fmt.Errorf("%w %d: bad regex: %v", ErrInvalidRule, i+1, err)
			}
		}
		if r.ID == "" {
			r.ID = uuid.NewString()
		}
		out = append(out, r)
	}
	return out, nil
}

type compiledRule struct {
	MatchRule
	re *regexp.Regexp
}

func compileRules(rules []MatchRule) []compiledRule {
	out := make([]compiledRule, 0, len(rules))
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		c := compiledRule{MatchRule: r}
		if r.Match != "" {
			pat := r.Match
			if !r.Regex {
				pat = regexp.QuoteMeta(pat)
			}
			if r.IgnoreCase {
				pat = "(?i)" + pat
			}
			re, err := regexp.Compile(pat)
			if err != nil {
				continue // validated on save; skip defensively
			}
			c.re = re
		}
		out = append(out, c)
	}
	return out
}

// apply rewrites s; literal rules do not expand $ references.
func (c *compiledRule) apply(s string) string {
	if c.Regex {
		return c.re.ReplaceAllString(s, c.Replace)
	}
	return c.re.ReplaceAllLiteralString(s, c.Replace)
}

// rewriteHeaders applies a header rule to "Name: value" lines.
func (c *compiledRule) rewriteHeaders(h http.Header) (http.Header, bool) {
	if c.re == nil {
		name, value, ok := strings.Cut(c.Replace, ":")
		if !ok || strings.TrimSpace(name) == "" {
			return h, false
		}
		h.Add(strings.TrimSpace(name), strings.TrimSpace(value))
		return h, true
	}
	out := http.Header{}
	changed := false
	for k, vs := range h {
		for _, v := range vs {
			line := k + ": " + v
			nl := c.apply(line)
			if nl == line {
				out.Add(k, v)
				continue
			}
			changed = true
			if strings.TrimSpace(nl) == "" {
				continue // removed
			}
			for _, part := range strings.Split(nl, "\n") {
				name, value, ok := strings.Cut(strings.TrimRight(part, "\r"), ":")
				name = strings.TrimSpace(name)
				if !ok || name == "" || strings.ContainsAny(name, " \t") {
					continue
				}
				out.Add(textproto.CanonicalMIMEHeaderKey(name), strings.TrimSpace(value))
			}
		}
	}
	if !changed {
		return h, false
	}
	return out, true
}

// rewriteParams rewrites query (or urlencoded form) parameter names/values,
// keeping the original order.
func (c *compiledRule) rewriteParams(raw string, names bool) (string, bool) {
	if raw == "" {
		return raw, false
	}
	parts := strings.Split(raw, "&")
	changed := false
	for i, p := range parts {
		k, v, hasEq := strings.Cut(p, "=")
		dk, err1 := url.QueryUnescape(k)
		dv, err2 := url.QueryUnescape(v)
		if err1 != nil || err2 != nil {
			continue
		}
		if names {
			if n := c.apply(dk); n != dk {
				k, changed = url.QueryEscape(n), true
			}
		} else if n := c.apply(dv); n != dv {
			v, changed, hasEq = url.QueryEscape(n), true, true
		}
		if hasEq {
			parts[i] = k + "=" + v
		} else {
			parts[i] = k
		}
	}
	return strings.Join(parts, "&"), changed
}

func isFormBody(h http.Header) bool {
	return strings.HasPrefix(strings.ToLower(h.Get("Content-Type")), "application/x-www-form-urlencoded")
}

// applyRequestRules rewrites an outgoing request. It returns whether
// anything changed.
func applyRequestRules(rules []compiledRule, inScope bool, method *string, u *url.URL, header *http.Header, body *[]byte) bool {
	changed := false
	for i := range rules {
		r := &rules[i]
		if !r.Target.IsRequest() || !(inScope || !r.InScopeOnly) {
			continue
		}
		switch r.Target {
		case TargetRequestHeader:
			if h, ok := r.rewriteHeaders(*header); ok {
				*header, changed = h, true
			}
		case TargetRequestBody:
			if IsText(*body) {
				if nb := r.apply(string(*body)); nb != string(*body) {
					*body, changed = []byte(nb), true
				}
			}
		case TargetRequestFirstLine:
			line := *method + " " + u.RequestURI() + " HTTP/1.1"
			nl := r.apply(line)
			if nl == line {
				continue
			}
			f := strings.Fields(nl)
			if len(f) < 2 {
				continue
			}
			ref, err := url.Parse(f[1])
			if err != nil {
				continue
			}
			nu := u.ResolveReference(ref)
			if !ref.IsAbs() {
				nu.Scheme, nu.Host = u.Scheme, u.Host
			}
			*method, *u, changed = strings.ToUpper(f[0]), *nu, true
		case TargetRequestParamName, TargetRequestParamValue:
			names := r.Target == TargetRequestParamName
			if q, ok := r.rewriteParams(u.RawQuery, names); ok {
				u.RawQuery, changed = q, true
			}
			if isFormBody(*header) && IsText(*body) {
				if b, ok := r.rewriteParams(string(*body), names); ok {
					*body, changed = []byte(b), true
				}
			}
		}
	}
	return changed
}

// applyResponseRules rewrites a response. body may be nil for streamed
// responses, in which case only header and status rules apply.
func applyResponseRules(rules []compiledRule, inScope bool, status *int, header *http.Header, body *[]byte) bool {
	changed := false
	for i := range rules {
		r := &rules[i]
		if r.Target.IsRequest() || !(inScope || !r.InScopeOnly) {
			continue
		}
		switch r.Target {
		case TargetResponseHeader:
			if h, ok := r.rewriteHeaders(*header); ok {
				*header, changed = h, true
			}
		case TargetResponseBody:
			if body != nil && IsText(*body) {
				if nb := r.apply(string(*body)); nb != string(*body) {
					*body, changed = []byte(nb), true
				}
			}
		case TargetResponseFirstLine:
			line := fmt.Sprintf("HTTP/1.1 %d %s", *status, http.StatusText(*status))
			nl := r.apply(line)
			if nl == line {
				continue
			}
			f := strings.Fields(nl)
			if len(f) < 2 {
				continue
			}
			if code, err := strconv.Atoi(f[1]); err == nil && code >= 100 && code <= 999 {
				*status, changed = code, true
			}
		}
	}
	return changed
}
