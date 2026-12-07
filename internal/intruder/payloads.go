package intruder

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html"
	"math/big"
	"net/url"
	"regexp"
	"strings"
)

// PayloadSource is a random-access sequence of raw payload strings. Access
// by index means a huge set never has to be held in memory and an attack
// can resume from any position.
type PayloadSource interface {
	Len() int64
	At(i int64) string
}

// --- list ---

type listSource struct{ items []string }

func (s listSource) Len() int64 { return int64(len(s.items)) }
func (s listSource) At(i int64) string {
	if i < 0 || i >= int64(len(s.items)) {
		return ""
	}
	return s.items[i]
}

// NewList builds a source from explicit items.
func NewList(items []string) PayloadSource { return listSource{items: items} }

// --- null (N empty payloads) ---

type nullSource struct{ n int64 }

func (s nullSource) Len() int64      { return s.n }
func (s nullSource) At(int64) string { return "" }

// --- numbers (from/to with step; decimal or hex; optional zero padding) ---

type numberSource struct {
	from, step *big.Int
	count      int64
	hexBase    bool
	pad        int
}

func (s numberSource) Len() int64 { return s.count }
func (s numberSource) At(i int64) string {
	if i < 0 || i >= s.count {
		return ""
	}
	v := new(big.Int).Mul(s.step, big.NewInt(i))
	v.Add(v, s.from)
	var str string
	if s.hexBase {
		str = v.Text(16)
	} else {
		str = v.String()
	}
	neg := strings.HasPrefix(str, "-")
	str = strings.TrimPrefix(str, "-")
	for len(str) < s.pad {
		str = "0" + str
	}
	if neg {
		str = "-" + str
	}
	return str
}

// NewNumbers generates from, from+step, … up to and including to (when it
// lands on a step). A zero or wrong-signed step is rejected.
func NewNumbers(from, to, step *big.Int, hexBase bool, pad int) (PayloadSource, error) {
	if step.Sign() == 0 {
		return nil, fmt.Errorf("number step cannot be zero")
	}
	diff := new(big.Int).Sub(to, from)
	if diff.Sign() != 0 && diff.Sign() != step.Sign() {
		return nil, fmt.Errorf("number step points the wrong way for from=%s to=%s", from, to)
	}
	// count = floor(|to-from| / |step|) + 1
	absDiff := new(big.Int).Abs(diff)
	absStep := new(big.Int).Abs(step)
	q := new(big.Int).Div(absDiff, absStep)
	count := q.Int64() + 1
	if count > maxPayloadsPerSet {
		return nil, fmt.Errorf("number range yields %d payloads, over the %d limit", count, maxPayloadsPerSet)
	}
	return numberSource{from: new(big.Int).Set(from), step: new(big.Int).Set(step), count: count, hexBase: hexBase, pad: pad}, nil
}

// --- charset brute force (all strings over a charset, length min..max) ---

type charsetSource struct {
	chars    []rune
	min, max int
	// offsets[n] = number of strings of length < n (cumulative), so a flat
	// index can be mapped to a (length, combination) pair.
	offsets []int64
	total   int64
}

func (s charsetSource) Len() int64 { return s.total }
func (s charsetSource) At(i int64) string {
	if i < 0 || i >= s.total {
		return ""
	}
	// Find the length band.
	n := s.min
	for n < s.max && i >= s.offsets[n+1-s.min] {
		n++
	}
	i -= s.offsets[n-s.min]
	base := int64(len(s.chars))
	out := make([]rune, n)
	// Least-significant char first; order is stable and complete.
	for p := n - 1; p >= 0; p-- {
		out[p] = s.chars[i%base]
		i /= base
	}
	return string(out)
}

// NewCharset enumerates every string of length min..max over chars.
func NewCharset(chars string, min, max int) (PayloadSource, error) {
	rs := []rune(chars)
	if len(rs) == 0 {
		return nil, fmt.Errorf("charset is empty")
	}
	if min < 1 || max < min {
		return nil, fmt.Errorf("charset length range %d..%d is invalid", min, max)
	}
	base := int64(len(rs))
	offsets := make([]int64, 0, max-min+2)
	var total int64
	pow := int64(1)
	for n := 0; n < min; n++ {
		pow *= base
		if pow > maxPayloadsPerSet {
			return nil, fmt.Errorf("charset is too large")
		}
	}
	for n := min; n <= max; n++ {
		offsets = append(offsets, total)
		total += pow
		if total > maxPayloadsPerSet {
			return nil, fmt.Errorf("charset yields over %d payloads; narrow the length or characters", maxPayloadsPerSet)
		}
		pow *= base
	}
	offsets = append(offsets, total)
	return charsetSource{chars: rs, min: min, max: max, offsets: offsets, total: total}, nil
}

// --- processing rules ---

// RuleKind names a payload-processing step.
type RuleKind string

const (
	RulePrefix      RuleKind = "prefix"
	RuleSuffix      RuleKind = "suffix"
	RuleReplace     RuleKind = "replace" // regex replace
	RuleCase        RuleKind = "case"    // value: upper|lower
	RuleEncode      RuleKind = "encode"  // value: url|url_all|base64|html|hex
	RuleDecode      RuleKind = "decode"  // value: url|base64
	RuleHash        RuleKind = "hash"    // value: md5|sha1|sha256
	RuleURLEncodeCh RuleKind = "url_encode_chars"
)

// Rule is one processing step. Fields used depend on Kind.
type Rule struct {
	Kind    RuleKind `json:"kind"`
	Value   string   `json:"value,omitempty"`   // mode (case/encode/decode/hash) or the literal for prefix/suffix
	Pattern string   `json:"pattern,omitempty"` // regex for replace
	With    string   `json:"with,omitempty"`    // replacement for replace; chars for url_encode_chars

	re *regexp.Regexp // compiled on first use
}

// apply runs one rule on s. Decoding failures leave the value unchanged.
func (r *Rule) apply(s string) string {
	switch r.Kind {
	case RulePrefix:
		return r.Value + s
	case RuleSuffix:
		return s + r.Value
	case RuleReplace:
		re := r.re
		if re == nil {
			// Not precompiled (shouldn't happen via NewProcessed); compile
			// locally without caching to stay goroutine-safe.
			var err error
			if re, err = regexp.Compile(r.Pattern); err != nil {
				return s
			}
		}
		return re.ReplaceAllString(s, r.With)
	case RuleCase:
		if r.Value == "upper" {
			return strings.ToUpper(s)
		}
		return strings.ToLower(s)
	case RuleEncode:
		switch r.Value {
		case "url":
			return url.QueryEscape(s)
		case "url_all":
			return encodeAllURL(s)
		case "base64":
			return base64.StdEncoding.EncodeToString([]byte(s))
		case "html":
			return html.EscapeString(s)
		case "hex":
			return hex.EncodeToString([]byte(s))
		}
	case RuleDecode:
		switch r.Value {
		case "url":
			if v, err := url.QueryUnescape(s); err == nil {
				return v
			}
		case "base64":
			if v, err := base64.StdEncoding.DecodeString(s); err == nil {
				return string(v)
			}
		}
	case RuleHash:
		switch r.Value {
		case "md5":
			sum := md5.Sum([]byte(s))
			return hex.EncodeToString(sum[:])
		case "sha1":
			sum := sha1.Sum([]byte(s))
			return hex.EncodeToString(sum[:])
		case "sha256":
			sum := sha256.Sum256([]byte(s))
			return hex.EncodeToString(sum[:])
		}
	case RuleURLEncodeCh:
		if r.With == "" {
			return s
		}
		set := make(map[rune]bool, len(r.With))
		for _, c := range r.With {
			set[c] = true
		}
		var b strings.Builder
		for _, c := range s {
			if set[c] {
				for _, by := range []byte(string(c)) {
					fmt.Fprintf(&b, "%%%02X", by)
				}
			} else {
				b.WriteRune(c)
			}
		}
		return b.String()
	}
	return s
}

// encodeAllURL percent-encodes every byte.
func encodeAllURL(s string) string {
	var b strings.Builder
	for _, by := range []byte(s) {
		fmt.Fprintf(&b, "%%%02X", by)
	}
	return b.String()
}

// process runs the whole chain in order.
func process(rules []Rule, s string) string {
	for i := range rules {
		s = rules[i].apply(s)
	}
	return s
}

// ProcessedSet is a payload source with its processing rules applied
// lazily on access.
type ProcessedSet struct {
	src   PayloadSource
	rules []Rule
}

func (p ProcessedSet) Len() int64 { return p.src.Len() }
func (p ProcessedSet) At(i int64) string {
	// Rules are precompiled and only read here, so concurrent access is safe.
	return process(p.rules, p.src.At(i))
}

// NewProcessed wraps a source with rules. Rules are validated here so bad
// regexes fail at build time.
func NewProcessed(src PayloadSource, rules []Rule) (ProcessedSet, error) {
	out := make([]Rule, len(rules))
	copy(out, rules)
	for i := range out {
		if out[i].Kind == RuleReplace {
			re, err := regexp.Compile(out[i].Pattern)
			if err != nil {
				return ProcessedSet{}, fmt.Errorf("rule %d: invalid regex: %w", i+1, err)
			}
			out[i].re = re // precompiled; apply only reads it
		}
	}
	return ProcessedSet{src: src, rules: out}, nil
}
