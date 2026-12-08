package apk

import (
	"sort"
	"strings"
	"unicode"
)

// String exploration: a deduplicated, filtered, capped view of the human-
// readable strings embedded in the DEX and resources, for free-text search in
// the UI. Type descriptors, method signatures and control-character blobs are
// dropped; the rest is bounded so one app cannot bloat the stored row.

const (
	maxStrings     = 15000
	maxStringBytes = 2 << 20 // ~2 MB budget for the stored list
	maxStringLen   = 1000
	minStringLen   = 4
)

// collectStrings returns the notable strings (capped) and the total number of
// distinct notable strings seen, so the UI can report truncation.
func collectStrings(pool []string) (out []string, total int) {
	seen := make(map[string]struct{}, len(pool))
	var bytes int
	for _, s := range pool {
		t := strings.TrimRight(s, "\x00")
		t = strings.TrimSpace(t)
		if !interestingString(t) {
			continue
		}
		if _, ok := seen[t]; ok {
			continue
		}
		seen[t] = struct{}{}
		total++
		if len(out) >= maxStrings || bytes+len(t) > maxStringBytes {
			continue
		}
		out = append(out, t)
		bytes += len(t)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i]) < strings.ToLower(out[j]) })
	return out, total
}

// interestingString keeps strings a human would want to search: readable text,
// paths, URLs, messages, formats and keys. It drops JVM descriptors, method
// signatures, pure punctuation and anything with control bytes.
func interestingString(t string) bool {
	if len(t) < minStringLen || len(t) > maxStringLen {
		return false
	}
	letters, printable := 0, 0
	for _, r := range t {
		if r < 0x20 && r != '\t' {
			return false // control character: likely binary, not text
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			letters++
		}
		if unicode.IsPrint(r) {
			printable++
		}
	}
	if letters == 0 || printable < len(t) {
		return false
	}
	// JVM type descriptor ("Lcom/example/Foo;") or array ("[I").
	if (t[0] == 'L' && t[len(t)-1] == ';' && !strings.ContainsAny(t, " \t.")) || t[0] == '[' {
		return false
	}
	// Method signature ("(Ljava/lang/String;)V") or bare primitive shorthand.
	if t[0] == '(' && strings.Contains(t, ")") {
		return false
	}
	return true
}
