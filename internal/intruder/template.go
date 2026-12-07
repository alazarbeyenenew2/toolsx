// Package intruder runs automated request-fuzzing attacks: a raw request
// with marked payload positions, payload sets, and a concurrent engine
// that sends every combination and records the responses.
package intruder

import (
	"fmt"
	"strings"
)

// Marker delimits a payload position in the raw template, Burp-style.
const Marker = "§"

// Template is a raw request split into literal segments and the payload
// positions between them. For P positions there are P+1 literal segments,
// so the rendered request is literals[0] + payload[0] + literals[1] + …
type Template struct {
	literals []string
	// defaults are the original texts that sat between the markers; used
	// by Sniper to leave the untouched positions as they were.
	defaults []string
}

// ParseTemplate splits raw on balanced §…§ pairs. The text inside each
// pair is the position's default value.
func ParseTemplate(raw string) (*Template, error) {
	parts := strings.Split(raw, Marker)
	// Even number of markers → odd number of parts.
	if len(parts)%2 == 0 {
		return nil, fmt.Errorf("unbalanced %s markers: found %d, expected an even number", Marker, len(parts)-1)
	}
	t := &Template{literals: []string{parts[0]}}
	for i := 1; i < len(parts); i += 2 {
		t.defaults = append(t.defaults, parts[i])
		t.literals = append(t.literals, parts[i+1])
	}
	return t, nil
}

// Positions is the number of payload positions.
func (t *Template) Positions() int { return len(t.defaults) }

// Defaults returns the original value of each position.
func (t *Template) Defaults() []string { return append([]string(nil), t.defaults...) }

// Render inserts payloads (one per position) between the literals. If fewer
// payloads than positions are given, the remaining positions keep their
// default value (Sniper relies on this).
func (t *Template) Render(payloads []string) string {
	var b strings.Builder
	for i, lit := range t.literals {
		b.WriteString(lit)
		if i < len(t.defaults) {
			switch {
			case i < len(payloads):
				b.WriteString(payloads[i])
			default:
				b.WriteString(t.defaults[i])
			}
		}
	}
	return b.String()
}

// StripMarkers removes the markers, leaving the defaults in place — the
// request as it would be sent with no payloads.
func StripMarkers(raw string) string {
	return strings.ReplaceAll(raw, Marker, "")
}
