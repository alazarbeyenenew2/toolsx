// Package report implements the findings notepad and report generation.
package report

import (
	"errors"
	"fmt"
	"math"
	"strings"
)

// CVSS v3.1 base score calculation (FIRST specification, section 7).

var ErrInvalidVector = errors.New("invalid CVSS v3.1 vector")

var cvssWeights = map[string]map[string]float64{
	"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
	"AC": {"L": 0.77, "H": 0.44},
	"UI": {"N": 0.85, "R": 0.62},
	"C":  {"H": 0.56, "L": 0.22, "N": 0},
	"I":  {"H": 0.56, "L": 0.22, "N": 0},
	"A":  {"H": 0.56, "L": 0.22, "N": 0},
}

var cvssOrder = []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"}

// CVSSScore parses a v3.0/v3.1 base vector and returns its base score.
// Temporal/environmental metrics, if present, are ignored.
func CVSSScore(vector string) (float64, error) {
	v := strings.TrimSpace(vector)
	if !strings.HasPrefix(v, "CVSS:3.1/") && !strings.HasPrefix(v, "CVSS:3.0/") {
		return 0, fmt.Errorf("%w: must start with CVSS:3.1/", ErrInvalidVector)
	}
	m := map[string]string{}
	for _, part := range strings.Split(v[len("CVSS:3.1/"):], "/") {
		k, val, ok := strings.Cut(part, ":")
		if !ok {
			return 0, fmt.Errorf("%w: %q", ErrInvalidVector, part)
		}
		if _, dup := m[k]; dup {
			return 0, fmt.Errorf("%w: duplicate metric %s", ErrInvalidVector, k)
		}
		m[k] = val
	}
	for _, k := range cvssOrder {
		if _, ok := m[k]; !ok {
			return 0, fmt.Errorf("%w: missing %s", ErrInvalidVector, k)
		}
	}
	scope := m["S"]
	if scope != "U" && scope != "C" {
		return 0, fmt.Errorf("%w: S must be U or C", ErrInvalidVector)
	}
	w := func(k string) (float64, error) {
		x, ok := cvssWeights[k][m[k]]
		if !ok {
			return 0, fmt.Errorf("%w: %s:%s", ErrInvalidVector, k, m[k])
		}
		return x, nil
	}
	var pr float64
	switch m["PR"] {
	case "N":
		pr = 0.85
	case "L":
		pr = map[bool]float64{true: 0.68, false: 0.62}[scope == "C"]
	case "H":
		pr = map[bool]float64{true: 0.5, false: 0.27}[scope == "C"]
	default:
		return 0, fmt.Errorf("%w: PR:%s", ErrInvalidVector, m["PR"])
	}
	av, err := w("AV")
	if err != nil {
		return 0, err
	}
	ac, err := w("AC")
	if err != nil {
		return 0, err
	}
	ui, err := w("UI")
	if err != nil {
		return 0, err
	}
	c, err := w("C")
	if err != nil {
		return 0, err
	}
	i, err := w("I")
	if err != nil {
		return 0, err
	}
	a, err := w("A")
	if err != nil {
		return 0, err
	}

	iss := 1 - (1-c)*(1-i)*(1-a)
	var impact float64
	if scope == "U" {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	exploit := 8.22 * av * ac * pr * ui
	if impact <= 0 {
		return 0, nil
	}
	if scope == "U" {
		return roundUp(math.Min(impact+exploit, 10)), nil
	}
	return roundUp(math.Min(1.08*(impact+exploit), 10)), nil
}

// roundUp implements the specification's Roundup function, which avoids
// floating point artefacts.
func roundUp(x float64) float64 {
	n := int64(math.Round(x * 100000))
	if n%10000 == 0 {
		return float64(n) / 100000
	}
	return (math.Floor(float64(n)/10000) + 1) / 10
}

// SeverityForScore maps a CVSS score to the qualitative rating.
func SeverityForScore(s float64) string {
	switch {
	case s >= 9:
		return "critical"
	case s >= 7:
		return "high"
	case s >= 4:
		return "medium"
	case s > 0:
		return "low"
	default:
		return "info"
	}
}
