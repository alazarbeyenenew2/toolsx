package report

import "testing"

func TestCVSSScore(t *testing.T) {
	// Reference scores from the FIRST CVSS v3.1 calculator.
	cases := map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:L/A:N": 7.6,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N": 8.6,
		"CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N": 1.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0,
		"CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N": 7.1,
		"CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:C/C:H/I:H/A:H": 6.8,
		"CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L": 5.5,
		// Temporal metrics are ignored.
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P": 9.8,
	}
	for v, want := range cases {
		got, err := CVSSScore(v)
		if err != nil || got != want {
			t.Errorf("%s: got %v (%v) want %v", v, got, err, want)
		}
	}
	for _, bad := range []string{"", "AV:N/AC:L", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:X/C:H/I:H/A:H", "CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H", "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:2.0/AV:N"} {
		if _, err := CVSSScore(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for s, want := range map[float64]string{9.8: "critical", 9.0: "critical", 7.0: "high", 6.9: "medium", 4.0: "medium", 0.1: "low", 0: "info"} {
		if got := SeverityForScore(s); got != want {
			t.Errorf("%v: %s want %s", s, got, want)
		}
	}
}

func TestCatalogVectorsAreValid(t *testing.T) {
	ids := map[string]bool{}
	for _, v := range Catalog {
		if ids[v.ID] {
			t.Errorf("duplicate id %s", v.ID)
		}
		ids[v.ID] = true
		if v.CVSSVector == "" {
			continue
		}
		s, err := CVSSScore(v.CVSSVector)
		if err != nil {
			t.Errorf("%s: %v", v.ID, err)
			continue
		}
		if SeverityForScore(s) != v.Severity {
			t.Errorf("%s: vector scores %v (%s) but default severity is %s", v.ID, s, SeverityForScore(s), v.Severity)
		}
	}
}
