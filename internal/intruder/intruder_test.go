package intruder

import (
	"context"
	"math/big"
	"testing"
)

func TestParseTemplate(t *testing.T) {
	tpl, err := ParseTemplate("GET /?a=§1§&b=§2§ HTTP/1.1")
	if err != nil {
		t.Fatal(err)
	}
	if tpl.Positions() != 2 {
		t.Fatalf("positions = %d, want 2", tpl.Positions())
	}
	if got := tpl.Render([]string{"x", "y"}); got != "GET /?a=x&b=y HTTP/1.1" {
		t.Fatalf("render = %q", got)
	}
	// Fewer payloads than positions → remaining keep defaults.
	if got := tpl.Render([]string{"x"}); got != "GET /?a=x&b=2 HTTP/1.1" {
		t.Fatalf("render partial = %q", got)
	}
	if _, err := ParseTemplate("a §b c"); err == nil {
		t.Fatal("expected unbalanced-marker error")
	}
}

func TestNumbers(t *testing.T) {
	s, err := NewNumbers(big.NewInt(1), big.NewInt(10), big.NewInt(2), false, 3)
	if err != nil {
		t.Fatal(err)
	}
	if s.Len() != 5 { // 1,3,5,7,9
		t.Fatalf("len = %d, want 5", s.Len())
	}
	if s.At(0) != "001" || s.At(4) != "009" {
		t.Fatalf("got %q..%q", s.At(0), s.At(4))
	}
	// Descending.
	d, err := NewNumbers(big.NewInt(10), big.NewInt(8), big.NewInt(-1), false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if d.Len() != 3 || d.At(0) != "10" || d.At(2) != "8" {
		t.Fatalf("descending wrong: %d %q %q", d.Len(), d.At(0), d.At(2))
	}
	if _, err := NewNumbers(big.NewInt(1), big.NewInt(10), big.NewInt(0), false, 0); err == nil {
		t.Fatal("zero step should error")
	}
}

func TestCharset(t *testing.T) {
	s, err := NewCharset("ab", 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	// a,b,aa,ab,ba,bb
	if s.Len() != 6 {
		t.Fatalf("len = %d, want 6", s.Len())
	}
	got := []string{s.At(0), s.At(1), s.At(2), s.At(3), s.At(4), s.At(5)}
	want := []string{"a", "b", "aa", "ab", "ba", "bb"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("At(%d) = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestRules(t *testing.T) {
	cases := []struct {
		rule Rule
		in   string
		want string
	}{
		{Rule{Kind: RulePrefix, Value: "x"}, "a", "xa"},
		{Rule{Kind: RuleSuffix, Value: "z"}, "a", "az"},
		{Rule{Kind: RuleCase, Value: "upper"}, "aB", "AB"},
		{Rule{Kind: RuleEncode, Value: "base64"}, "ab", "YWI="},
		{Rule{Kind: RuleEncode, Value: "url"}, "a b", "a+b"},
		{Rule{Kind: RuleEncode, Value: "hex"}, "A", "41"},
		{Rule{Kind: RuleHash, Value: "md5"}, "", "d41d8cd98f00b204e9800998ecf8427e"},
		{Rule{Kind: RuleReplace, Pattern: "a+", With: "X"}, "aaab", "Xb"},
		{Rule{Kind: RuleURLEncodeCh, With: "<>"}, "a<b>", "a%3Cb%3E"},
		{Rule{Kind: RuleDecode, Value: "base64"}, "YWI=", "ab"},
	}
	for _, c := range cases {
		set, err := NewProcessed(NewList([]string{c.in}), []Rule{c.rule})
		if err != nil {
			t.Fatalf("%v: %v", c.rule, err)
		}
		if got := set.At(0); got != c.want {
			t.Errorf("%s(%q) = %q, want %q", c.rule.Kind, c.in, got, c.want)
		}
	}
}

func TestGeneratorSniper(t *testing.T) {
	g, err := NewGenerator(Sniper, 2, []PayloadSource{NewList([]string{"p", "q"})})
	if err != nil {
		t.Fatal(err)
	}
	if g.Total() != 4 { // 2 positions × 2 payloads
		t.Fatalf("total = %d, want 4", g.Total())
	}
	tpl, _ := ParseTemplate("§A§-§B§")
	// Index 0: position 0 = p, position 1 = default B.
	if _, r := g.RenderPayloads(tpl, 0); r != "p-B" {
		t.Fatalf("sniper[0] = %q, want p-B", r)
	}
	if _, r := g.RenderPayloads(tpl, 3); r != "A-q" {
		t.Fatalf("sniper[3] = %q, want A-q", r)
	}
}

func TestGeneratorClusterBomb(t *testing.T) {
	g, err := NewGenerator(ClusterBomb, 2, []PayloadSource{
		NewList([]string{"1", "2", "3"}),
		NewList([]string{"a", "b"}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if g.Total() != 6 {
		t.Fatalf("total = %d, want 6", g.Total())
	}
	tpl, _ := ParseTemplate("§x§§y§")
	seen := map[string]bool{}
	for i := int64(0); i < g.Total(); i++ {
		_, r := g.RenderPayloads(tpl, i)
		seen[r] = true
	}
	for _, w := range []string{"1a", "1b", "2a", "2b", "3a", "3b"} {
		if !seen[w] {
			t.Fatalf("cluster bomb missing %q (got %v)", w, seen)
		}
	}
}

func TestGeneratorPitchfork(t *testing.T) {
	g, err := NewGenerator(Pitchfork, 2, []PayloadSource{
		NewList([]string{"1", "2", "3"}),
		NewList([]string{"a", "b"}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if g.Total() != 2 { // shortest set
		t.Fatalf("total = %d, want 2", g.Total())
	}
	tpl, _ := ParseTemplate("§x§§y§")
	_, r0 := g.RenderPayloads(tpl, 0)
	_, r1 := g.RenderPayloads(tpl, 1)
	if r0 != "1a" || r1 != "2b" {
		t.Fatalf("pitchfork = %q,%q want 1a,2b", r0, r1)
	}
}

func TestAnalyzer(t *testing.T) {
	a, err := NewAnalyzer(
		[]MatchRule{{Name: "err", Value: "error", Target: GrepBody}},
		[]ExtractRule{{Name: "id", Regex: `id=(\d+)`}},
	)
	if err != nil {
		t.Fatal(err)
	}
	res := a.Analyze("Content-Type: text/html", []byte("an ERROR id=42 here\nsecond line"))
	if !res.Matches[0] {
		t.Error("expected case-insensitive match on 'error'")
	}
	if res.Extracts[0] != "42" {
		t.Errorf("extract = %q, want 42", res.Extracts[0])
	}
	if res.Lines != 2 {
		t.Errorf("lines = %d, want 2", res.Lines)
	}
}

func TestConfigBuild(t *testing.T) {
	c := &Config{Attack: ClusterBomb, Sets: []PayloadSet{
		{Kind: KindList, Items: []string{"a", "b"}},
		{Kind: KindNumbers, From: "1", To: "3", Step: "1"},
	}}
	c.Defaults()
	g, _, err := c.Build(context.Background(), 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if g.Total() != 6 {
		t.Fatalf("total = %d, want 6", g.Total())
	}
}
