package normalize

import (
	"net/url"
	"testing"
)

func TestResolveAndNormalize(t *testing.T) {
	base, _ := url.Parse("https://Example.com:443/dir/page.html?x=1")
	cases := []struct{ ref, want string }{
		{"other.html", "https://example.com/dir/other.html"},
		{"../up", "https://example.com/up"},
		{"/a/./b/../c", "https://example.com/a/c"},
		{"//cdn.example.com/x.js", "https://cdn.example.com/x.js"},
		{"HTTP://EXAMPLE.com:80/p#frag", "http://example.com/p"},
		{"/a//b/", "https://example.com/a/b/"},
		{"/path%7euser", "https://example.com/path~user"},
		{"/a%2fb", "https://example.com/a%2Fb"},
		{"/q?b=2&a=1", "https://example.com/q?a=1&b=2"},
		{"/q?a=hello%20world", "https://example.com/q?a=hello+world"},
		{"?only=query", "https://example.com/dir/page.html?only=query"},
		{"http://example.com:8080/x", "http://example.com:8080/x"},
		{"", ""},
	}
	for _, c := range cases {
		got, err := Resolve(base, c.ref, DefaultOptions())
		if c.want == "" {
			if err == nil {
				t.Errorf("%q: expected error", c.ref)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: unexpected error %v", c.ref, err)
			continue
		}
		if got.String != c.want {
			t.Errorf("%q: got %q want %q", c.ref, got.String, c.want)
		}
	}
}

func TestRejectsNonHTTP(t *testing.T) {
	base, _ := url.Parse("https://example.com/")
	for _, ref := range []string{"javascript:alert(1)", "mailto:a@b.c", "tel:123", "data:text/plain,hi", "#top", "ftp://x/y"} {
		if _, err := Resolve(base, ref, DefaultOptions()); err == nil {
			t.Errorf("%q: expected rejection", ref)
		}
	}
}

func TestQueryStrategies(t *testing.T) {
	raw := "https://e.com/p?z=1&a=2&utm_source=x&a=1"
	pres, _ := Parse(raw, Options{Strategy: QueryPreserve})
	if pres.Query != "z=1&a=2&utm_source=x&a=1" {
		t.Errorf("preserve: %q", pres.Query)
	}
	sorted, _ := Parse(raw, Options{Strategy: QuerySort, DropParams: []string{"utm_*"}})
	if sorted.Query != "a=2&a=1&z=1" {
		t.Errorf("sort+drop: %q", sorted.Query)
	}
	ign, _ := Parse(raw, Options{Strategy: QueryIgnoreValues})
	if ign.Query != "a&utm_source&z" {
		t.Errorf("ignore values: %q", ign.Query)
	}
}

func TestDuplicateDetection(t *testing.T) {
	a, _ := Parse("https://EXAMPLE.com/a/../b?y=2&x=1#top", DefaultOptions())
	b, _ := Parse("https://example.com:443/b?x=1&y=2", DefaultOptions())
	if a.String != b.String {
		t.Fatalf("expected duplicates: %q vs %q", a.String, b.String)
	}
	c, _ := Parse("https://example.com/b/?x=1&y=2", DefaultOptions())
	if c.String == b.String {
		t.Fatalf("trailing slash must stay distinct")
	}
}
