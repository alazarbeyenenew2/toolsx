package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func mustRules(t *testing.T, rules ...MatchRule) []compiledRule {
	t.Helper()
	for i := range rules {
		rules[i].Enabled = true
	}
	n, err := NormalizeRules(rules)
	if err != nil {
		t.Fatal(err)
	}
	return compileRules(n)
}

func TestNormalizeRules(t *testing.T) {
	if _, err := NormalizeRules([]MatchRule{{Target: "nope", Match: "x"}}); err == nil {
		t.Fatal("unknown target accepted")
	}
	if _, err := NormalizeRules([]MatchRule{{Target: TargetRequestBody}}); err == nil {
		t.Fatal("empty body match accepted")
	}
	if _, err := NormalizeRules([]MatchRule{{Target: TargetRequestBody, Match: "(", Regex: true}}); err == nil {
		t.Fatal("bad regex accepted")
	}
	r, err := NormalizeRules([]MatchRule{{Target: TargetRequestHeader, Replace: "X-A: 1"}})
	if err != nil || r[0].ID == "" {
		t.Fatalf("header add rule: %v %+v", err, r)
	}
	if got := compileRules([]MatchRule{{Target: TargetRequestBody, Match: "a"}}); len(got) != 0 {
		t.Fatal("disabled rule compiled")
	}
}

func TestRequestRules(t *testing.T) {
	rules := mustRules(t,
		MatchRule{Target: TargetRequestHeader, Match: `^User-Agent: .*$`, Replace: "User-Agent: wsw", Regex: true},
		MatchRule{Target: TargetRequestHeader, Replace: "X-Added: yes"},
		MatchRule{Target: TargetRequestHeader, Match: `^Cookie: .*$`, Regex: true},
		MatchRule{Target: TargetRequestBody, Match: "ROLE=user", Replace: "ROLE=admin", IgnoreCase: true},
		MatchRule{Target: TargetRequestFirstLine, Match: `^GET /v1/`, Replace: "POST /v2/", Regex: true},
		MatchRule{Target: TargetRequestParamValue, Match: "false", Replace: "true"},
		MatchRule{Target: TargetRequestParamName, Match: "uid", Replace: "user_id"},
		MatchRule{Target: TargetRequestBody, Match: "never", Replace: "x", InScopeOnly: true},
	)
	method := "GET"
	u, _ := url.Parse("https://t.example/v1/items?debug=false&uid=7")
	h := http.Header{"User-Agent": {"curl/8"}, "Cookie": {"a=b"}, "Content-Type": {"application/x-www-form-urlencoded"}}
	body := []byte("role=user&never=1&uid=3")
	if !applyRequestRules(rules, false, &method, u, &h, &body) {
		t.Fatal("nothing changed")
	}
	if method != "POST" || u.Path != "/v2/items" || u.Host != "t.example" || u.Scheme != "https" {
		t.Fatalf("first line: %s %s", method, u)
	}
	if u.RawQuery != "debug=true&user_id=7" {
		t.Fatalf("query: %s", u.RawQuery)
	}
	if h.Get("User-Agent") != "wsw" || h.Get("X-Added") != "yes" || h.Get("Cookie") != "" {
		t.Fatalf("headers: %v", h)
	}
	if string(body) != "ROLE=admin&never=1&user_id=3" {
		t.Fatalf("body: %s", body)
	}
}

func TestResponseRules(t *testing.T) {
	rules := mustRules(t,
		MatchRule{Target: TargetResponseFirstLine, Match: "403 Forbidden", Replace: "200 OK"},
		MatchRule{Target: TargetResponseHeader, Match: `^Content-Security-Policy: .*$`, Regex: true},
		MatchRule{Target: TargetResponseBody, Match: `"admin":(false)`, Replace: `"admin":true`, Regex: true},
		MatchRule{Target: TargetResponseBody, Match: "$1", Replace: "literal"},
	)
	status := 403
	h := http.Header{"Content-Security-Policy": {"default-src 'self'"}, "X-Keep": {"1"}}
	body := []byte(`{"admin":false,"p":"$1"}`)
	if !applyResponseRules(rules, true, &status, &h, &body) {
		t.Fatal("nothing changed")
	}
	if status != 200 || h.Get("Content-Security-Policy") != "" || h.Get("X-Keep") != "1" {
		t.Fatalf("status/headers: %d %v", status, h)
	}
	if string(body) != `{"admin":true,"p":"literal"}` {
		t.Fatalf("body: %s", body)
	}
}

type staticRules []MatchRule

func (s staticRules) LoadRules(context.Context, uuid.UUID) ([]MatchRule, error) { return s, nil }

func TestProxyAppliesMatchReplace(t *testing.T) {
	var gotUA, gotBody string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.Header().Set("X-Frame-Options", "DENY")
		fmt.Fprint(w, "hello secret world")
	}))
	defer up.Close()

	f := newFixture(t, []string{hostOf(up.URL)}, true, nil)
	pid := f.p.Status().Settings.ProjectID
	f.p.SetRules(pid, []MatchRule{
		{Enabled: true, Target: TargetRequestHeader, Match: "^User-Agent: .*$", Replace: "User-Agent: rewritten", Regex: true},
		{Enabled: true, Target: TargetRequestBody, Match: "foo", Replace: "barbaz"},
		{Enabled: true, Target: TargetResponseHeader, Match: "^X-Frame-Options: .*$", Regex: true},
		{Enabled: true, Target: TargetResponseBody, Match: "secret", Replace: "public"},
	})
	// Rules for another project are ignored.
	f.p.SetRules(uuid.New(), nil)

	resp, err := f.client.Post(up.URL+"/x", "text/plain", strings.NewReader("foo"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if gotUA != "rewritten" || gotBody != "barbaz" {
		t.Fatalf("upstream saw UA=%q body=%q", gotUA, gotBody)
	}
	if string(b) != "hello public world" || resp.Header.Get("X-Frame-Options") != "" || resp.ContentLength != int64(len(b)) {
		t.Fatalf("client got %q %v", b, resp.Header)
	}
	waitFor(t, func() bool { return len(f.rec.history()) == 1 })
	if ex := f.rec.history()[0]; !ex.Modified {
		t.Fatal("exchange not marked modified")
	}
}

func TestProxyLoadsRulesOnStart(t *testing.T) {
	p := New(Options{Rules: staticRules{{Enabled: true, Target: TargetResponseBody, Match: "a", Replace: "b"}},
		Scope: func(context.Context, uuid.UUID) (*HostMatcher, error) { return NewHostMatcher(nil), nil }})
	s := DefaultSettings()
	s.ProjectID = uuid.New()
	if err := p.Start(context.Background(), "127.0.0.1:0", s); err != nil {
		t.Fatal(err)
	}
	defer p.Stop(context.Background()) //nolint:errcheck
	if len(p.liveRules()) != 1 {
		t.Fatal("rules not loaded on start")
	}
}
