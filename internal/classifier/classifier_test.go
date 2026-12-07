package classifier

import "testing"

func TestURLPatternExamples(t *testing.T) {
	cases := map[string]Class{
		"/api/v1/users":     API,
		"/graphql":          API,
		"/dashboard":        Webpage,
		"/assets/app.js":    JavaScript,
		"/assets/style.css": CSS,
		"/images/logo.png":  Image,
		"/files/report.pdf": Document,
	}
	for p, want := range cases {
		got := Classify(Signals{Path: p})
		if got.Class != want {
			t.Errorf("%s: got %s want %s", p, got.Class, want)
		}
	}
}

func TestContentTypeOverridesURL(t *testing.T) {
	// URL looks like a page but the server returns JSON.
	r := Classify(Signals{Path: "/account/settings", ContentType: "application/json; charset=utf-8", Body: []byte(`{"a":1}`)})
	if r.Class != API {
		t.Fatalf("got %s", r.Class)
	}
	// URL looks like an API but returns HTML (e.g. SPA fallback).
	r = Classify(Signals{Path: "/api/docs", ContentType: "text/html", Body: []byte("<!DOCTYPE html><html>")})
	if r.Class != Webpage {
		t.Fatalf("got %s", r.Class)
	}
}

func TestConfidenceGrowsWithAgreeingSignals(t *testing.T) {
	weak := Classify(Signals{Path: "/api/users"})
	strong := Classify(Signals{Path: "/api/users", ContentType: "application/json", Body: []byte("[]"), Source: "javascript:fetch"})
	if weak.Class != API || strong.Class != API {
		t.Fatalf("expected api, got %s/%s", weak.Class, strong.Class)
	}
	if !(strong.Confidence > weak.Confidence) {
		t.Fatalf("confidence did not increase: weak=%v strong=%v", weak.Confidence, strong.Confidence)
	}
	if strong.Confidence <= 0 || strong.Confidence >= 1 {
		t.Fatalf("confidence out of range: %v", strong.Confidence)
	}
}

func TestConflictingSignalsLowerConfidence(t *testing.T) {
	agree := Classify(Signals{Path: "/page", ContentType: "text/html"})
	conflict := Classify(Signals{Path: "/api/v1/page", ContentType: "text/html"})
	if conflict.Confidence >= agree.Confidence {
		t.Fatalf("conflict %v should be < agree %v", conflict.Confidence, agree.Confidence)
	}
}

func TestSourceSignals(t *testing.T) {
	if r := Classify(Signals{Path: "/x", Source: "openapi"}); r.Class != API {
		t.Errorf("openapi: %s", r.Class)
	}
	if r := Classify(Signals{}); r.Class != Unknown || r.Confidence != 0 {
		t.Errorf("empty: %+v", r)
	}
}
