package server

import (
	"testing"

	"wsw/internal/apk"
)

func TestStripPort(t *testing.T) {
	cases := map[string]string{
		"API.Example.com":  "api.example.com",
		"example.com:8443": "example.com",
		"host":             "host",
		" Host:443 ":       "host",
	}
	for in, want := range cases {
		if got := stripPort(in); got != want {
			t.Errorf("stripPort(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestApkDeclaredHosts(t *testing.T) {
	res := &apk.Result{
		Endpoints: []apk.Endpoint{
			{URL: "https://api.example.com:443/v1", Host: "api.example.com:443", Scheme: "https"},
			{URL: "http://cdn.example.org/x", Host: "cdn.example.org", Scheme: "http"},
		},
		Components: []apk.Component{
			{Type: "activity", Name: "A", DeepLinks: []string{"https://deep.example.net/open?x=1"}},
		},
	}
	hosts := apkDeclaredHosts(res)
	for _, want := range []string{"api.example.com", "cdn.example.org", "deep.example.net"} {
		if !hosts[want] {
			t.Errorf("expected host %q in %v", want, hosts)
		}
	}
	if hosts["api.example.com:443"] {
		t.Errorf("ports should be stripped")
	}
}
