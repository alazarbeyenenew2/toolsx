package subdomain

import (
	"context"
	"errors"
	"strings"
	"testing"

	"go.uber.org/zap"
)

func TestNormalizeDomain(t *testing.T) {
	for in, want := range map[string]string{
		"Example.COM": "example.com", "https://app.example.com/login": "app.example.com",
		"*.example.com.": "example.com", "example.com:8443": "example.com",
	} {
		if got, err := NormalizeDomain(in); err != nil || got != want {
			t.Errorf("%q: got %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "localhost", "exa mple.com", "-a.example.com"} {
		if _, err := NormalizeDomain(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q should be invalid", bad)
		}
	}
}

func TestLabelsFromAndFilterNames(t *testing.T) {
	got := labelsFrom([]string{"API", "api", "/admin/", "dev.api", "bad label", "x..y", ""})
	if strings.Join(got, ",") != "api,admin,dev.api" {
		t.Fatalf("labels: %v", got)
	}
	names := FilterNames([]string{"*.example.com", "a.example.com", "A.example.com.", "evil.com", "notexample.com", "b.a.example.com"}, "example.com")
	if strings.Join(names, ",") != "example.com,a.example.com,b.a.example.com" {
		t.Fatalf("filter: %v", names)
	}
}

type fakeDNS struct {
	hosts    map[string][]string
	wildcard []string
}

func (f fakeDNS) LookupHost(_ context.Context, h string) ([]string, error) {
	if ips, ok := f.hosts[h]; ok {
		return ips, nil
	}
	if f.wildcard != nil && strings.HasPrefix(h, "tx-") {
		return f.wildcard, nil
	}
	return nil, errors.New("nxdomain")
}

func (f fakeDNS) LookupCNAME(_ context.Context, h string) (string, error) {
	if h == "www.example.com" {
		return "cdn.provider.net.", nil
	}
	return h + ".", nil
}

func TestLookupAndWildcard(t *testing.T) {
	s := NewService(nil, nil, zap.NewNop(), nil)
	s.dns = fakeDNS{hosts: map[string][]string{"www.example.com": {"10.0.0.2", "10.0.0.1"}}, wildcard: []string{"1.2.3.4"}}
	ips, cname, ok := s.lookup(context.Background(), "www.example.com")
	if !ok || strings.Join(ips, ",") != "10.0.0.1,10.0.0.2" || cname != "cdn.provider.net" {
		t.Fatalf("got %v %q %v", ips, cname, ok)
	}
	if _, _, ok := s.lookup(context.Background(), "nope.example.com"); ok {
		t.Fatal("missing name resolved")
	}
	w := s.detectWildcard(context.Background(), "example.com")
	if !w["1.2.3.4"] || !allIn([]string{"1.2.3.4"}, w) || allIn([]string{"1.2.3.4", "5.6.7.8"}, w) {
		t.Fatalf("wildcard: %v", w)
	}
}

func TestOptionsValidation(t *testing.T) {
	f := false
	o := Options{Wordlist: "none", CT: &f}
	if err := o.normalize(); !errors.Is(err, ErrInvalid) {
		t.Fatal("no source should be rejected")
	}
	o = Options{}
	if err := o.normalize(); err != nil || o.Wordlist != "builtin" || !*o.CT || o.Concurrency != 50 {
		t.Fatalf("defaults: %+v %v", o, err)
	}
}

func TestReverseKeySortsHierarchically(t *testing.T) {
	if !(reverseKey("example.com") < reverseKey("a.example.com") && reverseKey("a.example.com") < reverseKey("b.a.example.com") ||
		reverseKey("b.a.example.com") > reverseKey("a.example.com")) {
		t.Fatal("unexpected order")
	}
}
