package jwt

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"testing"
)

func makeHS256(signingInput, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func TestParseAndCrack(t *testing.T) {
	// header {"alg":"HS256","typ":"JWT"} . payload {"sub":"1"}
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	pl := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"1"}`))
	token := makeHS256(hdr+"."+pl, "s3cr3t")

	tok, err := Parse("Bearer " + token)
	if err != nil {
		t.Fatal(err)
	}
	if tok.Alg != "HS256" {
		t.Fatalf("alg = %q", tok.Alg)
	}
	if !tok.Verify("s3cr3t") || tok.Verify("wrong") {
		t.Fatal("verify logic wrong")
	}

	res, err := Crack(tok, []string{"nope", "also-nope", "s3cr3t"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Cracked || res.Secret != "s3cr3t" {
		t.Fatalf("crack = %+v, want cracked s3cr3t", res)
	}

	// A secret only in the embedded list is found without any wordlist.
	token2 := makeHS256(hdr+"."+pl, "changeme")
	tok2, _ := Parse(token2)
	if res, _ := Crack(tok2, BuiltinSecrets); !res.Cracked || res.Secret != "changeme" {
		t.Fatalf("builtin crack = %+v", res)
	}

	// Uncrackable alg is reported.
	if _, err := Crack(Token{Alg: "RS256"}, nil); err != ErrUnsupported {
		t.Fatalf("RS256 crack err = %v, want ErrUnsupported", err)
	}
}

func TestParseMalformed(t *testing.T) {
	for _, s := range []string{"", "a.b", "not a jwt", "a.b.c.d"} {
		if _, err := Parse(s); err == nil {
			t.Errorf("Parse(%q) = nil err, want error", s)
		}
	}
}

func TestBuiltinSecretsLoaded(t *testing.T) {
	if len(BuiltinSecrets) < 50 {
		t.Fatalf("only %d builtin secrets loaded", len(BuiltinSecrets))
	}
}

func TestParseSecretsVerbatim(t *testing.T) {
	// Secrets that the content-discovery wordlist parser would mangle or drop
	// (leading slash, "//", path traversal, trailing CR) must survive intact so
	// an uploaded JWT-secret wordlist matches the key byte-for-byte.
	raw := "# common jwt secrets\n/leading-slash\r\nhas//double\n../traversal\n\nsecret with space\ndup\ndup\n"
	got := ParseSecrets(raw)
	want := []string{"/leading-slash", "has//double", "../traversal", "secret with space", "dup"}
	if len(got) != len(want) {
		t.Fatalf("ParseSecrets = %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("entry %d = %q, want %q", i, got[i], want[i])
		}
	}

	// A JWT signed with a slash-leading secret is cracked from such a list.
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	pl := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"1"}`))
	tok, _ := Parse(makeHS256(hdr+"."+pl, "/leading-slash"))
	if res, _ := Crack(tok, ParseSecrets(raw)); !res.Cracked || res.Secret != "/leading-slash" {
		t.Fatalf("crack = %+v, want cracked /leading-slash", res)
	}
}
