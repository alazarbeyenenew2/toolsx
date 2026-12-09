// Package jwt provides minimal JWT parsing and an HMAC secret brute-forcer used
// by the JWT weakness tester. It intentionally does not import a full JWT
// library: it only needs to split a token and check candidate HMAC secrets.
package jwt

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"hash"
	"strings"
)

//go:embed secrets.txt
var builtinSecretsRaw string

// BuiltinSecrets is the embedded list of common/default JWT HMAC secrets.
var BuiltinSecrets = parseList(builtinSecretsRaw)

// MaxSecretCandidates caps how many secrets are read from an uploaded list.
const MaxSecretCandidates = 2_000_000

// ParseSecrets reads candidate HMAC secrets from raw wordlist text: one entry
// per line, blank lines and #-comments skipped, trailing CR trimmed, duplicates
// dropped. Unlike content-discovery wordlists, secrets are taken verbatim (no
// path normalisation, no character filtering), so a secret may contain slashes,
// dots, spaces or any other bytes and still be matched exactly.
func ParseSecrets(raw string) []string {
	out := parseList(raw)
	if len(out) > MaxSecretCandidates {
		out = out[:MaxSecretCandidates]
	}
	return out
}

func parseList(s string) []string {
	var out []string
	seen := map[string]bool{}
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") || seen[line] {
			continue
		}
		seen[line] = true
		out = append(out, line)
	}
	return out
}

var (
	ErrMalformed   = errors.New("not a well-formed JWS (expected three dot-separated parts)")
	ErrUnsupported = errors.New("only HS256/HS384/HS512 secrets can be brute-forced")
)

// Token is a parsed JWS.
type Token struct {
	Alg          string
	SigningInput string // header.payload (the HMAC message)
	Signature    []byte
}

// Parse splits a compact JWS and reads its alg header.
func Parse(token string) (Token, error) {
	token = strings.TrimSpace(token)
	token = strings.TrimPrefix(token, "Bearer ")
	token = strings.TrimSpace(token)
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Token{}, ErrMalformed
	}
	hdrJSON, err := b64urlDecode(parts[0])
	if err != nil {
		return Token{}, ErrMalformed
	}
	var hdr struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(hdrJSON, &hdr); err != nil {
		return Token{}, ErrMalformed
	}
	sig, err := b64urlDecode(parts[2])
	if err != nil {
		return Token{}, ErrMalformed
	}
	return Token{Alg: hdr.Alg, SigningInput: parts[0] + "." + parts[1], Signature: sig}, nil
}

func hasherFor(alg string) func() hash.Hash {
	switch strings.ToUpper(alg) {
	case "HS256":
		return sha256.New
	case "HS384":
		return sha512.New384
	case "HS512":
		return sha512.New
	default:
		return nil
	}
}

// Verify reports whether secret produces the token's signature.
func (t Token) Verify(secret string) bool {
	h := hasherFor(t.Alg)
	if h == nil {
		return false
	}
	mac := hmac.New(h, []byte(secret))
	mac.Write([]byte(t.SigningInput))
	return subtle.ConstantTimeCompare(mac.Sum(nil), t.Signature) == 1
}

// CrackResult reports the outcome of a brute-force run.
type CrackResult struct {
	Cracked bool   `json:"cracked"`
	Secret  string `json:"secret,omitempty"`
	Alg     string `json:"alg"`
	Tried   int    `json:"tried"`
}

// Crack tries each candidate as the HMAC secret and returns the first match.
// Candidates are de-duplicated; the empty secret is always tried.
func Crack(token Token, candidates []string) (CrackResult, error) {
	h := hasherFor(token.Alg)
	if h == nil {
		return CrackResult{Alg: token.Alg}, ErrUnsupported
	}
	res := CrackResult{Alg: token.Alg}
	seen := make(map[string]bool, len(candidates)+1)
	try := func(secret string) bool {
		if seen[secret] {
			return false
		}
		seen[secret] = true
		res.Tried++
		mac := hmac.New(h, []byte(secret))
		mac.Write([]byte(token.SigningInput))
		if subtle.ConstantTimeCompare(mac.Sum(nil), token.Signature) == 1 {
			res.Cracked = true
			res.Secret = secret
			return true
		}
		return false
	}
	if try("") {
		return res, nil
	}
	for _, c := range candidates {
		if try(c) {
			return res, nil
		}
	}
	return res, nil
}

func b64urlDecode(s string) ([]byte, error) {
	s = strings.TrimRight(s, "=")
	return base64.RawURLEncoding.DecodeString(s)
}
