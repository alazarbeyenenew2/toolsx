package apk

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"strings"
	"time"
)

// CertInfo is the signing certificate as shown in the overview.
type CertInfo struct {
	Subject      string    `json:"subject"`
	Issuer       string    `json:"issuer"`
	SelfSigned   bool      `json:"self_signed"`
	SerialHex    string    `json:"serial_hex"`
	NotBefore    time.Time `json:"not_before"`
	NotAfter     time.Time `json:"not_after"`
	SigAlgorithm string    `json:"sig_algorithm"`
	SHA256       string    `json:"sha256"`
	Scheme       string    `json:"scheme"` // "v1 (JAR)" or "unknown"
}

// extractCerts parses the X.509 certificates embedded in a PKCS#7 signature
// block (META-INF/*.RSA|DSA|EC). It walks the DER looking for certificate
// SEQUENCEs rather than depending on a PKCS#7 library, which the stdlib lacks.
func extractCerts(der []byte) []CertInfo {
	var out []CertInfo
	seen := map[string]bool{}
	for i := 0; i+4 < len(der); i++ {
		if der[i] != 0x30 { // SEQUENCE
			continue
		}
		tlvLen, hdr := derLen(der[i+1:])
		if hdr <= 0 || tlvLen <= 0 {
			continue
		}
		end := i + 1 + hdr + tlvLen
		if end > len(der) {
			continue
		}
		cert, err := x509.ParseCertificate(der[i:end])
		if err != nil {
			continue
		}
		sum := sha256.Sum256(cert.Raw)
		fp := hex.EncodeToString(sum[:])
		if seen[fp] {
			i = end - 1
			continue
		}
		seen[fp] = true
		out = append(out, CertInfo{
			Subject:      cert.Subject.String(),
			Issuer:       cert.Issuer.String(),
			SelfSigned:   cert.Subject.String() == cert.Issuer.String(),
			SerialHex:    strings.ToUpper(cert.SerialNumber.Text(16)),
			NotBefore:    cert.NotBefore,
			NotAfter:     cert.NotAfter,
			SigAlgorithm: cert.SignatureAlgorithm.String(),
			SHA256:       colonHex(sum[:]),
			Scheme:       "v1 (JAR)",
		})
		i = end - 1
	}
	return out
}

// derLen reads a DER length; returns the content length and the number of
// length bytes consumed (the header after the tag), or (0,-1) if malformed.
func derLen(b []byte) (int, int) {
	if len(b) < 1 {
		return 0, -1
	}
	if b[0]&0x80 == 0 {
		return int(b[0]), 1
	}
	n := int(b[0] & 0x7F)
	if n == 0 || n > 4 || len(b) < 1+n {
		return 0, -1
	}
	v := 0
	for i := 1; i <= n; i++ {
		v = (v << 8) | int(b[i])
	}
	return v, 1 + n
}

func colonHex(b []byte) string {
	h := hex.EncodeToString(b)
	var sb strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			sb.WriteByte(':')
		}
		sb.WriteString(strings.ToUpper(h[i : i+2]))
	}
	return sb.String()
}
