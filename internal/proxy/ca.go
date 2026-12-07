// Package proxy will hold the interception proxy (Milestone 5). This file
// implements the local certificate authority used for HTTPS inspection.
//
// Security properties:
//   - the CA is only created on an explicit user action (never silently);
//   - the private key is written with mode 0600 inside a 0700 directory and
//     is never returned by any method other than leaf signing;
//   - only the public certificate can be exported for installation.
package proxy

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	certFile = "ca.crt"
	keyFile  = "ca.key"

	caValidity   = 2 * 365 * 24 * time.Hour
	leafValidity = 365 * 24 * time.Hour
	maxLeafCache = 1024
)

var (
	ErrCAExists    = errors.New("a CA already exists; regenerate explicitly to replace it (browsers that trusted the old CA must trust the new one)")
	ErrCAMissing   = errors.New("no CA has been generated yet")
	ErrInvalidHost = errors.New("invalid host for leaf certificate")
)

// CAInfo is the public description of the CA. It never contains key material.
type CAInfo struct {
	Exists       bool      `json:"exists"`
	Subject      string    `json:"subject,omitempty"`
	SerialNumber string    `json:"serial_number,omitempty"`
	SHA256       string    `json:"sha256_fingerprint,omitempty"`
	SHA1         string    `json:"sha1_fingerprint,omitempty"`
	KeyAlgorithm string    `json:"key_algorithm,omitempty"`
	NotBefore    time.Time `json:"not_before,omitzero"`
	NotAfter     time.Time `json:"not_after,omitzero"`
	Expired      bool      `json:"expired,omitempty"`
}

// CA manages the on-disk certificate authority.
type CA struct {
	dir string

	mu      sync.RWMutex
	cert    *x509.Certificate
	certPEM []byte
	key     crypto.Signer

	leafMu   sync.Mutex
	leafKey  *ecdsa.PrivateKey
	leaves   map[string]*tls.Certificate
	leafKeys []string // insertion order for eviction
}

// OpenCA loads the CA from dir if present. A missing CA is not an error.
func OpenCA(dir string) (*CA, error) {
	c := &CA{dir: dir, leaves: map[string]*tls.Certificate{}}
	if err := c.load(); err != nil && !errors.Is(err, ErrCAMissing) {
		return nil, err
	}
	return c, nil
}

func (c *CA) paths() (string, string) {
	return filepath.Join(c.dir, certFile), filepath.Join(c.dir, keyFile)
}

func (c *CA) load() error {
	cp, kp := c.paths()
	certPEM, err := os.ReadFile(cp)
	if errors.Is(err, os.ErrNotExist) {
		return ErrCAMissing
	}
	if err != nil {
		return err
	}
	st, err := os.Stat(kp)
	if err != nil {
		return fmt.Errorf("CA certificate present but key unreadable: %w", err)
	}
	if st.Mode().Perm()&0o077 != 0 {
		// Tighten permissions rather than continue with an exposed key.
		if err := os.Chmod(kp, 0o600); err != nil {
			return fmt.Errorf("CA key %s is accessible by other users and could not be fixed: %w", kp, err)
		}
	}
	keyPEM, err := os.ReadFile(kp)
	if err != nil {
		return err
	}
	cb, _ := pem.Decode(certPEM)
	kb, _ := pem.Decode(keyPEM)
	if cb == nil || kb == nil {
		return errors.New("CA files are not valid PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return fmt.Errorf("parse CA certificate: %w", err)
	}
	k, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return fmt.Errorf("parse CA key: %w", err)
	}
	signer, ok := k.(crypto.Signer)
	if !ok || !publicKeysEqual(signer.Public(), cert.PublicKey) {
		return errors.New("CA key does not match CA certificate")
	}
	c.mu.Lock()
	c.cert, c.certPEM, c.key = cert, certPEM, signer
	c.mu.Unlock()
	return nil
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	type eq interface{ Equal(crypto.PublicKey) bool }
	if e, ok := a.(eq); ok {
		return e.Equal(b)
	}
	return false
}

// Generate creates a new CA. It refuses to replace an existing CA unless
// regenerate is true.
func (c *CA) Generate(regenerate bool) (CAInfo, error) {
	c.mu.RLock()
	exists := c.cert != nil
	c.mu.RUnlock()
	if exists && !regenerate {
		return CAInfo{}, ErrCAExists
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return CAInfo{}, err
	}
	serial, err := randSerial()
	if err != nil {
		return CAInfo{}, err
	}
	now := time.Now()
	// A random suffix makes every installation's CA distinguishable in
	// browser trust stores.
	suffix := hex.EncodeToString(serial.Bytes()[:4])
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:         "WSW Local Proxy CA " + suffix,
			Organization:       []string{"Web Security Workbench (local testing)"},
			OrganizationalUnit: []string{"Generated locally - do not distribute"},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(caValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return CAInfo{}, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return CAInfo{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	if err := os.MkdirAll(c.dir, 0o700); err != nil {
		return CAInfo{}, err
	}
	_ = os.Chmod(c.dir, 0o700)
	cp, kp := c.paths()
	// Key first, then certificate, each written atomically.
	if err := writeAtomic(kp, keyPEM, 0o600); err != nil {
		return CAInfo{}, err
	}
	if err := writeAtomic(cp, certPEM, 0o644); err != nil {
		return CAInfo{}, err
	}
	if err := c.load(); err != nil {
		return CAInfo{}, err
	}
	c.leafMu.Lock()
	c.leaves, c.leafKeys = map[string]*tls.Certificate{}, nil
	c.leafMu.Unlock()
	return c.Info(), nil
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func randSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

// Info returns public CA details.
func (c *CA) Info() CAInfo {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.cert == nil {
		return CAInfo{}
	}
	s256 := sha256.Sum256(c.cert.Raw)
	s1 := sha1.Sum(c.cert.Raw)
	return CAInfo{
		Exists:       true,
		Subject:      c.cert.Subject.String(),
		SerialNumber: strings.ToUpper(c.cert.SerialNumber.Text(16)),
		SHA256:       colonHex(s256[:]),
		SHA1:         colonHex(s1[:]),
		KeyAlgorithm: "ECDSA P-256",
		NotBefore:    c.cert.NotBefore.UTC(),
		NotAfter:     c.cert.NotAfter.UTC(),
		Expired:      time.Now().After(c.cert.NotAfter),
	}
}

func colonHex(b []byte) string {
	parts := make([]string, len(b))
	for i, x := range b {
		parts[i] = fmt.Sprintf("%02X", x)
	}
	return strings.Join(parts, ":")
}

// CertificatePEM returns the public CA certificate for installation.
func (c *CA) CertificatePEM() ([]byte, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.cert == nil {
		return nil, ErrCAMissing
	}
	return append([]byte(nil), c.certPEM...), nil
}

// CertificateDER returns the public CA certificate in DER form (.cer/.der),
// which some platforms (Windows, Android) prefer.
func (c *CA) CertificateDER() ([]byte, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.cert == nil {
		return nil, ErrCAMissing
	}
	return append([]byte(nil), c.cert.Raw...), nil
}

// LeafFor returns a certificate for host signed by the CA, for use by the
// proxy when terminating TLS. Results are cached.
func (c *CA) LeafFor(host string) (*tls.Certificate, error) {
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	if host == "" || len(host) > 253 || strings.ContainsAny(host, " /\\*") {
		return nil, ErrInvalidHost
	}
	c.mu.RLock()
	caCert, caKey := c.cert, c.key
	c.mu.RUnlock()
	if caCert == nil {
		return nil, ErrCAMissing
	}

	c.leafMu.Lock()
	defer c.leafMu.Unlock()
	if l, ok := c.leaves[host]; ok && time.Now().Before(l.Leaf.NotAfter) {
		return l, nil
	}
	if c.leafKey == nil {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		c.leafKey = k
	}
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	notAfter := now.Add(leafValidity)
	if notAfter.After(caCert.NotAfter) {
		notAfter = caCert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host, Organization: []string{"Web Security Workbench (local testing)"}},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &c.leafKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	tc := &tls.Certificate{Certificate: [][]byte{der, caCert.Raw}, PrivateKey: c.leafKey, Leaf: leaf}
	if len(c.leafKeys) >= maxLeafCache {
		delete(c.leaves, c.leafKeys[0])
		c.leafKeys = c.leafKeys[1:]
	}
	c.leaves[host] = tc
	c.leafKeys = append(c.leafKeys, host)
	return tc, nil
}
