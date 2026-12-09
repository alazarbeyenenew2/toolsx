package proxy

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCALifecycle(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca")
	ca, err := OpenCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	if ca.Info().Exists {
		t.Fatal("CA must not exist before explicit generation")
	}
	if _, err := ca.CertificatePEM(); !errors.Is(err, ErrCAMissing) {
		t.Fatal("expected ErrCAMissing")
	}
	if _, err := ca.LeafFor("example.com"); !errors.Is(err, ErrCAMissing) {
		t.Fatal("leaf without CA")
	}

	info, err := ca.Generate(false)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Exists || !strings.HasPrefix(info.Subject, "CN=ToolsX Local Proxy CA") || len(info.SHA256) != 95 {
		t.Fatalf("info: %+v", info)
	}

	// Permissions: key private, directory private.
	st, _ := os.Stat(filepath.Join(dir, keyFile))
	if st.Mode().Perm() != 0o600 {
		t.Errorf("key mode %v", st.Mode().Perm())
	}
	dst, _ := os.Stat(dir)
	if dst.Mode().Perm() != 0o700 {
		t.Errorf("dir mode %v", dst.Mode().Perm())
	}

	// Certificate is a CA with a path length of 0.
	pemBytes, _ := ca.CertificatePEM()
	blk, _ := pem.Decode(pemBytes)
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil || !cert.IsCA || !cert.MaxPathLenZero || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Fatalf("not a proper CA: %v", err)
	}
	if strings.Contains(string(pemBytes), "PRIVATE KEY") {
		t.Fatal("exported certificate contains key material")
	}
	b, _ := json.Marshal(ca.Info())
	if strings.Contains(strings.ToLower(string(b)), "private") || strings.Contains(string(b), "BEGIN") {
		t.Fatal("info leaks key material")
	}

	// Refuses silent replacement.
	if _, err := ca.Generate(false); !errors.Is(err, ErrCAExists) {
		t.Fatalf("expected ErrCAExists, got %v", err)
	}

	// Reload from disk yields the same CA.
	again, err := OpenCA(dir)
	if err != nil || again.Info().SHA256 != info.SHA256 {
		t.Fatalf("reload: %v", err)
	}

	// Explicit regeneration replaces it.
	info2, err := ca.Generate(true)
	if err != nil || info2.SHA256 == info.SHA256 {
		t.Fatalf("regenerate: %v", err)
	}
}

func TestLeafCertificatesVerifyAgainstCA(t *testing.T) {
	ca, _ := OpenCA(t.TempDir())
	if _, err := ca.Generate(false); err != nil {
		t.Fatal(err)
	}
	der, _ := ca.CertificateDER()
	root, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(root)

	for _, host := range []string{"app.example.com", "192.168.1.7", "[::1]"} {
		leaf, err := ca.LeafFor(host)
		if err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		name := strings.Trim(host, "[]")
		if _, err := leaf.Leaf.Verify(x509.VerifyOptions{DNSName: name, Roots: pool, CurrentTime: time.Now()}); err != nil {
			t.Errorf("%s does not verify: %v", host, err)
		}
		if leaf.Leaf.IsCA {
			t.Errorf("leaf must not be a CA")
		}
	}
	a, _ := ca.LeafFor("app.example.com")
	b, _ := ca.LeafFor("APP.example.com.")
	if a != b {
		t.Error("leaf cache not used")
	}
	if _, err := ca.LeafFor("bad host/x"); !errors.Is(err, ErrInvalidHost) {
		t.Error("invalid host accepted")
	}
}

func TestLoadTightensKeyPermissions(t *testing.T) {
	dir := t.TempDir()
	ca, _ := OpenCA(dir)
	if _, err := ca.Generate(false); err != nil {
		t.Fatal(err)
	}
	kp := filepath.Join(dir, keyFile)
	if err := os.Chmod(kp, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenCA(dir); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(kp)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("key permissions not tightened: %v", st.Mode().Perm())
	}
}

func TestMismatchedKeyRejected(t *testing.T) {
	d1, d2 := t.TempDir(), t.TempDir()
	a, _ := OpenCA(d1)
	b, _ := OpenCA(d2)
	a.Generate(false)
	b.Generate(false)
	keyB, _ := os.ReadFile(filepath.Join(d2, keyFile))
	os.WriteFile(filepath.Join(d1, keyFile), keyB, 0o600)
	if _, err := OpenCA(d1); err == nil {
		t.Fatal("mismatched key accepted")
	}
}
