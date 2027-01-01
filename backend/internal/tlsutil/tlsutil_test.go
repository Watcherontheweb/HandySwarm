package tlsutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSelfSigned_CreateReuseRenew(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	now := time.Now()
	cert, key, reused, err := SelfSigned(dir, now)
	if err != nil || reused {
		t.Fatalf("create: %v reused=%v", err, reused)
	}
	for f, want := range map[string]os.FileMode{key: 0o600, cert: 0o644, dir: 0o700} {
		st, _ := os.Stat(f)
		if st.Mode().Perm() != want {
			t.Errorf("%s mode %v, want %v", f, st.Mode().Perm(), want)
		}
	}
	pair, _ := tls.LoadX509KeyPair(cert, key)
	c, _ := x509.ParseCertificate(pair.Certificate[0])
	pk, ok := c.PublicKey.(*ecdsa.PublicKey)
	if !ok || pk.Curve != elliptic.P256() {
		t.Fatal("not ECDSA P-256")
	}
	for _, h := range []string{"127.0.0.1", "::1", "localhost"} {
		if err := c.VerifyHostname(h); err != nil {
			t.Errorf("SAN %s: %v", h, err)
		}
	}
	for _, h := range []string{"192.0.2.1", "example.com"} {
		if c.VerifyHostname(h) == nil {
			t.Errorf("cert also valid for %s", h)
		}
	}
	if c.IsCA || c.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth || c.NotAfter.Sub(c.NotBefore) > Validity+2*time.Hour {
		t.Fatalf("cert shape: CA=%v eku=%v validity=%v", c.IsCA, c.ExtKeyUsage, c.NotAfter.Sub(c.NotBefore))
	}
	// reused on the next start
	before, _ := os.ReadFile(cert)
	_, _, reused, err = SelfSigned(dir, now.Add(24*time.Hour))
	after, _ := os.ReadFile(cert)
	if err != nil || !reused || string(before) != string(after) {
		t.Fatalf("not reused: %v %v", err, reused)
	}
	// renewed when close to expiry
	_, _, reused, _ = SelfSigned(dir, now.Add(Validity-Renew+time.Hour))
	renewed, _ := os.ReadFile(cert)
	if reused || string(renewed) == string(before) {
		t.Fatal("not renewed near expiry")
	}
	// a key others can read is refused, not reused or overwritten
	os.Chmod(key, 0o644)
	if _, _, _, err := SelfSigned(dir, now); err == nil {
		t.Fatal("world-readable key accepted")
	}
	if _, err := ServerConfig(cert, key); err == nil {
		t.Fatal("ServerConfig accepted a world-readable key")
	}
	os.Chmod(key, 0o600)
	cfg, err := ServerConfig(cert, key)
	if err != nil || cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("config %v %v", err, cfg)
	}
	// garbage files are replaced
	os.WriteFile(cert, []byte("junk"), 0o644)
	if _, _, reused, err := SelfSigned(dir, now); err != nil || reused {
		t.Fatalf("junk cert: %v reused=%v", err, reused)
	}
}
