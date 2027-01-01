package tlsutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// g715Base is a fixed instant: no test in this file reads the wall clock.
var g715Base = time.Date(2030, 6, 1, 12, 0, 0, 0, time.UTC)

func g715Write(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func g715Read(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return b
}

func g715ParseCertPEM(t *testing.T, certFile string) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(g715Read(t, certFile))
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("%s: not a PEM certificate", certFile)
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return c
}

// g715Mint mints a synthetic self-signed pair with the given SANs and validity window.
func g715Mint(t *testing.T, notBefore, notAfter time.Time, dns []string, ips []net.IP) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		t.Fatalf("serial: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "g715 synthetic"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dns,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
}

func TestG3Tlsutil_ServerConfigTLS13Only(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, reused, err := SelfSigned(dir, g715Base)
	if err != nil {
		t.Fatalf("SelfSigned: %v", err)
	}
	if reused {
		t.Fatal("fresh dir must not report reuse")
	}
	cfg, err := ServerConfig(certFile, keyFile)
	if err != nil {
		t.Fatalf("ServerConfig: %v", err)
	}
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Errorf("MinVersion = %v, want TLS 1.3", cfg.MinVersion)
	}
	if len(cfg.Certificates) != 1 {
		t.Fatalf("Certificates = %d, want 1", len(cfg.Certificates))
	}
	if len(cfg.NextProtos) != 1 || cfg.NextProtos[0] != "http/1.1" {
		t.Errorf("NextProtos = %v, want [http/1.1]", cfg.NextProtos)
	}
	c := g715ParseCertPEM(t, certFile)
	for _, name := range []string{"localhost", "127.0.0.1", "::1"} {
		if err := c.VerifyHostname(name); err != nil {
			t.Errorf("cert does not cover %s: %v", name, err)
		}
	}
	if c.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		t.Error("cert lacks digital signature key usage")
	}
	if len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Errorf("ExtKeyUsage = %v, want [ServerAuth]", c.ExtKeyUsage)
	}
	if !c.BasicConstraintsValid || c.IsCA {
		t.Error("cert must be a valid non-CA leaf")
	}
	if !c.NotBefore.Equal(g715Base.Add(-time.Hour)) || !c.NotAfter.Equal(g715Base.Add(Validity)) {
		t.Errorf("validity = %v..%v, want %v..%v", c.NotBefore, c.NotAfter, g715Base.Add(-time.Hour), g715Base.Add(Validity))
	}
	block, _ := pem.Decode(g715Read(t, keyFile))
	if block == nil || block.Type != "PRIVATE KEY" {
		t.Fatalf("%s: not a PEM private key", keyFile)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse private key: %v", err)
	}
	priv, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("private key is %T, want *ecdsa.PrivateKey", k)
	}
	if !priv.PublicKey.Equal(c.PublicKey) {
		t.Error("private key does not match the certificate")
	}
	st, err := os.Stat(keyFile)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("key mode = %v, want 0600", st.Mode().Perm())
	}
	st, err = os.Stat(certFile)
	if err != nil {
		t.Fatalf("stat cert: %v", err)
	}
	if st.Mode().Perm() != 0o644 {
		t.Errorf("cert mode = %v, want 0644", st.Mode().Perm())
	}
}

func TestG3Tlsutil_ServerConfigMissingKeyFile(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, _, err := SelfSigned(dir, g715Base)
	if err != nil {
		t.Fatalf("SelfSigned: %v", err)
	}
	_, err = ServerConfig(certFile, filepath.Join(dir, "absent.pem"))
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("err = %v, want os.ErrNotExist", err)
	}
	if keyFile == "" {
		t.Fatal("SelfSigned returned an empty key path")
	}
}

func TestG3Tlsutil_ServerConfigMissingCertFile(t *testing.T) {
	dir := t.TempDir()
	_, keyFile, _, err := SelfSigned(dir, g715Base)
	if err != nil {
		t.Fatalf("SelfSigned: %v", err)
	}
	_, err = ServerConfig(filepath.Join(dir, "absent.pem"), keyFile)
	if err == nil || !strings.Contains(err.Error(), "load TLS key pair") {
		t.Errorf("err = %v, want a load TLS key pair error", err)
	}
}

func TestG3Tlsutil_ServerConfigKeyReadableByOthers(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, _, err := SelfSigned(dir, g715Base)
	if err != nil {
		t.Fatalf("SelfSigned: %v", err)
	}
	for _, mode := range []os.FileMode{0o640, 0o644} {
		if err := os.Chmod(keyFile, mode); err != nil {
			t.Fatalf("chmod: %v", err)
		}
		_, err := ServerConfig(certFile, keyFile)
		if err == nil || !strings.Contains(err.Error(), "readable by others") {
			t.Errorf("mode %v: err = %v, want a readable-by-others refusal", mode, err)
		}
	}
}

func TestG3Tlsutil_ServerConfigMismatchedPair(t *testing.T) {
	certFile, _, _, err := SelfSigned(t.TempDir(), g715Base)
	if err != nil {
		t.Fatalf("SelfSigned A: %v", err)
	}
	_, keyFile, _, err := SelfSigned(t.TempDir(), g715Base)
	if err != nil {
		t.Fatalf("SelfSigned B: %v", err)
	}
	_, err = ServerConfig(certFile, keyFile)
	if err == nil || !strings.Contains(err.Error(), "load TLS key pair") {
		t.Errorf("err = %v, want a load TLS key pair error", err)
	}
}

func TestG3Tlsutil_SelfSignedReusesValidFiles(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, _, err := SelfSigned(dir, g715Base)
	if err != nil {
		t.Fatalf("SelfSigned: %v", err)
	}
	certBefore := g715Read(t, certFile)
	keyBefore := g715Read(t, keyFile)
	certFile2, keyFile2, reused, err := SelfSigned(dir, g715Base.Add(24*time.Hour))
	if err != nil {
		t.Fatalf("SelfSigned again: %v", err)
	}
	if !reused {
		t.Fatal("want reuse of a valid pair")
	}
	if certFile2 != certFile || keyFile2 != keyFile {
		t.Errorf("paths changed: %q/%q vs %q/%q", certFile2, keyFile2, certFile, keyFile)
	}
	if string(g715Read(t, certFile2)) != string(certBefore) {
		t.Error("certificate was replaced on reuse")
	}
	if string(g715Read(t, keyFile2)) != string(keyBefore) {
		t.Error("key was replaced on reuse")
	}
}

func TestG3Tlsutil_SelfSignedRenewsNearExpiry(t *testing.T) {
	dir := t.TempDir()
	certFile, _, _, err := SelfSigned(dir, g715Base)
	if err != nil {
		t.Fatalf("SelfSigned: %v", err)
	}
	before := g715ParseCertPEM(t, certFile)
	later := g715Base.Add(Validity - Renew + time.Hour)
	_, _, reused, err := SelfSigned(dir, later)
	if err != nil {
		t.Fatalf("SelfSigned near expiry: %v", err)
	}
	if reused {
		t.Fatal("want regeneration within the renewal window")
	}
	after := g715ParseCertPEM(t, certFile)
	if after.SerialNumber.Cmp(before.SerialNumber) == 0 {
		t.Error("serial number unchanged after renewal")
	}
	if !after.NotBefore.Equal(later.Add(-time.Hour)) {
		t.Errorf("NotBefore = %v, want %v", after.NotBefore, later.Add(-time.Hour))
	}
	if !after.NotAfter.Equal(later.Add(Validity)) {
		t.Errorf("NotAfter = %v, want %v", after.NotAfter, later.Add(Validity))
	}
}

func TestG3Tlsutil_SelfSignedRegeneratesWhenFilesMissingOrUnparsable(t *testing.T) {
	t.Run("cert missing", func(t *testing.T) {
		dir := t.TempDir()
		certFile, _, _, err := SelfSigned(dir, g715Base)
		if err != nil {
			t.Fatalf("SelfSigned: %v", err)
		}
		if err := os.Remove(certFile); err != nil {
			t.Fatalf("remove cert: %v", err)
		}
		_, _, reused, err := SelfSigned(dir, g715Base.Add(time.Hour))
		if err != nil {
			t.Fatalf("SelfSigned: %v", err)
		}
		if reused {
			t.Fatal("want regeneration when the cert is missing")
		}
		g715ParseCertPEM(t, certFile)
	})
	t.Run("key missing", func(t *testing.T) {
		dir := t.TempDir()
		_, keyFile, _, err := SelfSigned(dir, g715Base)
		if err != nil {
			t.Fatalf("SelfSigned: %v", err)
		}
		if err := os.Remove(keyFile); err != nil {
			t.Fatalf("remove key: %v", err)
		}
		_, _, reused, err := SelfSigned(dir, g715Base.Add(time.Hour))
		if err != nil {
			t.Fatalf("SelfSigned: %v", err)
		}
		if reused {
			t.Fatal("want regeneration when the key is missing")
		}
		if _, err := os.Stat(keyFile); err != nil {
			t.Fatalf("key not recreated: %v", err)
		}
	})
	t.Run("cert unparsable", func(t *testing.T) {
		dir := t.TempDir()
		certFile, _, _, err := SelfSigned(dir, g715Base)
		if err != nil {
			t.Fatalf("SelfSigned: %v", err)
		}
		g715Write(t, certFile, []byte("this is not a certificate"), 0o644)
		_, _, reused, err := SelfSigned(dir, g715Base.Add(time.Hour))
		if err != nil {
			t.Fatalf("SelfSigned: %v", err)
		}
		if reused {
			t.Fatal("want regeneration when the cert is unparsable")
		}
		g715ParseCertPEM(t, certFile)
	})
}

func TestG3Tlsutil_SelfSignedRefusesLooseKeyPerms(t *testing.T) {
	dir := t.TempDir()
	_, keyFile, _, err := SelfSigned(dir, g715Base)
	if err != nil {
		t.Fatalf("SelfSigned: %v", err)
	}
	if err := os.Chmod(keyFile, 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	_, _, _, err = SelfSigned(dir, g715Base.Add(time.Hour))
	if err == nil || !strings.Contains(err.Error(), "readable by others") {
		t.Errorf("err = %v, want a readable-by-others refusal", err)
	}
}

func TestG3Tlsutil_SelfSignedCreatesDir0700(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", "tls")
	if _, _, _, err := SelfSigned(dir, g715Base); err != nil {
		t.Fatalf("SelfSigned: %v", err)
	}
	st, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	if !st.IsDir() {
		t.Fatalf("%s is not a directory", dir)
	}
	if st.Mode().Perm() != 0o700 {
		t.Errorf("dir mode = %v, want 0700", st.Mode().Perm())
	}
}

func TestG3Tlsutil_UsableWindows(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, CertName)
	keyFile := filepath.Join(dir, KeyName)

	ok, err := usable(certFile, keyFile, g715Base)
	if ok || err != nil {
		t.Errorf("missing files: ok = %v, err = %v; want false, nil", ok, err)
	}

	certPEM, keyPEM := g715Mint(t, g715Base.Add(-time.Hour), g715Base.Add(Validity), LoopbackNames.DNS, LoopbackNames.IPs)
	g715Write(t, certFile, certPEM, 0o644)
	g715Write(t, keyFile, keyPEM, 0o600)
	ok, err = usable(certFile, keyFile, g715Base)
	if !ok || err != nil {
		t.Errorf("valid pair: ok = %v, err = %v; want true, nil", ok, err)
	}

	certPEM, keyPEM = g715Mint(t, g715Base.Add(time.Hour), g715Base.Add(Validity), LoopbackNames.DNS, LoopbackNames.IPs)
	g715Write(t, certFile, certPEM, 0o644)
	g715Write(t, keyFile, keyPEM, 0o600)
	ok, err = usable(certFile, keyFile, g715Base)
	if ok || err != nil {
		t.Errorf("not yet valid: ok = %v, err = %v; want false, nil", ok, err)
	}

	certPEM, keyPEM = g715Mint(t, g715Base.Add(-2*Validity), g715Base.Add(-time.Hour), LoopbackNames.DNS, LoopbackNames.IPs)
	g715Write(t, certFile, certPEM, 0o644)
	g715Write(t, keyFile, keyPEM, 0o600)
	ok, err = usable(certFile, keyFile, g715Base)
	if ok || err != nil {
		t.Errorf("expired: ok = %v, err = %v; want false, nil", ok, err)
	}

	certPEM, keyPEM = g715Mint(t, g715Base.Add(-time.Hour), g715Base.Add(Validity),
		[]string{"node-a.example"}, []net.IP{net.ParseIP("192.0.2.1")})
	g715Write(t, certFile, certPEM, 0o644)
	g715Write(t, keyFile, keyPEM, 0o600)
	ok, err = usable(certFile, keyFile, g715Base)
	if ok || err != nil {
		t.Errorf("wrong names: ok = %v, err = %v; want false, nil", ok, err)
	}

	if err := os.Chmod(keyFile, 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	ok, err = usable(certFile, keyFile, g715Base)
	if ok || err == nil || !strings.Contains(err.Error(), "readable by others") {
		t.Errorf("loose key: ok = %v, err = %v; want false and a readable-by-others refusal", ok, err)
	}
}

func TestG3Tlsutil_WriteAtomicRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out.pem")
	if err := writeAtomic(path, []byte("payload"), 0o600); err != nil {
		t.Fatalf("writeAtomic: %v", err)
	}
	if got := g715Read(t, path); string(got) != "payload" {
		t.Errorf("content = %q, want %q", got, "payload")
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want 0600", st.Mode().Perm())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(entries) != 1 {
		t.Errorf("dir holds %d entries, want 1 (no temp file left behind)", len(entries))
	}
}

func TestG3Tlsutil_WriteAtomicMissingDir(t *testing.T) {
	dir := t.TempDir()
	err := writeAtomic(filepath.Join(dir, "absent", "out.pem"), []byte("x"), 0o600)
	if err == nil {
		t.Fatal("want an error when the target directory does not exist")
	}
}
