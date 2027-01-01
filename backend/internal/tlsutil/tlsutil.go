// Package tlsutil gives skein-shim native HTTPS: a TLS 1.3-only server config, and a self-signed ECDSA P-256
// certificate for loopback (127.0.0.1, ::1, localhost) that is created once and reused while it stays valid.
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
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"skeinworks/shim/internal/brand"
)

const (
	CertName = "skein-tls-cert.pem"
	KeyName  = "skein-tls-key.pem"
	Validity = 90 * 24 * time.Hour
	Renew    = 7 * 24 * time.Hour // regenerate when less than this is left
)

// LoopbackNames are the SANs of the self-signed certificate.
var LoopbackNames = struct {
	DNS []string
	IPs []net.IP
}{[]string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}}

// ServerConfig loads a certificate/key pair into a TLS 1.3-only config (Go's TLS 1.3 suites are all AEAD).
func ServerConfig(certFile, keyFile string) (*tls.Config, error) {
	if err := checkKeyPerms(keyFile); err != nil {
		return nil, err
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load TLS key pair: %w", err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, NextProtos: []string{"http/1.1"} /* HTTP/1.1 only: the gateway is a WebSocket */}, nil
}

// checkKeyPerms refuses a private key that group or others can read (like ssh does).
func checkKeyPerms(keyFile string) error {
	st, err := os.Stat(keyFile)
	if err != nil {
		return err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("TLS key %s is readable by others (mode %v); chmod 600 it", keyFile, st.Mode().Perm())
	}
	return nil
}

// SelfSigned returns cert and key paths in dir, creating (or replacing) them when missing, unparsable, not
// covering the loopback names, or within Renew of expiry. dir is created 0700; the key is 0600, the cert 0644.
// reused reports whether existing files were kept.
func SelfSigned(dir string, now time.Time) (certFile, keyFile string, reused bool, err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", false, err
	}
	certFile, keyFile = filepath.Join(dir, CertName), filepath.Join(dir, KeyName)
	if ok, err := usable(certFile, keyFile, now); err != nil {
		return "", "", false, err
	} else if ok {
		return certFile, keyFile, true, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", false, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return "", "", false, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "skein-shim loopback", Organization: []string{brand.ProductName + " (self-signed, local)"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(Validity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              LoopbackNames.DNS,
		IPAddresses:           LoopbackNames.IPs,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", "", false, err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", false, err
	}
	if err := writeAtomic(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return "", "", false, err
	}
	if err := writeAtomic(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return "", "", false, err
	}
	return certFile, keyFile, false, nil
}

func usable(certFile, keyFile string, now time.Time) (bool, error) {
	if _, err := os.Stat(certFile); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if _, err := os.Stat(keyFile); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err := checkKeyPerms(keyFile); err != nil {
		return false, err // never silently reuse (or overwrite) a key someone else could have read
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil || len(pair.Certificate) == 0 {
		return false, nil
	}
	c, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || now.Before(c.NotBefore) || now.Add(Renew).After(c.NotAfter) {
		return false, nil
	}
	for _, n := range LoopbackNames.DNS {
		if c.VerifyHostname(n) != nil {
			return false, nil
		}
	}
	for _, ip := range LoopbackNames.IPs {
		if c.VerifyHostname(ip.String()) != nil {
			return false, nil
		}
	}
	return true, nil
}

func writeAtomic(path string, b []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-"+filepath.Base(path))
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
