//go:build devnode

package main

import "testing"

// G2-60: the development node serves plain http for localhost and names under .localhost only.
func TestG260_SigningSchemeLocalhostNames(t *testing.T) {
	for host, want := range map[string]string{
		"localhost:8443":       "http",
		"skein.localhost:8443": "http",
		"Skein.LocalHost":      "http",
		"skein.localhost":      "http",
		"sign.example:8443":    "https",
		"localhost.example":    "https",
		"evil-localhost:8443":  "https",
		"127.0.0.1:8443":       "https",
		"skein.localhost.evil": "https",
	} {
		if got := signingSchemeFor(host); got != want {
			t.Errorf("signingSchemeFor(%q) = %q, want %q", host, got, want)
		}
	}
}
