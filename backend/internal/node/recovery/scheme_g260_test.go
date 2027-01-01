package recovery

import (
	"net/url"
	"testing"
)

// G2-60: recovery ceremony URLs accept http only for localhost and names under .localhost.
func TestG260_SecureSchemeLocalhostNames(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://sign.example/recover/x":        true,
		"http://localhost:8443/recover/x":       true,
		"http://skein.localhost:8443/recover/x": true,
		"http://sign.example/recover/x":         false,
		"http://127.0.0.1:8443/recover/x":       false,
		"http://skein.localhost.evil/recover/x": false,
		"http://evil-localhost/recover/x":       false,
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := secureScheme(u); got != want {
			t.Errorf("secureScheme(%s) = %v, want %v", raw, got, want)
		}
	}
}
