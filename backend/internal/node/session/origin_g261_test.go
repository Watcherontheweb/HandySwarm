package session

import (
	"errors"
	"testing"
)

// G2-61: a GUI origin on plain http is refused, except for localhost names when the devnode build allows it.
func TestG261_GUIOriginLocalhostOnlyInDevnode(t *testing.T) {
	defer func(old bool) { DevLocalhostOrigins = old }(DevLocalhostOrigins)
	for _, dev := range []bool{false, true} {
		DevLocalhostOrigins = dev
		for origin, okInDev := range map[string]bool{
			"http://gui.localhost:8787":  true,
			"http://localhost:8787":      true,
			"http://GUI.LocalHost:8787":  true,
			"http://gui.example.com":     false,
			"http://127.0.0.1:8787":      false,
			"http://gui.localhost.evil":  false,
			"http://evil-localhost:8787": false,
		} {
			err := validateGUIOrigin(origin)
			want := dev && okInDev
			if (err == nil) != want {
				t.Errorf("dev=%v %s: err %v, want ok=%v", dev, origin, err, want)
			}
			if err != nil && !errors.Is(err, ErrBadOrigin) {
				t.Errorf("%s: %v is not ErrBadOrigin", origin, err)
			}
		}
		if err := validateGUIOrigin("https://gui.example.com"); err != nil {
			t.Errorf("dev=%v https: %v", dev, err)
		}
	}
}
