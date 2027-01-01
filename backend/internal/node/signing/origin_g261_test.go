package signing

import "testing"

// G2-61: the signing pages take a plain-http GUI origin only on localhost names, and only in the devnode build.
func TestG261_SigningGUIOriginLocalhostOnlyInDevnode(t *testing.T) {
	defer func(old bool) { DevLocalhostOrigins = old }(DevLocalhostOrigins)
	for _, dev := range []bool{false, true} {
		DevLocalhostOrigins = dev
		for o, okInDev := range map[string]bool{
			"http://gui.localhost:8787": true,
			"http://localhost:8787":     true,
			"http://gui.example.com":    false,
			"http://127.0.0.1:8787":     false,
			"http://gui.localhost/":     false,
			"http://gui.localhost.evil": false,
		} {
			if _, ok := validGUIOrigin(o); ok != (dev && okInDev) {
				t.Errorf("dev=%v %s: ok=%v", dev, o, ok)
			}
		}
		if _, ok := validGUIOrigin("https://gui.example.com"); !ok {
			t.Errorf("dev=%v: https refused", dev)
		}
	}
}
