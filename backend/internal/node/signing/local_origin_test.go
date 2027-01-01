package signing

import "testing"

func TestTailnetModeRefusesHTTPLocalhostGUIOrigin(t *testing.T) {
	prev := DevLocalhostOrigins
	DevLocalhostOrigins = false
	defer func() { DevLocalhostOrigins = prev }()
	if _, ok := validGUIOrigin("http://localhost:46981"); ok {
		t.Fatal("tailnet mode accepted an http://localhost GUI origin")
	}
	if _, ok := validGUIOrigin("https://handyswarm.local"); !ok {
		t.Fatal("https origin refused")
	}
}

func TestLocalOnlyModeAcceptsHTTPLocalhostGUIOrigin(t *testing.T) {
	prev := DevLocalhostOrigins
	DevLocalhostOrigins = true
	defer func() { DevLocalhostOrigins = prev }()
	if _, ok := validGUIOrigin("http://localhost:46981"); !ok {
		t.Fatal("local-only mode refused http://localhost")
	}
	if _, ok := validGUIOrigin("http://evil.example"); ok {
		t.Fatal("non-loopback http origin accepted")
	}
}
