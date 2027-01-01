//go:build devnode

package main

import (
	"testing"

	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/signing"
)

// G2-61: the devnode build lets the GUI run on http://gui.localhost (single-machine development only).
func TestG261_DevnodeAllowsLocalhostGUIOrigins(t *testing.T) {
	if !session.DevLocalhostOrigins || !signing.DevLocalhostOrigins {
		t.Fatal("the devnode build does not allow localhost GUI origins")
	}
}
