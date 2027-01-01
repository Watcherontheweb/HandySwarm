//go:build !devnode

package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// The default build has no embedded tailnet node: serve refuses with exit 2 and says so.
func TestG2Serve_DefaultBuildRefuses(t *testing.T) {
	if doctorEmbeddedBuilt() {
		t.Skip("built with the embedded node; the default build refusal does not apply")
	}
	var out, errOut bytes.Buffer
	rc := serveMain(context.Background(), []string{"-state", t.TempDir(), "-socket", "/nonexistent/s.sock", "-signing-host", "sign.example"}, &out, &errOut)
	if rc != 2 || !strings.Contains(errOut.String(), "not built into this binary") {
		t.Fatalf("rc %d out %q err %q", rc, out.String(), errOut.String())
	}
}

func TestG2Serve_UsageRefuses(t *testing.T) {
	var errOut bytes.Buffer
	if rc := serveMain(context.Background(), []string{"-state", "x"}, &bytes.Buffer{}, &errOut); rc != 2 || !strings.Contains(errOut.String(), "usage") {
		t.Fatalf("rc %d err %q", rc, errOut.String())
	}
}
