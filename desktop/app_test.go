//go:build !linux || purego

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestFlags(t *testing.T) {
	var out, errb bytes.Buffer
	o, err := parseFlags([]string{"-tray", "-node-url", "http://127.0.0.1:8787/"}, &errb)
	if err != nil || !o.tray || o.nodeURL == "" {
		t.Fatalf("flags: %+v %v", o, err)
	}
	if _, err := parseFlags([]string{"stray"}, &errb); err == nil {
		t.Fatal("stray argument should fail")
	}
	if code := run([]string{"-version"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "HandySwarm desktop") {
		t.Fatalf("version: %d %q", code, out.String())
	}
	out.Reset()
	if code := run([]string{"-print-autostart"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "--tray") {
		t.Fatalf("print-autostart: %d %q", code, out.String())
	}
	if code := run([]string{"-node-url", "http://192.0.2.7:8787/"}, &out, &errb); code == 0 {
		t.Fatal("non-loopback node-url must be refused")
	}
}

// TestG3Desktop_HeadlessFlag covers starting one launch in the background: the
// flag is parsed on its own and does not imply the tray flag.
func TestG3Desktop_HeadlessFlag(t *testing.T) {
	var errb bytes.Buffer
	o, err := parseFlags([]string{"-headless"}, &errb)
	if err != nil {
		t.Fatalf("headless flag: %v", err)
	}
	if !o.headless {
		t.Fatal("-headless was not recorded")
	}
	if o.tray {
		t.Fatal("-headless must not imply -tray")
	}
	if o.nodeURL != "" || o.config != "" {
		t.Fatalf("headless must not set other options: %+v", o)
	}
}

// TestG3Desktop_HeadlessWithNodeURL is the positive case for the combination the
// installer writes: headless plus an attached loopback node.
func TestG3Desktop_HeadlessWithNodeURL(t *testing.T) {
	var errb bytes.Buffer
	o, err := parseFlags([]string{"-headless", "-node-url", "http://127.0.0.1:8787/"}, &errb)
	if err != nil || !o.headless || o.nodeURL == "" {
		t.Fatalf("headless with node-url: %+v %v", o, err)
	}
}

// TestG3Desktop_HeadlessRefusesStrayArgument is the negative test: a stray
// argument after -headless is refused, so the installer cannot pass a path or a
// secret as a positional argument.
func TestG3Desktop_HeadlessRefusesStrayArgument(t *testing.T) {
	var errb bytes.Buffer
	if _, err := parseFlags([]string{"-headless", "stray"}, &errb); err == nil {
		t.Fatal("a stray argument after -headless must be refused")
	}
}

// TestG3Desktop_HeadlessRefusesNonLoopbackNode is the negative test for the
// headless path: a non-loopback node URL is refused before anything starts.
func TestG3Desktop_HeadlessRefusesNonLoopbackNode(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"-headless", "-node-url", "http://192.0.2.7:8787/"}, &out, &errb); code == 0 {
		t.Fatal("a non-loopback node-url with -headless must be refused")
	}
}

// TestG3Desktop_HeadlessVersionExits checks that -headless never blocks the
// version command the installer runs to record what it installed.
func TestG3Desktop_HeadlessVersionExits(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"-headless", "-version"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "HandySwarm desktop") {
		t.Fatalf("headless version: %d %q", code, out.String())
	}
}

func TestWindowsWebviewDisablesGPU(t *testing.T) {
	opts := windowsWebviewOptions()
	found := false
	for _, arg := range opts.AdditionalBrowserArgs {
		if arg == "--disable-gpu" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected --disable-gpu in Windows WebView2 AdditionalBrowserArgs, got %v", opts.AdditionalBrowserArgs)
	}
}
