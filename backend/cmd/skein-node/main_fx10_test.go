package main

import (
	"bytes"
	"strings"
	"testing"
)

// The init, recover, rotate-sheet, serve and doctor subcommands are reached from the command line (G2-47 A2.1); the
// bare flags keep the node API process; an unknown subcommand is refused with exit 2.
func TestG2FX10_MainDispatchesTheSubcommands(t *testing.T) {
	saved := map[string]func([]string) int{}
	for k, v := range subcommands {
		saved[k] = v
	}
	defer func() {
		for k, v := range saved {
			subcommands[k] = v
		}
	}()
	for _, name := range []string{"init", "recover", "rotate-sheet", "serve", "doctor"} {
		if subcommands[name] == nil {
			t.Fatalf("%s is not dispatched", name)
		}
		var got []string
		subcommands[name] = func(args []string) int { got = args; return 7 }
		if rc := dispatch([]string{name, "-x", "y"}, &bytes.Buffer{}); rc != 7 || len(got) != 2 || got[0] != "-x" {
			t.Fatalf("%s: rc %d args %v", name, rc, got)
		}
		subcommands[name] = saved[name]
	}
	var errOut bytes.Buffer
	if rc := dispatch([]string{"bogus"}, &errOut); rc != 2 || !strings.Contains(errOut.String(), "unknown command") {
		t.Fatalf("unknown subcommand: rc %d %q", rc, errOut.String())
	}
	errOut.Reset()
	if rc := dispatch([]string{"-state", "x"}, &errOut); rc != 2 || !strings.Contains(errOut.String(), "-state and -socket are required") {
		t.Fatalf("bare flags: rc %d %q", rc, errOut.String())
	}
	// The real subcommands refuse bad usage with exit 2 (nothing is started).
	if rc := dispatch([]string{"recover"}, &bytes.Buffer{}); rc != 2 {
		t.Fatalf("recover without --sheet: rc %d", rc)
	}
	if rc := dispatch([]string{"init"}, &bytes.Buffer{}); rc != 2 {
		t.Fatalf("init without -state: rc %d", rc)
	}
	if rc := dispatch([]string{"serve"}, &bytes.Buffer{}); rc != 2 {
		t.Fatalf("serve without flags: rc %d", rc)
	}
}
