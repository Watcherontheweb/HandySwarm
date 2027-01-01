package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDoctor_EgressBlockingStatuses(t *testing.T) {
	state := mkState(t)

	// Default (missing file) -> persistent warning, exit 0.
	lines, exit := runDoctorCapture(state, "signing-node.example", "")
	if exit != 0 {
		t.Fatalf("exit = %d, want 0", exit)
	}
	foundWarn := false
	for _, l := range lines {
		if strings.HasPrefix(l, "warn  OS-level egress blocking is not in place.") {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Fatalf("missing not_in_place warning; lines=%v", lines)
	}

	// in_place -> ok.
	if err := os.WriteFile(filepath.Join(state, "egress-blocking.json"), []byte(`{"state":"in_place"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	lines, exit = runDoctorCapture(state, "signing-node.example", "")
	if exit != 0 {
		t.Fatalf("exit = %d, want 0", exit)
	}
	wantLine(t, lines, "ok  OS-level egress blocking is in place")
}

func TestEgressWizard_CLIPrintsExplanationAndInstructions(t *testing.T) {
	state := mkState(t)
	var out, errBuf bytes.Buffer
	code := runEgressWizardTo([]string{"-state", state, "-os", "linux"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("egress-wizard exit = %d, stderr=%q", code, errBuf.String())
	}
	got := out.String()
	if !strings.Contains(got, "OS-level egress blocking is not in place.") {
		t.Fatalf("missing persistent warning in egress-wizard output: %q", got)
	}
	if !strings.Contains(strings.ToLower(got), "nft") && !strings.Contains(strings.ToLower(got), "iptables") {
		t.Fatalf("missing linux firewall instructions: %q", got)
	}
}

func TestRegisterEgressProxy_RejectsNonLoopback(t *testing.T) {
	p := &nodeProc{}
	err := registerEgressProxy(p, serveOpts{egressListen: "198.51.100.20:3128"})
	if err == nil {
		p.Close()
		t.Fatal("expected non-loopback egress-listen to be refused")
	}
}

func TestRegisterEgressProxy_StartsLoopback(t *testing.T) {
	p := &nodeProc{}
	if err := registerEgressProxy(p, serveOpts{egressListen: "127.0.0.1:0"}); err != nil {
		t.Fatalf("registerEgressProxy: %v", err)
	}
	defer p.Close()
	if !strings.HasPrefix(p.egress.Addr(), "127.0.0.1:") {
		t.Fatalf("unexpected addr: %q", p.egress.Addr())
	}
}
