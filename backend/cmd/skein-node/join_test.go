package main

import (
	"context"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/joincmd"
)

// TestG3Join_SubcommandRegistered checks the join subcommand is wired into the
// dispatcher, that a join without its required flags refuses with 2 and prints
// usage, and that an unknown command still is not accepted.
func TestG3Join_SubcommandRegistered(t *testing.T) {
	if _, ok := subcommands["join"]; !ok {
		t.Fatal("skein-node join is not registered")
	}
	var sb strings.Builder
	if code := runJoinTo([]string{}, &sb, &sb); code != 2 {
		t.Fatalf("join without its required flags must refuse with 2, got %d", code)
	}
	if !strings.Contains(sb.String(), "usage:") {
		t.Fatalf("the refusal must print usage, got %q", sb.String())
	}
	sb.Reset()
	if code := dispatch([]string{"nosuch"}, &sb); code != 2 {
		t.Fatalf("an unknown command must refuse with 2, got %d", code)
	}
}

// TestG3Join_BadGenesisRefused checks a malformed genesis is refused before any
// peer is contacted, and that the refusal names the genesis.
func TestG3Join_BadGenesisRefused(t *testing.T) {
	var sb strings.Builder
	code := runJoinTo([]string{"join", "-genesis", "nope", "-peer", "node-a.example", "-node", "node-b"}, &sb, &sb)
	if code != 2 {
		t.Fatalf("want 2, got %d", code)
	}
	if !strings.Contains(sb.String(), "genesis") {
		t.Fatalf("the refusal must name the genesis, got %q", sb.String())
	}
}

// TestG3Join_PeerFailureIsARefusal checks an unreachable peer is a refusal, not
// a crash, and that the default build's peer and node faces report it.
func TestG3Join_PeerFailureIsARefusal(t *testing.T) {
	p := newJoinPeer("")
	if _, err := p.Heads(context.Background()); err == nil {
		t.Fatal("a peer with no client must report an error")
	}
	if _, err := p.Entry(context.Background(), "abc"); err == nil {
		t.Fatal("a peer with no client must report an error")
	}
	n := newJoinNode()
	if _, ok := n.Identity(); ok {
		t.Fatal("the default build has no embedded identity")
	}
	if _, err := n.Up(nil); err == nil {
		t.Fatal("the default build must refuse to bring the node up")
	}
	if err := n.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}

// TestG3Join_StandaloneSigningLink checks a terminal join prints a link to a
// standalone signing page and never navigates a GUI window, and that a GUI join
// opens the popup without printing a link.
func TestG3Join_StandaloneSigningLink(t *testing.T) {
	var sb strings.Builder
	e := newJoinEnrollerTo("node-a.example", "https", false, &sb)
	tk, err := e.OpenEnrolment(context.Background(), joincmd.EnrolRequest{
		EntryHash: strings.Repeat("ab", 32),
		Entry:     entry.Entry{Kind: joincmd.KindNodeEnrol},
	})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if tk.Popup {
		t.Fatal("a terminal join must not open a popup")
	}
	if !tk.Pending {
		t.Fatal("a multi-user enrolment is pending")
	}
	if !strings.Contains(sb.String(), "node-a.example") {
		t.Fatalf("the terminal join must print the signing link, got %q", sb.String())
	}
	if tk.EntryHash == "" || !strings.Contains(tk.SigningURL, tk.EntryHash) {
		t.Fatal("the signing link must address the enrolment entry")
	}

	sb.Reset()
	g := newJoinEnrollerTo("node-a.example", "https", true, &sb)
	tk2, err := g.OpenEnrolment(context.Background(), joincmd.EnrolRequest{Solo: true})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !tk2.Popup {
		t.Fatal("a GUI join opens the popup")
	}
	if !tk2.Applied {
		t.Fatal("a solo enrolment is applied by the owner alone")
	}
	if strings.Contains(sb.String(), "http") {
		t.Fatalf("a GUI join must not navigate anywhere, got %q", sb.String())
	}

	if _, err := newJoinEnrollerTo("", "https", false, &sb).OpenEnrolment(context.Background(), joincmd.EnrolRequest{}); err == nil {
		t.Fatal("a join with no signing hostname must refuse")
	}
}
