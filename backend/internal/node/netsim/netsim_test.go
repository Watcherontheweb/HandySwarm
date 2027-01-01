package netsim_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/netsim"
)

func TestG3Netsim_ThreeNodesConverge(t *testing.T) {
	net := netsim.NewNet(t, "node-a", "node-b", "node-c")
	if _, err := net.Enrol("node-b"); err != nil {
		t.Fatalf("enrol node-b: %v", err)
	}
	if _, err := net.Enrol("node-c"); err != nil {
		t.Fatalf("enrol node-c: %v", err)
	}
	a, err := net.Node("node-a")
	if err != nil {
		t.Fatal(err)
	}
	b, err := net.Node("node-b")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := net.Admit("node-a", simpleEntry(net, a, "node-a", 3)); err != nil {
		t.Fatalf("admit at node-a: %v", err)
	}
	if _, _, err := net.Admit("node-b", simpleEntry(net, b, "node-b", 3)); err != nil {
		t.Fatalf("admit at node-b: %v", err)
	}
	if err := net.DeliverShuffled(1); err != nil {
		t.Fatalf("deliver: %v", err)
	}
	var want string
	for _, id := range net.IDs() {
		nd, err := net.Node(id)
		if err != nil {
			t.Fatal(err)
		}
		got, err := nd.Hash()
		if err != nil {
			t.Fatalf("%s hash: %v", id, err)
		}
		if want == "" {
			want = got
		} else if got != want {
			t.Fatalf("%s hash differs from the first node", id)
		}
	}
}

func TestG3Netsim_SleepHoldsItems(t *testing.T) {
	net := netsim.NewNet(t, "node-a", "node-b")
	a, err := net.Node("node-a")
	if err != nil {
		t.Fatal(err)
	}
	if err := net.Sleep("node-b"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := net.Admit("node-a", simpleEntry(net, a, "node-a", 2)); err != nil {
		t.Fatalf("admit: %v", err)
	}
	if err := net.DeliverAll(); err != nil {
		t.Fatalf("deliver: %v", err)
	}
	b, err := net.Node("node-b")
	if err != nil {
		t.Fatal(err)
	}
	if n := len(b.Received()); n != 0 {
		t.Fatalf("a sleeping node received %d items", n)
	}
	if err := net.Wake("node-b"); err != nil {
		t.Fatal(err)
	}
	if err := net.DeliverAll(); err != nil {
		t.Fatalf("deliver after wake: %v", err)
	}
	if n := len(b.Received()); n == 0 {
		t.Fatal("the node did not catch up after waking")
	}
}

func TestG3Netsim_PartitionAndHeal(t *testing.T) {
	net := netsim.NewNet(t, "node-a", "node-b")
	a, err := net.Node("node-a")
	if err != nil {
		t.Fatal(err)
	}
	b, err := net.Node("node-b")
	if err != nil {
		t.Fatal(err)
	}
	net.Partition([]string{"node-a"}, []string{"node-b"})
	if _, _, err := net.Admit("node-a", simpleEntry(net, a, "node-a", 2)); err != nil {
		t.Fatalf("admit: %v", err)
	}
	if err := net.DeliverAll(); err != nil {
		t.Fatalf("deliver: %v", err)
	}
	if len(b.Received()) != 0 {
		t.Fatal("an item crossed the partition")
	}
	net.Heal()
	if err := net.DeliverAll(); err != nil {
		t.Fatalf("deliver after heal: %v", err)
	}
	if len(b.Received()) == 0 {
		t.Fatal("the item did not arrive after the heal")
	}
}

func TestG3Netsim_NoWallClock(t *testing.T) {
	_, this, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate the test file")
	}
	dir := filepath.Dir(this)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	// The needles are built by concatenation so that this test file does not
	// itself contain the forbidden source text it greps for.
	bad := []string{
		"time." + "Now",
		"time." + "Sleep",
		"time." + "After",
		"go " + "func",
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		src := string(raw)
		for _, needle := range bad {
			if strings.Contains(src, needle) {
				t.Fatalf("%s contains %q", e.Name(), needle)
			}
		}
	}
}

func TestG3Netsim_SkewIsPerNode(t *testing.T) {
	net := netsim.NewNet(t, "node-a", "node-b")
	net.Clocks().Skew("node-b", 1000)
	if _, err := net.Checkpoint("node-a", "nonce-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := net.Checkpoint("node-b", "nonce-b"); err != nil {
		t.Fatal(err)
	}
	if err := net.DeliverAll(); err != nil {
		t.Fatal(err)
	}
	b, err := net.Node("node-b")
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range b.Received() {
		if it.Kind != netsim.ItemCheckpoint {
			continue
		}
		if it.From == "node-b" && net.Clocks().Now("node-b") != 1000 {
			t.Fatal("the skewed node's clock did not move")
		}
	}
}

func TestG3Netsim_UnknownNode(t *testing.T) {
	net := netsim.NewNet(t, "node-a")
	if _, err := net.Node("node-z"); err == nil {
		t.Fatal("an unknown node id was accepted")
	}
	if err := net.Send("node-a", "node-z", netsim.Item{Kind: netsim.ItemPush}); err == nil {
		t.Fatal("a send to an unknown node was accepted")
	}
}

func simpleEntry(net *netsim.Net, nd *netsim.Node, kind string, seq uint64) entry.Entry {
	return entry.Entry{
		V:         1,
		Kind:      kind,
		Household: net.Household(),
		Signer:    net.Owner(),
		SignerSeq: seq,
		Parents:   []string{},
		Body:      []byte(`{}`),
	}
}
