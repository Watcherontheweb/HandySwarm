package netsim_test

import (
	"errors"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/netsim"
)

func g716node(t *testing.T, net *netsim.Net, id string) *netsim.Node {
	t.Helper()
	nd, err := net.Node(id)
	if err != nil {
		t.Fatalf("node %s: %v", id, err)
	}
	return nd
}

func TestG716_Clocks(t *testing.T) {
	cs := netsim.NewClocks("node-a", "node-b")
	if cs.Now("node-a") != 0 {
		t.Fatal("a fresh clock is not zero")
	}
	cs.Set("node-a", 500)
	if cs.Now("node-a") != 500 {
		t.Fatalf("after Set: %d", cs.Now("node-a"))
	}
	cs.Advance("node-a", 25)
	if cs.Now("node-a") != 525 {
		t.Fatalf("after Advance: %d", cs.Now("node-a"))
	}
	cs.Advance("node-a", -25)
	if cs.Now("node-a") != 500 {
		t.Fatalf("after negative Advance: %d", cs.Now("node-a"))
	}
	if cs.Now("node-b") != 0 {
		t.Fatal("moving node-a moved node-b")
	}
	cs.Set("node-z", 9)
	cs.Advance("node-z", 9)
	cs.Skew("node-z", 9)
	if cs.Now("node-z") != 0 || cs.Node("node-z") != nil {
		t.Fatal("an unknown id was not ignored")
	}
	c := cs.Node("node-b")
	c.Set(10)
	c.Advance(5)
	c.Skew(-3)
	if c.Now() != 12 {
		t.Fatalf("direct clock: %d", c.Now())
	}
}

func TestG716_ItemKindString(t *testing.T) {
	for k, want := range map[netsim.ItemKind]string{
		netsim.ItemEntry: "entry", netsim.ItemCheckpoint: "checkpoint", netsim.ItemPush: "push", netsim.ItemKind(42): "unknown",
	} {
		if got := k.String(); got != want {
			t.Fatalf("kind %d: %q, want %q", int(k), got, want)
		}
	}
}

func TestG716_NetAccessors(t *testing.T) {
	net := netsim.NewNet(t, "node-b", "node-a")
	ids := net.IDs()
	if len(ids) != 2 || ids[0] != "node-b" || ids[1] != "node-a" {
		t.Fatalf("IDs %v", ids)
	}
	ids[0] = "changed"
	if net.IDs()[0] != "node-b" {
		t.Fatal("IDs returned the net's own slice")
	}
	if net.Household() == "" {
		t.Fatal("empty household")
	}
	if net.Owner().ID != "owner-1" {
		t.Fatalf("owner %+v", net.Owner())
	}
	nd := g716node(t, net, "node-a")
	if nd.Sleeping() {
		t.Fatal("a new node is asleep")
	}
	if err := net.Sleep("node-a"); err != nil {
		t.Fatal(err)
	}
	if !nd.Sleeping() {
		t.Fatal("Sleep did not put the node to sleep")
	}
	if len(nd.Refusals()) != 0 {
		t.Fatal("a new node has refusals")
	}
	if net.Pending() != 0 {
		t.Fatalf("pending %d", net.Pending())
	}
	h, err := nd.Hash()
	if err != nil || h == "" {
		t.Fatalf("hash %q: %v", h, err)
	}
	nd.Folder = nil
	if _, err := nd.Hash(); !errors.Is(err, netsim.ErrNoVerifier) {
		t.Fatalf("hash without folder: %v", err)
	}
}

func TestG716_UnknownNodeErrors(t *testing.T) {
	net := netsim.NewNet(t, "node-a", "node-b")
	a := g716node(t, net, "node-a")
	if _, _, err := net.Admit("node-z", simpleEntry(net, a, "x.y", 2)); !errors.Is(err, netsim.ErrUnknownNode) {
		t.Fatalf("admit: %v", err)
	}
	if _, err := net.Checkpoint("node-z", "n"); !errors.Is(err, netsim.ErrUnknownNode) {
		t.Fatalf("checkpoint: %v", err)
	}
	if _, err := net.Enrol("node-z"); !errors.Is(err, netsim.ErrUnknownNode) {
		t.Fatalf("enrol: %v", err)
	}
	if err := net.Sleep("node-z"); !errors.Is(err, netsim.ErrUnknownNode) {
		t.Fatalf("sleep: %v", err)
	}
	if err := net.Wake("node-z"); !errors.Is(err, netsim.ErrUnknownNode) {
		t.Fatalf("wake: %v", err)
	}
	if err := net.Send("node-z", "node-a", netsim.Item{Kind: netsim.ItemPush}); !errors.Is(err, netsim.ErrUnknownNode) {
		t.Fatalf("send from unknown: %v", err)
	}
	if !strings.Contains(netsim.ErrUnknownNode.Error(), "unknown node") {
		t.Fatal("ErrUnknownNode text changed")
	}
}

func TestG716_DropRules(t *testing.T) {
	net := netsim.NewNet(t, "node-a", "node-b")
	a := g716node(t, net, "node-a")
	b := g716node(t, net, "node-b")
	net.Drop("node-a", "node-b", func(it netsim.Item) bool { return it.Kind == netsim.ItemEntry })
	if _, _, err := net.Admit("node-a", simpleEntry(net, a, "x.y", 2)); err != nil {
		t.Fatal(err)
	}
	if err := net.DeliverAll(); err != nil {
		t.Fatal(err)
	}
	if len(b.Received()) != 0 || net.Pending() != 1 {
		t.Fatalf("a dropped entry arrived: received %d pending %d", len(b.Received()), net.Pending())
	}
	if _, err := net.Checkpoint("node-a", "cp-1"); err != nil {
		t.Fatal(err)
	}
	if err := net.DeliverAll(); err != nil {
		t.Fatal(err)
	}
	if len(b.Received()) != 1 || b.Received()[0].Kind != netsim.ItemCheckpoint {
		t.Fatalf("the checkpoint did not pass the entry-only filter: %d", len(b.Received()))
	}
	net.Drop("", "", nil)
	if err := net.DeliverAll(); err != nil {
		t.Fatal(err)
	}
	if len(b.Received()) != 2 || net.Pending() != 0 {
		t.Fatalf("clearing drops: received %d pending %d", len(b.Received()), net.Pending())
	}
	net.Drop("node-a", "node-z", nil)
	net.Drop("", "node-b", nil)
	if err := net.Send("node-a", "node-b", netsim.Item{Kind: netsim.ItemPush, Push: []string{"h1"}}); err != nil {
		t.Fatal(err)
	}
	if err := net.Deliver(5); err != nil {
		t.Fatal(err)
	}
	if net.Pending() != 1 {
		t.Fatal("a drop to node-b from any sender did not hold the push")
	}
	net.Drop("", "", nil)
	if err := net.DeliverAll(); err != nil {
		t.Fatal(err)
	}
	if got := b.Received(); len(got) != 3 || got[2].Kind != netsim.ItemPush || got[2].From != "node-a" {
		t.Fatalf("push not delivered: %+v", got)
	}
}

func TestG716_SenderAsleepHoldsItems(t *testing.T) {
	net := netsim.NewNet(t, "node-a", "node-b")
	if err := net.Sleep("node-a"); err != nil {
		t.Fatal(err)
	}
	if err := net.Send("node-a", "node-b", netsim.Item{Kind: netsim.ItemPush}); err != nil {
		t.Fatal(err)
	}
	if err := net.DeliverAll(); err != nil {
		t.Fatal(err)
	}
	if net.Pending() != 1 {
		t.Fatalf("pending %d, want 1 (the item from the sleeping sender)", net.Pending())
	}
	if err := net.Wake("node-a"); err != nil {
		t.Fatal(err)
	}
	if err := net.DeliverAll(); err != nil {
		t.Fatal(err)
	}
	if net.Pending() != 0 || len(g716node(t, net, "node-b").Received()) != 1 {
		t.Fatal("the item did not arrive after the sender woke")
	}
}

type g716ErrTransport struct{ err error }

func (e g716ErrTransport) Deliver(*netsim.Net, netsim.Item) error { return e.err }

func TestG716_TransportRefusalKeepsItemPending(t *testing.T) {
	net := netsim.NewNet(t, "node-a", "node-b")
	boom := errors.New("transport refused")
	net.SetTransport(nil)
	net.SetTransport(g716ErrTransport{boom})
	if err := net.Send("node-a", "node-b", netsim.Item{Kind: netsim.ItemPush}); err != nil {
		t.Fatal(err)
	}
	if err := net.DeliverAll(); !errors.Is(err, boom) {
		t.Fatalf("deliver: %v", err)
	}
	if net.Pending() != 1 {
		t.Fatal("a refused item left the queue")
	}
	net.SetTransport(netsim.DirectTransport{})
	if err := net.DeliverAll(); err != nil {
		t.Fatal(err)
	}
	if net.Pending() != 0 {
		t.Fatal("the item was not delivered by the direct transport")
	}
}

func TestG716_DirectTransportRefusals(t *testing.T) {
	net := netsim.NewNet(t, "node-a", "node-b")
	a := g716node(t, net, "node-a")
	unsigned := simpleEntry(net, a, "x.y", 2)
	if err := net.Send("node-a", "node-b", netsim.Item{Kind: netsim.ItemEntry, Entry: unsigned}); err != nil {
		t.Fatal(err)
	}
	foreign := simpleEntry(net, a, "x.z", 3)
	foreign.Signatures = []entry.Signature{{Signer: entry.Signer{Kind: entry.SignerNode, ID: "node-zz"}}}
	if err := net.Send("node-a", "node-b", netsim.Item{Kind: netsim.ItemEntry, Entry: foreign}); err != nil {
		t.Fatal(err)
	}
	sheet := simpleEntry(net, a, "x.w", 4)
	sheet.Signatures = []entry.Signature{{Signer: entry.Signer{Kind: entry.SignerSheet, ID: "sheet"}}}
	if err := net.Send("node-a", "node-b", netsim.Item{Kind: netsim.ItemEntry, Entry: sheet}); err != nil {
		t.Fatal(err)
	}
	if err := net.Send("node-a", "node-b", netsim.Item{Kind: netsim.ItemKind(77)}); err != nil {
		t.Fatal(err)
	}
	err := net.DeliverAll()
	if err == nil || !strings.Contains(err.Error(), "netsim:") {
		t.Fatalf("deliver: %v", err)
	}
	if net.Pending() != 4 {
		t.Fatalf("pending %d, want 4 refused items", net.Pending())
	}
	if len(g716node(t, net, "node-b").Received()) != 0 {
		t.Fatal("a refused item was recorded as received")
	}
}

type g716Refuse struct{ permissive bool }

func (r g716Refuse) Authorize(*fold.State, entry.Entry) error {
	if r.permissive {
		return nil
	}
	return errors.New("g716 refused")
}

func TestG716_SetVerifierBeforeBuild(t *testing.T) {
	net := netsim.NewNet(t, "node-a", "node-b")
	net.SetVerifier(g716Refuse{permissive: true})
	a := g716node(t, net, "node-a")
	if _, _, err := net.Admit("node-a", simpleEntry(net, a, "x.y", 2)); err != nil {
		t.Fatal(err)
	}
	if err := net.DeliverAll(); err != nil {
		t.Fatal(err)
	}
	for _, id := range net.IDs() {
		if n := len(g716node(t, net, id).Refusals()); n != 0 {
			t.Fatalf("%s recorded %d refusals with a permissive verifier", id, n)
		}
	}
}

func TestG716_ThreeNodeWithProjection(t *testing.T) {
	calls := 0
	netsim.ThreeNode(t, func(net *netsim.Net) {
		calls++
		net.SetProjection(func(st *fold.State) string { h, _ := st.Hash(); return h })
		for i, id := range []string{"node-b", "node-c"} {
			if _, err := net.Enrol(id); err != nil {
				t.Fatalf("enrol %s: %v", id, err)
			}
			nd := g716node(t, net, id)
			if _, _, err := net.Admit(id, simpleEntry(net, nd, "x.y", uint64(10+i))); err != nil {
				t.Fatalf("admit at %s: %v", id, err)
			}
		}
	})
	if calls != 3 {
		t.Fatalf("build ran %d times, want 3", calls)
	}
	netsim.ThreeNode(t, func(net *netsim.Net) {
		if _, err := net.Checkpoint("node-a", "cp"); err != nil {
			t.Fatal(err)
		}
	})
}
