package exittest3

import (
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/netsim"
	"skeinworks/shim/internal/node/restore"
)

// G3-27 exit test: a solo node restored from a peer copy re-verifies the log
// from genesis, then refuses high-risk actions and shows the "may have lost
// revocations" banner until a witness supplies heads that dominate its own.

type rsAllow struct{}

func (rsAllow) Authorize(*fold.State, entry.Entry) error { return nil }

type rsPeer struct{ es []entry.Entry }

func (p rsPeer) PullLog() ([]entry.Entry, error) { return p.es, nil }

func TestG3Exit_RestoredSoloWaitsForWitness(t *testing.T) {
	runs := 0
	ThreeNodeSolo(t, func(n *netsim.Net) {
		runs++
		for _, id := range n.IDs() {
			if _, err := n.Enrol(id); err != nil {
				t.Fatalf("enrol %s: %v", id, err)
			}
		}
		if err := n.DeliverAll(); err != nil {
			t.Fatalf("deliver: %v", err)
		}
		src, err := n.Node(n.IDs()[0])
		if err != nil {
			t.Fatal(err)
		}
		es, err := src.Log.All()
		if err != nil {
			t.Fatal(err)
		}
		heads, err := src.Log.Heads()
		if err != nil {
			t.Fatal(err)
		}
		st, err := restore.FromPeer(rsPeer{es}, rsAllow{})
		if err != nil {
			t.Fatalf("restore from peer: %v", err)
		}
		want, _ := src.Hash()
		if got, _ := st.Hash(); src.Folder != nil && got != want {
			t.Fatal("the restored fold differs from the peer's")
		}
		g := restore.NewGate(st, heads, nil, true)
		if g.HighRiskAllowed() || !g.BannerMayHaveLostRevocations() {
			t.Fatal("a restored solo node allowed high risk or hid the banner before a witness")
		}
		g.Witness(heads)
		if !g.HighRiskAllowed() || g.BannerMayHaveLostRevocations() {
			t.Fatal("a dominating witness did not lift the solo gate")
		}
	})
	if runs == 0 {
		t.Fatal("the solo fixture never ran")
	}
}
