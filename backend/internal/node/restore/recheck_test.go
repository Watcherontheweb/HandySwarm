package restore

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
)

// G3-27b tests: the banner and the high-risk refusal lift only through a
// signed owner.recheck applied by the fold.

func rsRecheck(t *testing.T, g entry.Entry, heads ...string) entry.Entry {
	t.Helper()
	gh, err := entry.Hash(g)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(fold.OwnerRecheckBody{Heads: heads})
	if err != nil {
		t.Fatal(err)
	}
	e := entry.Entry{V: g.V, Kind: fold.KindOwnerRecheck, Household: g.Household, Signer: g.Signer, SignerSeq: 2, PrevSignerHash: gh, Parents: []string{gh}, Body: b}
	if err := entry.SignEd25519(&e, g.Signer, rsOwner); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestG3Restore_OwnerRecheckEntryLiftsBanner(t *testing.T) {
	g, v := rsGenesis(t)
	gh, _ := entry.Hash(g)
	restored, err := FromPeer(fakePeer{[]entry.Entry{g}}, v)
	if err != nil {
		t.Fatal(err)
	}
	gate := NewGate(restored, []string{gh}, nil, true)
	if !gate.BannerMayHaveLostRevocations() || gate.HighRiskAllowed() {
		t.Fatal("restored solo node starts without the banner or with high risk")
	}
	gate.Observe(restored)
	if !gate.BannerMayHaveLostRevocations() || gate.HighRiskAllowed() {
		t.Fatal("observing the restored state alone lifted the restriction")
	}
	st, err := fold.Fold([]entry.Entry{g, rsRecheck(t, g, gh)}, v)
	if err != nil {
		t.Fatal(err)
	}
	gate.Observe(st)
	if gate.BannerMayHaveLostRevocations() || !gate.HighRiskAllowed() {
		t.Fatal("a signed owner.recheck covering the restored heads did not lift the restriction")
	}
}

func TestG3Restore_RecheckOfOtherHeadsKeepsBanner(t *testing.T) {
	g, v := rsGenesis(t)
	gh, _ := entry.Hash(g)
	st, err := fold.Fold([]entry.Entry{g, rsRecheck(t, g, gh)}, v)
	if err != nil {
		t.Fatal(err)
	}
	gate := NewGate(st, []string{gh, "h-later"}, nil, true)
	gate.Observe(st)
	if !gate.BannerMayHaveLostRevocations() || gate.HighRiskAllowed() {
		t.Fatal("a re-check that does not cover every restored head lifted the restriction")
	}
}

func TestG3Restore_NoUnsignedLiftInProduction(t *testing.T) {
	src, err := os.ReadFile("restore.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), "OwnerRechecked") {
		t.Fatal("restore.go still has an unsigned way to lift the banner; it belongs in a _test.go hook")
	}
}

// D66: a re-check naming a head outside its causal past is rejected and the
// restored-solo restriction stays.
func TestG3Restore_RecheckNamingUnseenHeadKeepsBanner(t *testing.T) {
	g, v := rsGenesis(t)
	gh, _ := entry.Hash(g)
	st, err := fold.Fold([]entry.Entry{g, rsRecheck(t, g, gh, "unseen-head")}, v)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(st.OwnerRechecks()); n != 0 {
		t.Fatalf("a re-check naming an unseen head was recorded (%d)", n)
	}
	gate := NewGate(st, []string{gh}, nil, true)
	gate.Observe(st)
	if !gate.BannerMayHaveLostRevocations() || gate.HighRiskAllowed() {
		t.Fatal("a re-check naming a head outside its causal past lifted the restriction")
	}
}
