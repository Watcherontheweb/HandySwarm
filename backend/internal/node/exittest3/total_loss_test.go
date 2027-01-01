package exittest3

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"sort"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/fold/foldtest"
)

// G3-25 exit test: a false total-loss reset made on an offline copy is voided
// as a whole when an old member syncs and its own checkpoints show it was
// live. Fold level (the D34 pattern): each node folds its own arrival order
// with the same stored checkpoints, foldtest.Determinism adds three shuffles
// and a rebuild, and all must agree. Synthetic ids only.

const nodeN byte = 0x6e

// tlSource is the stored checkpoints every node holds.
type tlSource map[string][]fold.LivenessCheckpoint

func (s tlSource) Checkpoints(node string) []fold.LivenessCheckpoint { return s[node] }

func (s tlSource) FirstCovering(string, string) (fold.LivenessCheckpoint, bool) {
	return fold.LivenessCheckpoint{}, false
}

func tlCover(e entry.Entry) ([]string, bool) {
	hs := append([]string{}, e.Parents...)
	if e.Admission != nil {
		hs = append(hs, e.Admission.Parents...)
	}
	return hs, true
}

func TestG3Exit_FalseTotalLossVoided(t *testing.T) {
	s := newDupScenario(t)
	base := append([]entry.Entry{}, s.log[:6]...) // quorum {a,b,c} switched
	tip := base[len(base)-1]

	// The offline copy: the owner confirms a total loss and node-n alone
	// becomes the quorum.
	body := fold.TotalLossBody{
		NodeReplaceBody: fold.NodeReplaceBody{NewNode: "node-n", NewNodePub: dupKey(nodeN), Tier: fold.TierTrusted, TotalLoss: true, SelfAdmission: true},
		Confirmation:    fold.TotalLossConfirmation(fold.TotalLossPhrase),
	}
	sheet := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x53}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	reset := dupEntry(t, entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(sheet)}, 1, fold.KindNodeReplace, body, tip)
	reset.Signatures = []entry.Signature{{Signer: reset.Signer, Alg: "Ed25519", Sig: []byte{1}}}
	reset.Admission = &entry.Admission{Node: dupKey(nodeN), Parents: reset.Parents, CheckpointSeq: 1, Nonce: "tl-n"}

	// Meanwhile node-c was live: it carried on and checkpointed that.
	x := byOwner(t, 5, fold.KindPrincipalCreate, fold.PrincipalCreateBody{ID: "agent-x", AccountType: fold.AccountAgent, Rank: fold.RankAgent, DisplayNameOpaque: "opaque-agent-x"}, tip)
	src := tlSource{dupKey(nodeC): {{Node: dupKey(nodeC), Seq: 1, Hash: "c-cp-1", Heads: []string{dupHash(t, x)}}}}

	newF := func() *fold.Folder {
		f := fold.NewFolder(dupAllow{})
		f.SetCoverHook(tlCover)
		f.SetReplaceSource(src)
		return f
	}
	fold1 := func(es []entry.Entry) *fold.State {
		f := newF()
		for _, e := range es {
			if _, err := f.Add(e); err != nil {
				t.Fatal(err)
			}
		}
		return f.State()
	}

	// Before node-c syncs, the reset stands on the copy.
	pre := append(append([]entry.Entry{}, base...), reset)
	if st := fold1(pre); len(st.Quorum) != 1 || st.Quorum[0] != dupKey(nodeN) {
		t.Fatalf("reset quorum %v", st.Quorum)
	}
	// node-c syncs: every node computes the same void from the stored
	// checkpoints, and node-c records it.
	synced := fold1(append(pre, x))
	need := fold.NeededTotalLossVoids(synced, src)
	if len(need) != 1 || need[0].Member != dupKey(nodeC) {
		t.Fatalf("needed voids: %+v", need)
	}
	void := byNode(t, nodeC, 2, fold.KindTotalLossVoid, need[0], reset, x)
	all := append(append([]entry.Entry{}, pre...), x, void)
	foldtest.Determinism(t, all, newF)

	st := fold1(all)
	old := []string{dupKey(nodeA), dupKey(nodeB), dupKey(nodeC)}
	sort.Strings(old)
	got := append([]string{}, st.Quorum...)
	sort.Strings(got)
	if strings.Join(got, ",") != strings.Join(old, ",") {
		t.Fatalf("quorum after void %v, want the old set", got)
	}
	if qc := st.QuorumChange; qc == nil || qc.ChangeHash != dupHash(t, reset) || len(qc.New) != 4 {
		t.Fatalf("the quorum addition is not a pending change: %+v", qc)
	}
	voided, card := false, false
	for _, a := range st.Annotations {
		voided = voided || (a.Kind == fold.AnnotationTotalLossVoid && a.Subject == dupHash(t, reset))
	}
	for _, c := range st.OwnerCards {
		card = card || (c.Kind == fold.AnnotationTotalLossVoid && c.Subject == dupHash(t, reset))
	}
	if !voided || !card {
		t.Fatalf("void annotation %v, owner card %v", voided, card)
	}
	if n := st.Nodes[dupKey(nodeN)]; n == nil || n.Status != "" {
		t.Fatalf("the new node's enrolment stays: %+v", n)
	}
}
