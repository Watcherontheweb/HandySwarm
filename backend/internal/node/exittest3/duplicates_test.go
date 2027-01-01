package exittest3

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/fold/foldtest"
	"skeinworks/shim/internal/node/genesis"
)

// G3-20 exit tests: duplicate anchoring by quorum majority. The fold cannot
// be driven with owner-signed duplicates through netsim (its owner key is
// private to the net), so these run at fold level, the D12 pattern: each of
// three nodes folds its own shuffled arrival order with its own copy of the
// checkpoint chains, foldtest.Determinism adds three shuffles and a rebuild,
// and all of them must agree. Synthetic ids only.

const (
	dupHousehold = "00112233445566778899aabbccddeeff"
	dupOwner     = "owner-1"
	dupCred      = "cred-owner-1"
)

type dupAllow struct{}

func (dupAllow) Authorize(*fold.State, entry.Entry) error { return nil }

func dupKey(tag byte) string {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{tag}, ed25519.SeedSize))
	return hex.EncodeToString(priv.Public().(ed25519.PublicKey))
}

func dupHash(t *testing.T, e entry.Entry) string {
	t.Helper()
	h, err := entry.Hash(e)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func dupEntry(t *testing.T, signer entry.Signer, seq uint64, kind string, body any, parents ...entry.Entry) entry.Entry {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	var ps []string
	for _, p := range parents {
		ps = append(ps, dupHash(t, p))
	}
	return entry.Entry{V: 1, Kind: kind, Household: dupHousehold, Signer: signer, SignerSeq: seq, Parents: ps, Body: raw}
}

func byOwner(t *testing.T, seq uint64, kind string, body any, parents ...entry.Entry) entry.Entry {
	return dupEntry(t, entry.Signer{Kind: entry.SignerCredential, ID: dupCred}, seq, kind, body, parents...)
}

func byNode(t *testing.T, tag byte, seq uint64, kind string, body any, parents ...entry.Entry) entry.Entry {
	return dupEntry(t, entry.Signer{Kind: entry.SignerNode, ID: dupKey(tag)}, seq, kind, body, parents...)
}

const (
	nodeA byte = 0x4e
	nodeB byte = 0x62
	nodeC byte = 0x63
)

// dupScenario is genesis (quorum node-a), nodes b and c enrolled trusted, and
// a quorum change to {a,b,c} that switched; then two duplicate pairs of the
// owner's signer slots 7 and 8 made in two partitions.
type dupScenario struct {
	log        []entry.Entry
	x, y, z, w entry.Entry
	switched   *fold.State
	epochs     []fold.QuorumEpoch
	headsAt    entry.Entry
}

func newDupScenario(t *testing.T) dupScenario {
	t.Helper()
	sheet := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x53}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	g, err := genesis.Build(genesis.Body{
		Household:       dupHousehold,
		Owner:           genesis.Principal{ID: dupOwner},
		OwnerCredential: genesis.Credential{ID: dupCred, PubCOSE: bytes.Repeat([]byte{1}, 77), Alg: -7},
		FirstNode:       genesis.NodeRef{Key: dupKey(nodeA), Tier: genesis.TierTrusted},
		Quorum:          []string{dupKey(nodeA)},
		Policy:          genesis.DefaultPolicy(),
		Mode:            genesis.ModeSolo,
		Sheet:           genesis.SheetRef{Generation: 1, SignPub: sheet, AgeRecipient: bytes.Repeat([]byte{7}, 32)},
	})
	if err != nil {
		t.Fatal(err)
	}
	nb := byOwner(t, 2, fold.KindNodeEnrol, fold.NodeEnrolBody{Key: dupKey(nodeB), Tier: fold.TierTrusted}, g)
	nc := byOwner(t, 3, fold.KindNodeEnrol, fold.NodeEnrolBody{Key: dupKey(nodeC), Tier: fold.TierTrusted}, nb)
	ch := byOwner(t, 4, fold.KindQuorumChange, fold.QuorumChangeBody{Old: []string{dupKey(nodeA)}, New: []string{dupKey(nodeA), dupKey(nodeB), dupKey(nodeC)}}, nc)
	ackA := byNode(t, nodeA, 1, fold.KindQuorumAck, fold.QuorumAckBody{Change: dupHash(t, ch)}, ch)
	ackB := byNode(t, nodeB, 1, fold.KindQuorumAck, fold.QuorumAckBody{Change: dupHash(t, ch)}, ackA)
	create := func(seq uint64, id string) entry.Entry {
		return byOwner(t, seq, fold.KindPrincipalCreate, fold.PrincipalCreateBody{ID: id, AccountType: fold.AccountAgent, Rank: fold.RankAgent, DisplayNameOpaque: "opaque-" + id}, ackB)
	}
	s := dupScenario{x: create(7, "agent-x"), y: create(7, "agent-y"), z: create(8, "agent-z"), w: create(8, "agent-w"), headsAt: ackB}
	prefix := []entry.Entry{g, nb, nc, ch, ackA, ackB}
	st, err := fold.Fold(prefix, dupAllow{})
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Quorum) != 3 {
		t.Fatalf("quorum did not switch: %v", st.Quorum)
	}
	s.switched = st
	s.epochs = fold.QuorumEpochs(st)
	s.log = append(prefix, s.x, s.y, s.z, s.w)
	return s
}

func dupCP(t *testing.T, seq uint64, es ...entry.Entry) fold.AnchorCheckpoint {
	var hs []string
	for _, e := range es {
		hs = append(hs, dupHash(t, e))
	}
	return fold.AnchorCheckpoint{Seq: seq, Heads: hs}
}

// chains: partition {a,b} saw x and z first, partition {c} saw y and w;
// after healing every node covers everything.
func (s dupScenario) chains(t *testing.T) map[string][]fold.AnchorCheckpoint {
	all := []entry.Entry{s.x, s.y, s.z, s.w}
	return map[string][]fold.AnchorCheckpoint{
		dupKey(nodeA): {dupCP(t, 1, s.x, s.z), dupCP(t, 2, all...)},
		dupKey(nodeB): {dupCP(t, 1, s.x), dupCP(t, 2, all...)},
		dupKey(nodeC): {dupCP(t, 1, s.y, s.z), dupCP(t, 2, all...)},
	}
}

// orders are the three nodes' arrival orders of the same log.
func dupOrders(log []entry.Entry) [][]entry.Entry {
	n := len(log)
	rev := make([]entry.Entry, n)
	for i, e := range log {
		rev[n-1-i] = e
	}
	rot := append(append([]entry.Entry{}, log[n/2:]...), log[:n/2]...)
	return [][]entry.Entry{log, rev, rot}
}

func foldEach(t *testing.T, orders [][]entry.Entry, chains map[string][]fold.AnchorCheckpoint, epochs []fold.QuorumEpoch, faults map[string]uint64) (string, *fold.State, *fold.Resolution) {
	t.Helper()
	var want string
	var st *fold.State
	var res0 *fold.Resolution
	for i, order := range orders {
		res, err := fold.ResolveMulti(order, chains, epochs, faults)
		if err != nil {
			t.Fatal(err)
		}
		newF := func() *fold.Folder { return fold.NewFolder(&fold.Guard{Inner: dupAllow{}, Res: res}) }
		got := foldtest.Determinism(t, order, newF)
		f := newF()
		for _, e := range order {
			_, _ = f.Add(e)
		}
		if rb, err := f.Rebuild().Hash(); err != nil || rb != got {
			t.Fatalf("node %d: rebuild differs (%v)", i, err)
		}
		if i == 0 {
			want, st, res0 = got, f.State(), res
		} else if got != want {
			t.Fatalf("node %d disagrees", i)
		}
	}
	return want, st, res0
}

func TestG3Exit_PartitionsConverge(t *testing.T) {
	s := newDupScenario(t)
	_, st, res := foldEach(t, dupOrders(s.log), s.chains(t), s.epochs, nil)
	if len(res.Groups) != 2 {
		t.Fatalf("groups: %+v", res.Groups)
	}
	// x: votes a and b (two of three); y: c only.
	if st.Principals["agent-x"] == nil || st.Principals["agent-y"] != nil {
		t.Fatal("pair 7: the majority copy must apply alone")
	}
	// z: votes a and c; w: none (b's first covering checkpoint holds both).
	// Slot 8 is after the owner's slot-7 duplicate, so the owner is frozen
	// there (Gate 2 rule) and the pair is checked by its anchoring.
	if got := anchoredOf(t, res, s.z); got != dupHash(t, s.z) {
		t.Fatalf("pair 8 anchored %q", got)
	}
}

func TestG3Exit_LateFaultAnnotation(t *testing.T) {
	s := newDupScenario(t)
	chains := s.chains(t)
	before, err := fold.ResolveMulti(s.log, chains, s.epochs, nil)
	if err != nil {
		t.Fatal(err)
	}
	// node-b turns out to have equivocated from its seq 1: its vote for x goes.
	faults := map[string]uint64{dupKey(nodeB): 1}
	var need []fold.ReanchorBody
	for i, order := range dupOrders(s.log) {
		after, err := fold.ResolveMulti(order, chains, s.epochs, faults)
		if err != nil {
			t.Fatal(err)
		}
		got := fold.NeededReanchors(order, before, after)
		if i == 0 {
			need = got
		} else if len(got) != len(need) || (len(got) > 0 && got[0] != need[0]) {
			t.Fatalf("node %d computes different reanchors: %+v", i, got)
		}
	}
	// Only pair 7 changes; pair 8 (anchored by a and c) stays as it was.
	if len(need) != 1 || need[0].Old != dupHash(t, s.x) || need[0].New != "" {
		t.Fatalf("reanchors: %+v", need)
	}
	rec := byNode(t, nodeA, 2, fold.KindAnnotationReanchor, need[0], s.x, s.y, s.z, s.w)
	log := append(append([]entry.Entry{}, s.log...), rec)
	_, st, _ := foldEach(t, dupOrders(log), chains, s.epochs, faults)
	if _, bad := st.Rejected[dupHash(t, rec)]; bad {
		t.Fatalf("annotation refused: %v", st.Rejected[dupHash(t, rec)])
	}
	if len(st.Annotations) != 1 || len(st.OwnerCards) != 1 || st.OwnerCards[0].Subject != need[0].Pair {
		t.Fatalf("annotation %+v cards %+v", st.Annotations, st.OwnerCards)
	}
	if st.Principals["agent-x"] != nil || st.Principals["agent-y"] != nil {
		t.Fatal("after the late fault pair 7 applies neither copy")
	}
	if got := anchoredOf(t, mustResolve(t, log, chains, s.epochs, faults), s.z); got != dupHash(t, s.z) {
		t.Fatalf("pair 8 changed: %q", got)
	}
	if again := fold.NeededReanchors(log, before, mustResolve(t, log, chains, s.epochs, faults)); len(again) != 0 {
		t.Fatalf("recorded reanchor needed again: %+v", again)
	}
}

func mustResolve(t *testing.T, log []entry.Entry, chains map[string][]fold.AnchorCheckpoint, epochs []fold.QuorumEpoch, faults map[string]uint64) *fold.Resolution {
	t.Helper()
	r, err := fold.ResolveMulti(log, chains, epochs, faults)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// anchoredOf returns the anchored copy of the group holding e.
func anchoredOf(t *testing.T, res *fold.Resolution, e entry.Entry) string {
	t.Helper()
	h := dupHash(t, e)
	for _, g := range res.Groups {
		for _, x := range g.Hashes {
			if x == h {
				return g.Anchored
			}
		}
	}
	t.Fatal("no group holds the entry")
	return ""
}
