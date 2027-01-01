package projection

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/genesis"
)

// G3-FX4: the projection of a voided total-loss reset (G3-25). The void
// annotation and owner card are projected, the struck reset epoch leaves no
// quorum_sets row, the old set stands, and the new node's addition shows as a
// pending quorum change; three arrival orders give one projection hash.
// Synthetic ids only.

const fx4Household = "00112233445566778899aabbccddeeff"

type fx4Allow struct{}

func (fx4Allow) Authorize(*fold.State, entry.Entry) error { return nil }

func fx4Key(tag byte) string {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{tag}, ed25519.SeedSize))
	return hex.EncodeToString(priv.Public().(ed25519.PublicKey))
}

type fx4Source map[string][]fold.LivenessCheckpoint

func (s fx4Source) Checkpoints(node string) []fold.LivenessCheckpoint { return s[node] }
func (s fx4Source) FirstCovering(string, string) (fold.LivenessCheckpoint, bool) {
	return fold.LivenessCheckpoint{}, false
}

func fx4Cover(e entry.Entry) ([]string, bool) {
	hs := append([]string{}, e.Parents...)
	if e.Admission != nil {
		hs = append(hs, e.Admission.Parents...)
	}
	return hs, true
}

const (
	fx4A byte = 0x4e
	fx4B byte = 0x62
	fx4C byte = 0x63
	fx4N byte = 0x6e
)

type fx4Log struct {
	entries     []entry.Entry
	reset, void string
	src         fx4Source
}

func fx4Scenario(t *testing.T) fx4Log {
	t.Helper()
	hash := func(e entry.Entry) string {
		h, err := entry.Hash(e)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	mk := func(signer entry.Signer, seq uint64, kind string, body any, parents ...entry.Entry) entry.Entry {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		var ps []string
		for _, p := range parents {
			ps = append(ps, hash(p))
		}
		return entry.Entry{V: 1, Kind: kind, Household: fx4Household, Signer: signer, SignerSeq: seq, Parents: ps, Body: raw}
	}
	owner := entry.Signer{Kind: entry.SignerCredential, ID: "cred-owner"}
	node := func(tag byte) entry.Signer { return entry.Signer{Kind: entry.SignerNode, ID: fx4Key(tag)} }
	sheetPub := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x53}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	g, err := genesis.Build(genesis.Body{
		Household:       fx4Household,
		Owner:           genesis.Principal{ID: "owner-1"},
		OwnerCredential: genesis.Credential{ID: "cred-owner", PubCOSE: bytes.Repeat([]byte{1}, 77), Alg: -7},
		FirstNode:       genesis.NodeRef{Key: fx4Key(fx4A), Tier: genesis.TierTrusted},
		Quorum:          []string{fx4Key(fx4A)},
		Policy:          genesis.DefaultPolicy(),
		Mode:            genesis.ModeSolo,
		Sheet:           genesis.SheetRef{Generation: 1, SignPub: sheetPub, AgeRecipient: bytes.Repeat([]byte{7}, 32)},
	})
	if err != nil {
		t.Fatal(err)
	}
	nb := mk(owner, 2, fold.KindNodeEnrol, fold.NodeEnrolBody{Key: fx4Key(fx4B), Tier: fold.TierTrusted}, g)
	nc := mk(owner, 3, fold.KindNodeEnrol, fold.NodeEnrolBody{Key: fx4Key(fx4C), Tier: fold.TierTrusted}, nb)
	ch := mk(owner, 4, fold.KindQuorumChange, fold.QuorumChangeBody{Old: []string{fx4Key(fx4A)}, New: []string{fx4Key(fx4A), fx4Key(fx4B), fx4Key(fx4C)}}, nc)
	ackA := mk(node(fx4A), 1, fold.KindQuorumAck, fold.QuorumAckBody{Change: hash(ch)}, ch)
	ackB := mk(node(fx4B), 1, fold.KindQuorumAck, fold.QuorumAckBody{Change: hash(ch)}, ackA)
	body := fold.TotalLossBody{
		NodeReplaceBody: fold.NodeReplaceBody{NewNode: "node-n", NewNodePub: fx4Key(fx4N), Tier: fold.TierTrusted, TotalLoss: true, SelfAdmission: true},
		Confirmation:    fold.TotalLossConfirmation(fold.TotalLossPhrase),
	}
	reset := mk(entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(sheetPub)}, 1, fold.KindNodeReplace, body, ackB)
	reset.Signatures = []entry.Signature{{Signer: reset.Signer, Alg: "Ed25519", Sig: []byte{1}}}
	reset.Admission = &entry.Admission{Node: fx4Key(fx4N), Parents: reset.Parents, CheckpointSeq: 1, Nonce: "fx4-n"}
	x := mk(owner, 5, fold.KindPrincipalCreate, fold.PrincipalCreateBody{ID: "agent-x", AccountType: fold.AccountAgent, Rank: fold.RankAgent, DisplayNameOpaque: "opaque-agent-x"}, ackB)
	void := mk(node(fx4C), 2, fold.KindTotalLossVoid, fold.TotalLossVoidBody{Reset: hash(reset), Member: fx4Key(fx4C)}, reset, x)
	src := fx4Source{fx4Key(fx4C): {{Node: fx4Key(fx4C), Seq: 1, Hash: "c-cp-1", Heads: []string{hash(x)}}}}
	return fx4Log{entries: []entry.Entry{g, nb, nc, ch, ackA, ackB, reset, x, void}, reset: hash(reset), void: hash(void), src: src}
}

func fx4Fold(t *testing.T, l fx4Log, order []entry.Entry) *fold.State {
	t.Helper()
	f := fold.NewFolder(fx4Allow{})
	f.SetCoverHook(fx4Cover)
	f.SetReplaceSource(l.src)
	for _, e := range order {
		if _, err := f.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	return f.State()
}

func fx4Project(t *testing.T, st *fold.State) (*DB, string) {
	t.Helper()
	db := openG3DB(t)
	if err := db.Apply(st, st.Applied); err != nil {
		t.Fatal(err)
	}
	h, err := ProjectionHash(db)
	if err != nil {
		t.Fatal(err)
	}
	return db, h
}

func TestG3FX4_TotalLossVoidProjected(t *testing.T) {
	l := fx4Scenario(t)
	st := fx4Fold(t, l, l.entries)
	if r, bad := st.Rejected[l.void]; bad {
		t.Fatalf("void refused: %s", r)
	}
	db, _ := fx4Project(t, st)
	rd := db.Reader()

	var subject, reason string
	if err := rd.QueryRow("SELECT subject, reason FROM annotations WHERE entry = ? AND kind = ?", l.void, fold.AnnotationTotalLossVoid).Scan(&subject, &reason); err != nil {
		t.Fatalf("void annotation row: %v", err)
	}
	if subject != l.reset || reason != fx4Key(fx4C) {
		t.Fatalf("void annotation: subject %q reason %q", subject, reason)
	}
	if err := rd.QueryRow("SELECT subject FROM annotations WHERE entry = ? AND kind = ?", l.reset, fold.AnnotationTotalLoss).Scan(&subject); err != nil || subject != fx4Key(fx4N) {
		t.Fatalf("total-loss annotation row: %q %v", subject, err)
	}
	if err := rd.QueryRow("SELECT subject FROM owner_cards WHERE entry = ? AND kind = ?", l.void, fold.AnnotationTotalLossVoid).Scan(&subject); err != nil || subject != l.reset {
		t.Fatalf("owner card row: %q %v", subject, err)
	}
	// The struck reset epoch leaves no quorum_sets row.
	rows, err := rd.Query("SELECT set_json FROM quorum_sets")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		n++
		if strings.Contains(s, fx4Key(fx4N)) {
			t.Fatalf("struck reset epoch projected: %s", s)
		}
	}
	rows.Close()
	if n == 0 {
		t.Fatal("no quorum_sets rows")
	}
	// The addition is a pending quorum change keyed by the reset.
	var newSet string
	var withdrawn int
	if err := rd.QueryRow("SELECT new_set, withdrawn FROM quorum_changes WHERE change_hash = ?", l.reset).Scan(&newSet, &withdrawn); err != nil {
		t.Fatalf("pending change row: %v", err)
	}
	if !strings.Contains(newSet, fx4Key(fx4N)) || withdrawn != 0 {
		t.Fatalf("pending change: %s withdrawn %d", newSet, withdrawn)
	}
}

func TestG3FX4_ResetThenVoidReplacesRows(t *testing.T) {
	// The same database first sees the reset standing, then the void: no row
	// of the struck epoch survives the second Apply.
	l := fx4Scenario(t)
	pre := fx4Fold(t, l, l.entries[:7])
	db := openG3DB(t)
	if err := db.Apply(pre, pre.Applied); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := db.Reader().QueryRow("SELECT count(*) FROM quorum_sets WHERE set_json LIKE ?", "%"+fx4Key(fx4N)+"%").Scan(&n); err != nil || n != 1 {
		t.Fatalf("reset epoch row before the void: %d %v", n, err)
	}
	st := fx4Fold(t, l, l.entries)
	if err := db.Apply(st, st.Applied); err != nil {
		t.Fatal(err)
	}
	if err := db.Reader().QueryRow("SELECT count(*) FROM quorum_sets WHERE set_json LIKE ?", "%"+fx4Key(fx4N)+"%").Scan(&n); err != nil || n != 0 {
		t.Fatalf("reset epoch row after the void: %d %v", n, err)
	}
	_, want := fx4Project(t, st)
	got, err := ProjectionHash(db)
	if err != nil || got != want {
		t.Fatalf("reprojected hash differs from a fresh projection: %v", err)
	}
}

func TestG3FX4_ThreeOrdersOneProjectionHash(t *testing.T) {
	l := fx4Scenario(t)
	n := len(l.entries)
	rev := make([]entry.Entry, n)
	for i, e := range l.entries {
		rev[n-1-i] = e
	}
	var even, odd []entry.Entry
	for i, e := range l.entries {
		if i%2 == 0 {
			even = append(even, e)
		} else {
			odd = append(odd, e)
		}
	}
	_, want := fx4Project(t, fx4Fold(t, l, l.entries))
	for k, order := range [][]entry.Entry{rev, append(even, odd...)} {
		if _, got := fx4Project(t, fx4Fold(t, l, order)); got != want {
			t.Fatalf("order %d: projection hash differs", k)
		}
	}
}

// Was a BUG test: annotations had PRIMARY KEY (entry, kind), so one
// node.replace that voids two removals (G3-24) projected as one row. Fixed in
// G3-FX5: annotations are keyed by (entry, kind, subject).
func TestG3FX4_BUGAnnotationsKeyDropsSecondRemovalVoid(t *testing.T) {
	st := fold.NewState()
	st.Annotations = []fold.AnnotationRecord{
		{Kind: fold.AnnotationRemovalVoid, Subject: "node-b", Entry: "replace-1", Reason: "member live at the covering checkpoint"},
		{Kind: fold.AnnotationRemovalVoid, Subject: "node-c", Entry: "replace-1", Reason: "member live at the covering checkpoint"},
	}
	db := openG3DB(t)
	if err := db.Apply(st, 0); err != nil {
		t.Fatal(err)
	}
	if n := g3Count(t, db, "annotations"); n != 2 {
		t.Fatalf("annotations rows %d, want 2", n)
	}
}
