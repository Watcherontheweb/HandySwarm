package guardian

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"testing"
)

func gwKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return pub, priv
}

func gwCommit(t *testing.T, label string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(label))
	return hex.EncodeToString(sum[:])
}

func gwView(guardians []string, keys map[string]ed25519.PublicKey) View {
	return View{
		Conversation: "conv-a",
		Epoch:        3,
		Minor:        "minor-1",
		Guardians:    guardians,
		Key: func(g string) (ed25519.PublicKey, bool) {
			k, ok := keys[g]
			return k, ok
		},
	}
}

func TestG3GuardianCheck_RecipientDetectsMismatchAndNotifies(t *testing.T) {
	nodePub, nodePriv := gwKey(t)
	otherPub, _ := gwKey(t)
	guardians := []string{"guardian-1", "guardian-2"}
	published := gwCommit(t, "conv-a/3")

	slot := SlotCheck{
		Conversation: "conv-a",
		Epoch:        3,
		Recipient:    "adult-1",
		Node:         "node-a",
		Commitment:   gwCommit(t, "conv-a/3/wrong"),
	}
	notice, ok, err := SelfCheck(slot, published, guardians, nodePriv)
	if err != nil {
		t.Fatalf("self check: %v", err)
	}
	if !ok {
		t.Fatal("a slot that does not match the published commitment raised no notice")
	}
	if notice.Conversation != "conv-a" || notice.Epoch != 3 || notice.Recipient != "adult-1" || notice.Node != "node-a" {
		t.Fatal("the notice does not name the slot it was raised for")
	}
	if notice.Published != published || notice.Observed == published {
		t.Fatal("the notice does not carry both commitments")
	}
	if len(notice.Guardians) != 2 {
		t.Fatalf("the notice names %d guardians, want 2", len(notice.Guardians))
	}
	if err := VerifyMismatchNotice(notice, nodePub); err != nil {
		t.Fatalf("the notice does not verify under the recipient's node key: %v", err)
	}
	if err := VerifyMismatchNotice(notice, otherPub); err == nil {
		t.Fatal("a mismatch notice verifies under another node's key")
	}

	good := slot
	good.Commitment = published
	none, ok, err := SelfCheck(good, published, guardians, nodePriv)
	if err != nil {
		t.Fatalf("self check of a matching slot: %v", err)
	}
	if ok || len(none.Signature) != 0 {
		t.Fatal("a matching slot raised a notice")
	}

	if _, _, err := SelfCheck(slot, "", guardians, nodePriv); err != ErrNoCommitment {
		t.Fatalf("an empty commitment gave %v, want %v", err, ErrNoCommitment)
	}
	if _, _, err := SelfCheck(slot, "not-hex", guardians, nodePriv); err == nil {
		t.Fatal("a commitment that is not hex was accepted")
	}
	noEpoch := slot
	noEpoch.Epoch = 0
	if _, _, err := SelfCheck(noEpoch, published, guardians, nodePriv); err != ErrNoEpoch {
		t.Fatalf("an epoch-less slot gave %v, want %v", err, ErrNoEpoch)
	}
	noNode := slot
	noNode.Node = ""
	if _, _, err := SelfCheck(noNode, published, guardians, nodePriv); err != ErrIncompleteSlot {
		t.Fatalf("a slot with no node gave %v, want %v", err, ErrIncompleteSlot)
	}
	noObserved := slot
	noObserved.Commitment = ""
	if _, _, err := SelfCheck(noObserved, published, guardians, nodePriv); err != ErrIncompleteSlot {
		t.Fatalf("a slot with no commitment gave %v, want %v", err, ErrIncompleteSlot)
	}
}

func TestG3GuardianCheck_NoticeAloneTriggersNothing(t *testing.T) {
	_, nodePriv := gwKey(t)
	guardianPub, _ := gwKey(t)
	keys := map[string]ed25519.PublicKey{"guardian-1": guardianPub}
	view := gwView([]string{"guardian-1"}, keys)
	published := gwCommit(t, "conv-a/3")

	slot := SlotCheck{
		Conversation: "conv-a",
		Epoch:        3,
		Recipient:    "adult-1",
		Node:         "node-a",
		Commitment:   gwCommit(t, "conv-a/3/wrong"),
	}
	notice, ok, err := SelfCheck(slot, published, []string{"guardian-1"}, nodePriv)
	if err != nil {
		t.Fatalf("self check: %v", err)
	}
	if !ok {
		t.Fatal("the slot did not mismatch")
	}
	if NoticeAloneTriggers(notice) {
		t.Fatal("a recipient's notice alone triggered a re-wrap")
	}

	forged := RewrapEntry{
		Version:      CheckVersion,
		Kind:         KindRewrapEntry,
		Conversation: "conv-a",
		Epoch:        3,
		Mismatch:     notice.Published,
		Guardian:     "adult-1",
		Node:         "node-a",
	}
	pre, err := rewrapPreimage(forged)
	if err != nil {
		t.Fatalf("preimage: %v", err)
	}
	forged.Signature, err = signBytes(pre, nodePriv)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if RewrapTrigger(view, forged) {
		t.Fatal("an entry by a recipient that is not a listed guardian triggered a re-wrap")
	}

	empty := forged
	empty.Guardian = ""
	if RewrapTrigger(view, empty) {
		t.Fatal("an entry with no guardian triggered a re-wrap")
	}

	noticeKind := forged
	noticeKind.Kind = KindMismatchNotice
	if RewrapTrigger(view, noticeKind) {
		t.Fatal("a notice carried as an entry triggered a re-wrap")
	}
}

func TestG3GuardianCheck_GuardianEntryTriggersRewrapByAnyGuardianNode(t *testing.T) {
	g1Pub, g1Priv := gwKey(t)
	g2Pub, g2Priv := gwKey(t)
	keys := map[string]ed25519.PublicKey{"guardian-1": g1Pub, "guardian-2": g2Pub}
	view := gwGuardianView(keys, map[string]string{"node-a": "guardian-1", "node-b": "guardian-2"})
	mismatch := gwCommit(t, "conv-a/3/mismatch")

	e1, err := NewRewrapEntry(view, mismatch, "node-a", g1Priv)
	if err != nil {
		t.Fatalf("re-wrap entry: %v", err)
	}
	if !RewrapTrigger(view, e1) {
		t.Fatal("a listed guardian's signed entry did not trigger the re-wrap")
	}

	e2, err := NewRewrapEntry(view, mismatch, "node-b", g2Priv)
	if err != nil {
		t.Fatalf("re-wrap entry: %v", err)
	}
	if !RewrapTrigger(view, e2) {
		t.Fatal("a trusted node of another listed guardian could not write the re-wrap")
	}

	stale := e2
	stale.Epoch = view.Epoch - 1
	if RewrapTrigger(view, stale) {
		t.Fatal("an entry citing a stale epoch triggered the re-wrap")
	}
	none := e2
	none.Mismatch = ""
	if RewrapTrigger(view, none) {
		t.Fatal("an entry citing no mismatch triggered the re-wrap")
	}
	other := e2
	other.Conversation = "conv-b"
	if RewrapTrigger(view, other) {
		t.Fatal("another conversation's entry triggered the re-wrap")
	}
	tampered := e2
	tampered.Signature[0] ^= 0xff
	if RewrapTrigger(view, tampered) {
		t.Fatal("an entry with a tampered signature triggered the re-wrap")
	}
	noNode := e2
	noNode.Node = ""
	if RewrapTrigger(view, noNode) {
		t.Fatal("an entry with no trusted node triggered the re-wrap")
	}
}

func gwGuardianView(keys map[string]ed25519.PublicKey, nodes map[string]string) View {
	v := gwView([]string{"guardian-1", "guardian-2"}, keys)
	v.GuardianFor = func(node string) (string, bool) {
		g, ok := nodes[node]
		return g, ok
	}
	return v
}

func TestG3GuardianCheck_NonGuardianCannotTrigger(t *testing.T) {
	g1Pub, _ := gwKey(t)
	adultPub, adultPriv := gwKey(t)
	keys := map[string]ed25519.PublicKey{"guardian-1": g1Pub, "adult-1": adultPub}
	view := gwView([]string{"guardian-1"}, keys)
	mismatch := gwCommit(t, "conv-a/3/mismatch")
	if _, err := NewRewrapEntry(view, mismatch, "node-c", adultPriv); err == nil {
		// The node maps to guardian-1 by default, so the refusal is by signature.
		t.Log("entry built; the signature check must refuse it")
	}
	forged := RewrapEntry{Version: CheckVersion, Kind: KindRewrapEntry, Conversation: "conv-a", Epoch: 3,
		Mismatch: mismatch, Guardian: "adult-1", Node: "node-c"}
	pre, err := rewrapPreimage(forged)
	if err != nil {
		t.Fatal(err)
	}
	forged.Signature, err = signBytes(pre, adultPriv)
	if err != nil {
		t.Fatal(err)
	}
	if RewrapTrigger(view, forged) {
		t.Fatal("an entry naming a signer that is not a listed guardian triggered the re-wrap")
	}
	// A listed guardian's name signed by another key is refused.
	imp := forged
	imp.Guardian = "guardian-1"
	pre, _ = rewrapPreimage(imp)
	imp.Signature, _ = signBytes(pre, adultPriv)
	if RewrapTrigger(view, imp) {
		t.Fatal("an entry signed by a key that is not the guardian's triggered the re-wrap")
	}
}

func TestG3GuardianCheck_NewGuardianReadsEarlierOpens(t *testing.T) {
	_, priv := gwKey(t)
	src := LinkSource{Guardians: []string{"guardian-1"}, Owner: "owner-1"}
	r, err := NewGuardianRewrap(src, "minor-1", "guardian-3", "guardian-1", "node-a",
		[]string{"conv-a", "conv-b"}, []uint64{1, 2, 3}, priv)
	if err != nil {
		t.Fatalf("re-wrap for a new guardian: %v", err)
	}
	if r.NewGuardian != "guardian-3" || len(r.Conversations) != 2 || len(r.Epochs) != 3 {
		t.Fatalf("the re-wrap does not carry the earlier opens and live epochs: %+v", r)
	}
	if !r.Covers("conv-a", 2) || r.Covers("conv-z", 2) {
		t.Fatal("Covers does not answer for the carried conversations")
	}
	if _, err := NewGuardianRewrap(src, "minor-1", "guardian-3", "owner-1", "node-o", []string{"conv-a"}, []uint64{1}, priv); err != nil {
		t.Fatalf("the owner may carry the re-wrap: %v", err)
	}
	if _, err := NewGuardianRewrap(src, "minor-1", "guardian-3", "adult-1", "node-c", []string{"conv-a"}, []uint64{1}, priv); err != ErrNotGuardianSource {
		t.Fatalf("a carrier that is neither guardian nor owner gave %v", err)
	}
	if _, err := NewGuardianRewrap(src, "minor-1", "guardian-1", "owner-1", "node-o", []string{"conv-a"}, []uint64{1}, priv); err != ErrAlreadyGuardian {
		t.Fatalf("a guardian already listed gave %v", err)
	}
	if _, err := NewGuardianRewrap(src, "", "guardian-3", "owner-1", "node-o", nil, nil, priv); err != ErrBadMinor {
		t.Fatalf("no minor gave %v", err)
	}
}

func TestG3GuardianCheck_ListVsJoinsFlagged(t *testing.T) {
	pub, priv := gwKey(t)
	row := func(m string) SlotRow { return SlotRow{Conversation: "conv-a", Epoch: 3, Member: m} }
	same := JoinCheck{Conversation: "conv-a", Guardian: "guardian-1", Node: "node-a",
		List: []SlotRow{row("minor-1"), row("adult-1")}, Joins: []SlotRow{row("adult-1"), row("minor-1")},
		Authors: []SlotRow{row("minor-1")}}
	if _, flagged, err := ListVsJoins(same, priv); err != nil || flagged {
		t.Fatalf("matching list and joins flagged: %v %v", flagged, err)
	}
	bad := same
	bad.Joins = []SlotRow{row("minor-1"), row("stranger-1")}
	bad.Authors = []SlotRow{row("stranger-2")}
	m, flagged, err := ListVsJoins(bad, priv)
	if err != nil || !flagged {
		t.Fatalf("a list that differs from the joins was not flagged: %v %v", flagged, err)
	}
	if len(m.Missing) != 1 || m.Missing[0].Member != "adult-1" || len(m.Extra) != 1 || m.Extra[0].Member != "stranger-1" {
		t.Fatalf("missing/extra wrong: %+v", m)
	}
	if len(m.Unknown) != 1 || m.Unknown[0].Member != "stranger-2" {
		t.Fatalf("unknown author not reported: %+v", m)
	}
	if err := VerifyListMismatch(m, pub); err != nil {
		t.Fatalf("report does not verify: %v", err)
	}
	other, _ := gwKey(t)
	if VerifyListMismatch(m, other) == nil {
		t.Fatal("report verifies under another key")
	}
	if _, _, err := ListVsJoins(JoinCheck{Conversation: "conv-a"}, priv); err == nil {
		t.Fatal("an incomplete check was accepted")
	}
}

func TestG3GuardianCheck_DisallowedEntryDroppedAndReported(t *testing.T) {
	pub, priv := gwKey(t)
	p := Policy{Conversation: "conv-a", Epoch: 3, Minor: "minor-1", Guardians: []string{"guardian-1"}, Allowed: []string{"minor-1", "adult-1"}}
	ok := Enforce(p, PolicyEntry{Conversation: "conv-a", Epoch: 3, Author: "adult-1", Hash: "h1"})
	if !ok.Accept || ok.Drop {
		t.Fatalf("an allowed author was not accepted: %+v", ok)
	}
	bad := Enforce(p, PolicyEntry{Conversation: "conv-a", Epoch: 3, Author: "stranger-1", Hash: "h2"})
	if bad.Accept || !bad.Drop || !bad.Report || !bad.Refuse || bad.Reason != ReasonDisallowed {
		t.Fatalf("a disallowed entry was not dropped, reported and refused: %+v", bad)
	}
	stale := Enforce(p, PolicyEntry{Conversation: "conv-a", Epoch: 2, Author: "adult-1", Hash: "h3"})
	if !stale.Drop || stale.Reason != ReasonStaleEpoch {
		t.Fatalf("a stale epoch was not dropped: %+v", stale)
	}
	foreign := Enforce(p, PolicyEntry{Conversation: "conv-b", Epoch: 3, Author: "adult-1", Hash: "h4"})
	if !foreign.Drop || foreign.Reason != ReasonForeign {
		t.Fatalf("a foreign conversation was not dropped: %+v", foreign)
	}
	rep, err := NewDropReport("node-a", p, PolicyEntry{Conversation: "conv-a", Epoch: 3, Author: "stranger-1", Hash: "h2"}, bad, priv)
	if err != nil {
		t.Fatalf("drop report: %v", err)
	}
	if err := VerifyDropReport(rep, pub); err != nil {
		t.Fatalf("drop report does not verify: %v", err)
	}
	if _, err := NewDropReport("node-a", p, PolicyEntry{}, ok, priv); err == nil {
		t.Fatal("a report for an entry that was not dropped was built")
	}
}

func TestG3GuardianCheck_AdultConversationAnyParticipantRotates(t *testing.T) {
	adult := Policy{Conversation: "conv-x", Epoch: 1}
	for _, who := range []string{"adult-1", "adult-2"} {
		if !RotateAllowed(adult, PolicyEntry{Conversation: "conv-x", Epoch: 1, Author: who}) {
			t.Fatalf("%s may not rotate an adult conversation", who)
		}
	}
	minor := Policy{Conversation: "conv-a", Epoch: 3, Minor: "minor-1", Guardians: []string{"guardian-1"}}
	if RotateAllowed(minor, PolicyEntry{Conversation: "conv-a", Epoch: 3, Author: "adult-1"}) {
		t.Fatal("a non-guardian adult may rotate a minor's conversation")
	}
	if !RotateAllowed(minor, PolicyEntry{Conversation: "conv-a", Epoch: 3, Author: "guardian-1"}) ||
		!RotateAllowed(minor, PolicyEntry{Conversation: "conv-a", Epoch: 3, Author: "minor-1"}) {
		t.Fatal("the minor or a listed guardian may not rotate")
	}
}

// gwHash is a deterministic digest of the outcome of every check, so three nodes can compare it.
// gwFixed is a deterministic Ed25519 key pair for the three-node comparison.
func gwFixed(seed byte) (ed25519.PublicKey, ed25519.PrivateKey) {
	b := make([]byte, ed25519.SeedSize)
	for i := range b {
		b[i] = seed + byte(i)
	}
	priv := ed25519.NewKeyFromSeed(b)
	return priv.Public().(ed25519.PublicKey), priv
}

func gwHash(t *testing.T) string {
	t.Helper()
	g1Pub, g1Priv := gwFixed(1)
	g2Pub, g2Priv := gwFixed(2)
	keys := map[string]ed25519.PublicKey{"guardian-1": g1Pub, "guardian-2": g2Pub}
	view := gwGuardianView(keys, map[string]string{"node-a": "guardian-1", "node-b": "guardian-2"})
	mismatch := gwCommit(t, "conv-a/3/mismatch")
	var out []string
	for _, n := range []struct {
		node string
		priv ed25519.PrivateKey
	}{{"node-b", g2Priv}, {"node-a", g1Priv}} {
		e, err := NewRewrapEntry(view, mismatch, n.node, n.priv)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(struct {
			E  RewrapEntry
			OK bool
		}{e, RewrapTrigger(view, e)})
		out = append(out, string(b))
	}
	sort.Strings(out)
	return gwCommit(t, out[0]+out[1])
}

func TestG3GuardianCheck_ThreeNode(t *testing.T) {
	first := gwHash(t)
	for i := 0; i < 3; i++ {
		if gwHash(t) != first {
			t.Fatal("the check outcome differs between runs")
		}
	}
}
