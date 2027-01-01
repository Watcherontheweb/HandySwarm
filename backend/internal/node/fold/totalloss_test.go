package fold

import (
	"encoding/json"
	"errors"
	"os"
	"sort"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// G3-25 tests: total quorum loss (node.replace total_loss=true with the typed
// confirmation) and the whole-reset void when an old member shows it was live.

// tlReset is a sheet-signed total-loss node.replace self-admitted by newNode.
func tlReset(t *testing.T, seq uint64, newNode, confirmation string, remove []string, parents ...entry.Entry) entry.Entry {
	t.Helper()
	b := TotalLossBody{NodeReplaceBody: NodeReplaceBody{NewNode: newNode, NewNodePub: gtHexKey(t, newNode), Tier: TierTrusted, Remove: remove, TotalLoss: true, SelfAdmission: true}, Confirmation: confirmation}
	e := rvSheet(t, rvE(t, "", seq, KindNodeReplace, b, parents...))
	e.Admission = &entry.Admission{Node: gtHexKey(t, newNode), Parents: e.Parents, CheckpointSeq: 1, Nonce: "tl-" + newNode}
	return e
}

func tlVoid(t *testing.T, signer string, seq uint64, reset entry.Entry, member string, parents ...entry.Entry) entry.Entry {
	return rvNode(t, signer, seq, KindTotalLossVoid, TotalLossVoidBody{Reset: gtHash(t, reset), Member: gtHexKey(t, member)}, parents...)
}

func tlSame(a, b []string) bool {
	x, y := append([]string{}, a...), append([]string{}, b...)
	sort.Strings(x)
	sort.Strings(y)
	return strings.Join(x, ",") == strings.Join(y, ",")
}

var tlConfirm = TotalLossConfirmation(TotalLossPhrase)

func tlApplied(t *testing.T, st *State, es ...entry.Entry) {
	t.Helper()
	for _, e := range es {
		if r, bad := st.Rejected[gtHash(t, e)]; bad {
			t.Fatalf("%s refused: %s", e.Kind, r)
		}
		if _, ok := st.PosOf(gtHash(t, e)); !ok {
			t.Fatalf("%s not applied", e.Kind)
		}
	}
}

func tlAnn(st *State, kind, entryHash string) []AnnotationRecord {
	var out []AnnotationRecord
	for _, a := range st.Annotations {
		if a.Kind == kind && (entryHash == "" || a.Entry == entryHash) {
			out = append(out, a)
		}
	}
	return out
}

// tlScenario: the three-member quorum of rpBase; a total-loss reset made on
// an offline copy by node-n; concurrently node-c's side carries on (x); node-c
// has a checkpoint covering x.
func tlScenario(t *testing.T) (base []entry.Entry, reset, x entry.Entry, src *rpSrc) {
	base = rpBase(t)
	tips := rpTips(base)
	reset = tlReset(t, 1, "node-n", tlConfirm, nil, tips...)
	x = rvCreate(t, "cred-owner", 5, "agent-x", tips...)
	src = &rpSrc{}
	src.add(t, "node-c", 1, []string{gtHash(t, x)}, nil, nil, "")
	return base, reset, x, src
}

func TestG3TotalLoss_NeedsTypedConfirmation(t *testing.T) {
	g := gtGenesis(t)
	st := rpApply(t, &rpSrc{}, g)
	for name, c := range map[string]string{"missing": "", "wrong": TotalLossConfirmation("yes")} {
		if _, err := Apply(st, tlReset(t, 1, "node-n", c, nil, g), allowAllVerifier{}); !errors.Is(err, ErrInvalidBody) {
			t.Fatalf("%s confirmation: %v, want ErrInvalidBody", name, err)
		}
	}
	// A total loss removes every old member itself: no removal list.
	if _, err := Apply(st, tlReset(t, 1, "node-n", tlConfirm, []string{gtHexKey(t, gtNodeA)}, g), allowAllVerifier{}); !errors.Is(err, ErrInvalidBody) {
		t.Fatalf("removal list: %v, want ErrInvalidBody", err)
	}
	// The confirmation belongs to the total-loss path only.
	plain := tlReset(t, 1, "node-n", tlConfirm, nil, g)
	var b TotalLossBody
	_ = json.Unmarshal(plain.Body, &b)
	b.TotalLoss = false
	plain.Body = rvBody(t, b)
	if _, err := Apply(st, plain, allowAllVerifier{}); !errors.Is(err, ErrInvalidBody) {
		t.Fatalf("confirmation on a plain replace: %v, want ErrInvalidBody", err)
	}
	// Signed by the sheet only.
	byCred := rvE(t, "cred-owner", 2, KindNodeReplace, TotalLossBody{NodeReplaceBody: NodeReplaceBody{NewNode: "node-n", NewNodePub: gtHexKey(t, "node-n"), Tier: TierTrusted, TotalLoss: true}, Confirmation: tlConfirm}, g)
	if _, err := Apply(st, byCred, allowAllVerifier{}); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("credential-signed: %v, want ErrNotAuthorized", err)
	}
	if len(st.Quorum) != 1 || st.Quorum[0] != gtHexKey(t, gtNodeA) {
		t.Fatalf("a refused reset changed the quorum: %v", st.Quorum)
	}
}

func TestG3TotalLoss_RecoversSoloInstall(t *testing.T) {
	g := gtGenesis(t)
	r := tlReset(t, 1, "node-n", tlConfirm, nil, g)
	st := rpApply(t, &rpSrc{}, g, r)
	tlApplied(t, st, r)
	if len(st.Quorum) != 1 || !rpInQuorum(t, st, "node-n") {
		t.Fatalf("quorum %v, want the new node alone", st.Quorum)
	}
	if n := st.Nodes[gtHexKey(t, "node-n")]; n == nil || n.Tier != TierTrusted || n.EnrolledIn != gtHash(t, r) {
		t.Fatalf("new node: %+v", n)
	}
	if a := tlAnn(st, AnnotationTotalLoss, gtHash(t, r)); len(a) != 1 || a[0].Subject != gtHexKey(t, "node-n") {
		t.Fatalf("total-loss record: %+v", a)
	}
	// The new quorum carries on: a later entry admitted by it applies.
	next := rvAdmitted(t, rvCreate(t, "cred-owner", 2, "agent-after", r), "node-n")
	st2 := rpApply(t, &rpSrc{}, g, r, next)
	tlApplied(t, st2, next)
	// Nothing to void without an old member's checkpoint.
	if v := NeededTotalLossVoids(st, &rpSrc{}); len(v) != 0 {
		t.Fatalf("voids with no evidence: %+v", v)
	}
}

func TestG3TotalLoss_FalseResetVoidedWhole(t *testing.T) {
	base, reset, x, src := tlScenario(t)
	all := append(append([]entry.Entry{}, base...), reset, x)
	before := rpApply(t, src, all...)
	if len(before.Quorum) != 1 {
		t.Fatalf("reset quorum %v", before.Quorum)
	}
	need := NeededTotalLossVoids(before, src)
	if len(need) != 1 || need[0].Reset != gtHash(t, reset) || need[0].Member != gtHexKey(t, "node-c") {
		t.Fatalf("needed voids: %+v", need)
	}
	void := tlVoid(t, "node-c", 2, reset, "node-c", reset, x)
	all = append(all, void)
	st := rpApply(t, src, all...)
	tlApplied(t, st, void)
	if !tlSame(st.Quorum, rpKeys(t, gtNodeA, "node-b", "node-c")) {
		t.Fatalf("quorum after void %v, want the old set", st.Quorum)
	}
	for _, h := range st.QuorumHistory {
		if len(h.Set) == 1 && h.Set[0] == gtHexKey(t, "node-n") {
			t.Fatal("the reset epoch stands in the quorum history")
		}
	}
	qc := st.QuorumChange
	if qc == nil || qc.ChangeHash != gtHash(t, reset) || !tlSame(qc.Old, rpKeys(t, gtNodeA, "node-b", "node-c")) || !tlSame(qc.New, rpKeys(t, gtNodeA, "node-b", "node-c", "node-n")) {
		t.Fatalf("pending change: %+v", qc)
	}
	if a := tlAnn(st, AnnotationTotalLossVoid, gtHash(t, void)); len(a) != 1 || a[0].Subject != gtHash(t, reset) {
		t.Fatalf("void annotation: %+v", st.Annotations)
	}
	cards := 0
	for _, c := range st.OwnerCards {
		if c.Kind == AnnotationTotalLossVoid && c.Subject == gtHash(t, reset) {
			cards++
		}
	}
	if cards != 1 {
		t.Fatalf("owner cards: %+v", st.OwnerCards)
	}
	if v := NeededTotalLossVoids(st, src); len(v) != 0 {
		t.Fatalf("voided reset still needs a void: %+v", v)
	}
	// Joint consensus then adds the new node: old majority and new majority.
	ackA := rvNode(t, gtNodeA, 2, KindQuorumAck, QuorumAckBody{Change: gtHash(t, reset)}, void)
	ackB := rvNode(t, "node-b", 2, KindQuorumAck, QuorumAckBody{Change: gtHash(t, reset)}, void)
	ackN := rvNode(t, "node-n", 1, KindQuorumAck, QuorumAckBody{Change: gtHash(t, reset)}, ackA, ackB)
	st = rpApply(t, src, append(all, ackA, ackB, ackN)...)
	tlApplied(t, st, ackA, ackB, ackN)
	if !tlSame(st.Quorum, rpKeys(t, gtNodeA, "node-b", "node-c", "node-n")) || st.QuorumChange != nil {
		t.Fatalf("after joint consensus: %v %+v", st.Quorum, st.QuorumChange)
	}

	// Refusals: each on the reset state without the void.
	fresh := func() *State { return rpApply(t, src, append(append([]entry.Entry{}, base...), reset, x)...) }
	// A member whose checkpoints only cover the restored copy was not live.
	src2 := &rpSrc{cps: map[string][]rpCP{}}
	src2.add(t, "node-b", 1, []string{gtHash(t, rpTips(base)[0])}, nil, nil, "")
	st2 := rpApply(t, src2, append(append([]entry.Entry{}, base...), reset, x)...)
	if _, err := Apply(st2, tlVoid(t, "node-b", 2, reset, "node-b", reset, x), allowAllVerifier{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("member not live: %v, want ErrConflict", err)
	}
	// A checkpoint made after syncing the reset does not show it live then.
	y := rvCreate(t, "cred-owner", 6, "agent-y", reset)
	src3 := &rpSrc{}
	src3.add(t, "node-b", 1, []string{gtHash(t, y)}, nil, nil, "")
	st3 := rpApply(t, src3, append(append([]entry.Entry{}, base...), reset, x, y)...)
	if _, err := Apply(st3, tlVoid(t, "node-b", 2, reset, "node-b", y, x), allowAllVerifier{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("post-sync checkpoint: %v, want ErrConflict", err)
	}
	// The concurrent head must be in the void's causal past.
	if _, err := Apply(fresh(), tlVoid(t, "node-c", 2, reset, "node-c", reset), allowAllVerifier{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("evidence outside the causal past: %v, want ErrConflict", err)
	}
	// Not an old member, not a total loss, node-signed only, and only once.
	if _, err := Apply(fresh(), tlVoid(t, "node-c", 2, reset, "node-n", reset, x), allowAllVerifier{}); !errors.Is(err, ErrInvalidBody) {
		t.Fatalf("new node as member: %v, want ErrInvalidBody", err)
	}
	if _, err := Apply(fresh(), tlVoid(t, "node-c", 2, x, "node-c", reset, x), allowAllVerifier{}); !errors.Is(err, ErrInvalidBody) {
		t.Fatalf("not a total loss: %v, want ErrInvalidBody", err)
	}
	byCred := rvE(t, "cred-owner", 7, KindTotalLossVoid, TotalLossVoidBody{Reset: gtHash(t, reset), Member: gtHexKey(t, "node-c")}, reset, x)
	if _, err := Apply(fresh(), byCred, allowAllVerifier{}); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("credential-signed void: %v, want ErrNotAuthorized", err)
	}
	stv := rpApply(t, src, all...)
	if _, err := Apply(stv, tlVoid(t, "node-b", 3, reset, "node-c", void), allowAllVerifier{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("second void: %v, want ErrConflict", err)
	}
}

func TestG3TotalLoss_RecoveryCredentialStays(t *testing.T) {
	base, _, x, src := tlScenario(t)
	tips := rpTips(base)
	rec := smAdmit(t, smBySheet(rvE(t, "", 1, KindSheetRecover, SheetRecoverBody{
		Generation: 1, RecoveryNonce: strings.Repeat("0", 31) + "1", PreviousRecoveryHash: gtHash(t, base[0]),
		Credential: RecoveryCredential{ID: "cred-rec", PubCOSE: []byte{9, 9}, Alg: -7},
		Device:     RecoveryDevice{Node: gtHexKey(t, "node-rec")},
		NewSheet:   &SheetSpec{Generation: 2, SignPub: smPub(0x55), AgeRecipient: []byte{5, 5}},
	}, tips...), 0x53), gtNodeA, "rec-1")
	b := TotalLossBody{NodeReplaceBody: NodeReplaceBody{NewNode: "node-n", NewNodePub: gtHexKey(t, "node-n"), Tier: TierTrusted, TotalLoss: true, SelfAdmission: true}, Confirmation: tlConfirm}
	reset := smBySheet(rvE(t, "", 2, KindNodeReplace, b, rec), 0x55)
	reset.Admission = &entry.Admission{Node: gtHexKey(t, "node-n"), Parents: reset.Parents, CheckpointSeq: 1, Nonce: "tl-n"}
	pre := append(append([]entry.Entry{}, base...), rec, reset, x)
	st := rpApply(t, src, pre...)
	tlApplied(t, st, rec, reset)
	credBefore, _ := json.Marshal(st.Credentials)
	devBefore, _ := json.Marshal(st.Devices)
	sheetBefore := st.Sheet.Generation
	void := tlVoid(t, "node-c", 2, reset, "node-c", reset, x)
	st = rpApply(t, src, append(pre, void)...)
	tlApplied(t, st, void)
	credAfter, _ := json.Marshal(st.Credentials)
	devAfter, _ := json.Marshal(st.Devices)
	if string(credBefore) != string(credAfter) || string(devBefore) != string(devAfter) || st.Sheet.Generation != sheetBefore {
		t.Fatal("the void touched the recovery credential, a device or the sheet")
	}
	if c := st.Credentials["cred-rec"]; c == nil || c.Status != CredActive {
		t.Fatalf("recovery credential: %+v", c)
	}
	if n := st.Nodes[gtHexKey(t, "node-n")]; n == nil || n.Status != "" {
		t.Fatalf("the new node's enrolment stays: %+v", n)
	}
}

func TestG3TotalLoss_AnchoringRecomputedAnnotation(t *testing.T) {
	base, reset, x, src := tlScenario(t)
	tips := rpTips(base)
	// A duplicate pair of the owner's slot 9, made on both sides of the split.
	p := rvCreate(t, "cred-owner", 9, "agent-p", reset)
	q := rvCreate(t, "cred-owner", 9, "agent-q", x)
	void := tlVoid(t, "node-c", 2, reset, "node-c", reset, x)
	log := append(append([]entry.Entry{}, base...), reset, x, void, p, q)
	_ = tips
	// The new node alone covered p; the old members covered q.
	chains := map[string][]AnchorCheckpoint{
		gtHexKey(t, "node-n"): {{Seq: 1, Heads: []string{gtHash(t, p)}}},
		gtHexKey(t, gtNodeA):  {{Seq: 1, Heads: []string{gtHash(t, q)}}},
		gtHexKey(t, "node-b"): {{Seq: 1, Heads: []string{gtHash(t, q)}}},
	}
	st := rpApply(t, src, log...)
	tlApplied(t, st, void)
	withReset := ResetEpochs(st)
	found := false
	for _, ep := range withReset {
		if ep.Switch == gtHash(t, reset) && len(ep.Set) == 1 && ep.Set[0] == gtHexKey(t, "node-n") {
			found = true
		}
	}
	if !found {
		t.Fatalf("reset epochs: %+v", withReset)
	}
	need, err := TotalLossReanchors(log, chains, nil, st)
	if err != nil {
		t.Fatal(err)
	}
	if len(need) != 1 || need[0].Old != gtHash(t, p) || need[0].New == gtHash(t, p) {
		t.Fatalf("reanchors: %+v", need)
	}
	// Recorded through the G3-20 annotation path, with its owner card.
	rec := rvNode(t, gtNodeA, 3, KindAnnotationReanchor, need[0], void, p, q)
	st = rpApply(t, src, append(log, rec)...)
	tlApplied(t, st, rec)
	if a := tlAnn(st, "reanchor", gtHash(t, rec)); len(a) != 1 {
		t.Fatalf("reanchor annotation: %+v", st.Annotations)
	}
	if again, _ := TotalLossReanchors(append(log, rec), chains, nil, st); len(again) != 0 {
		t.Fatalf("recorded reanchor needed again: %+v", again)
	}
}

func TestG3TotalLoss_ThreeNode(t *testing.T) {
	base, reset, x, src := tlScenario(t)
	void := tlVoid(t, "node-c", 2, reset, "node-c", reset, x)
	ackA := rvNode(t, gtNodeA, 2, KindQuorumAck, QuorumAckBody{Change: gtHash(t, reset)}, void)
	log := append(append([]entry.Entry{}, base...), reset, x, void, ackA)
	n := len(log)
	rev := make([]entry.Entry, n)
	for i, e := range log {
		rev[n-1-i] = e
	}
	var odd, even []entry.Entry
	for i, e := range log {
		if i%2 == 0 {
			even = append(even, e)
		} else {
			odd = append(odd, e)
		}
	}
	ref := rpApply(t, src, log...)
	tlApplied(t, ref, reset, void, ackA)
	want, err := ref.Hash()
	if err != nil {
		t.Fatal(err)
	}
	for k, order := range [][]entry.Entry{log, rev, append(even, odd...)} {
		f := NewFolder(allowAllVerifier{})
		f.SetCoverHook(rpCoverAll)
		f.SetReplaceSource(src)
		for _, e := range order {
			if _, err := f.Add(e); err != nil {
				t.Fatal(err)
			}
		}
		got, _ := f.State().Hash()
		rb, _ := f.Rebuild().Hash()
		if got != want || rb != want {
			t.Fatalf("node %d: fold state hash differs (rebuild same: %v)", k, rb == got)
		}
	}
	st := rpApply(t, src, log...)
	rvRefold(st, "probe", nil)
	if got, _ := st.Hash(); got != want {
		t.Fatal("refold changed the state")
	}
	ks := append([]string{}, ref.Quorum...)
	sort.Strings(ks)
	if !tlSame(ks, rpKeys(t, gtNodeA, "node-b", "node-c")) {
		t.Fatalf("quorum %v", ks)
	}
}

func TestG3TotalLoss_NoClockRead(t *testing.T) {
	src, err := os.ReadFile("totalloss.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"\"time\"", "time.", "rand."} {
		if strings.Contains(string(src), bad) {
			t.Errorf("totalloss.go uses %s", bad)
		}
	}
}
