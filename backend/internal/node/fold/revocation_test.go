package fold

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// G3-22 tests: retroactive revocation (rule 1), revocation wins (rule 2),
// mutual credential revocation (rule 4) and causal retirement. Internal
// package: the tests read the fold order (st.idx) to make sure the
// retroactive path really ran, and reuse the gt* fixture for grants. Every
// scenario uses several concurrent variants so that, whatever the hashes,
// some sort before the revocation and some after.

func rvBody(t *testing.T, v any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func rvHashes(t *testing.T, es ...entry.Entry) []string {
	var out []string
	for _, e := range es {
		out = append(out, gtHash(t, e))
	}
	return out
}

// rvE is a credential-signed entry with no admission.
func rvE(t *testing.T, cred string, seq uint64, kind string, body any, parents ...entry.Entry) entry.Entry {
	t.Helper()
	return entry.Entry{V: 1, Kind: kind, Household: gtHouseholdID,
		Signer: entry.Signer{Kind: entry.SignerCredential, ID: cred}, SignerSeq: seq,
		Parents: rvHashes(t, parents...), Body: rvBody(t, body)}
}

// rvNode is a node-signed entry.
func rvNode(t *testing.T, node string, seq uint64, kind string, body any, parents ...entry.Entry) entry.Entry {
	e := rvE(t, "", seq, kind, body, parents...)
	e.Signer = entry.Signer{Kind: entry.SignerNode, ID: gtHexKey(t, node)}
	return e
}

func rvAdmitted(t *testing.T, e entry.Entry, node string) entry.Entry {
	e.Admission = &entry.Admission{Node: gtHexKey(t, node), Parents: e.Parents, CheckpointSeq: 1, Nonce: "n-" + node}
	return e
}

func rvSheet(t *testing.T, e entry.Entry) entry.Entry {
	pub := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x53}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	e.Signer = entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(pub)}
	e.Signatures = []entry.Signature{{Signer: e.Signer, Alg: "Ed25519", Sig: []byte{1}}}
	return e
}

func rvReenrol(t *testing.T, seq uint64, oldNode, newNode string, parents ...entry.Entry) entry.Entry {
	e := rvSheet(t, rvE(t, "", seq, KindNodeReenrol, NodeReenrolBody{OldNode: gtHexKey(t, oldNode), NewNode: gtHexKey(t, newNode), Tier: TierTrusted}, parents...))
	e.Admission = &entry.Admission{Node: gtHexKey(t, newNode), Parents: e.Parents, CheckpointSeq: 1, Nonce: "self"}
	return e
}

func rvCreate(t *testing.T, cred string, seq uint64, id string, parents ...entry.Entry) entry.Entry {
	return rvE(t, cred, seq, KindPrincipalCreate, PrincipalCreateBody{ID: id, AccountType: AccountAgent, Rank: RankAgent, DisplayNameOpaque: "opaque-" + id}, parents...)
}

func rvCredAdd(t *testing.T, cred string, parents ...entry.Entry) entry.Entry {
	return rvE(t, cred, 1, KindCredentialAdd, CredentialAddBody{Principal: gtOwner, CredentialID: cred, PubCOSE: bytes.Repeat([]byte{9}, 40), Alg: -7, Device: "device-" + cred, AuthorPendingSeq: 1}, parents...)
}

// rvApply folds entries in canonical order into a fresh state, calling seed
// after genesis (nil for none).
func rvApply(t *testing.T, entries []entry.Entry, seed func(*State)) *State {
	t.Helper()
	known := map[string]entry.Entry{}
	for _, e := range entries {
		known[gtHash(t, e)] = e
	}
	order, waiting := canonicalOrder(known)
	if waiting != 0 {
		t.Fatalf("%d entries miss parents", waiting)
	}
	st := NewState()
	if seed != nil {
		// A refold replays from genesis: it seeds the new state the same way.
		bindSeed(st, seed)
	}
	for i, h := range order {
		_, _ = Apply(st, known[h], allowAllVerifier{})
		if i == 0 && seed != nil {
			seed(st)
		}
	}
	return st
}

// rvFold runs three arrival orders through a Folder plus a rebuild; all must
// give one hash. It returns the state of the first.
func rvFold(t *testing.T, entries []entry.Entry) *State {
	t.Helper()
	n := len(entries)
	rev := make([]entry.Entry, n)
	for i, e := range entries {
		rev[n-1-i] = e
	}
	var odd, even []entry.Entry
	for i, e := range entries {
		if i%2 == 0 {
			even = append(even, e)
		} else {
			odd = append(odd, e)
		}
	}
	var want string
	var first *State
	for k, order := range [][]entry.Entry{entries, rev, append(even, odd...)} {
		f := NewFolder(allowAllVerifier{})
		for _, e := range order {
			if _, err := f.Add(e); err != nil {
				t.Fatal(err)
			}
		}
		got, err := f.State().Hash()
		if err != nil {
			t.Fatal(err)
		}
		rb, err := f.Rebuild().Hash()
		if err != nil || rb != got {
			t.Fatalf("order %d: rebuild differs (%v)", k, err)
		}
		if k == 0 {
			want, first = got, f.State()
		} else if got != want {
			t.Fatalf("arrival order %d gave a different fold state hash", k)
		}
	}
	if direct, _ := rvApply(t, entries, nil).Hash(); direct != want {
		t.Fatal("canonical apply differs from the folder")
	}
	return first
}

func voidsOf(st *State, subject string) []AnnotationRecord {
	var out []AnnotationRecord
	for _, a := range st.Annotations {
		if a.Kind == AnnotationVoid && a.Subject == subject {
			out = append(out, a)
		}
	}
	return out
}

// before reports whether a sorts before b in the fold order.
func before(t *testing.T, st *State, a, b entry.Entry) bool {
	return st.idx[gtHash(t, a)] < st.idx[gtHash(t, b)]
}

// rvBase is genesis, node-b enrolled trusted, and an active second owner
// passkey cred-phone. Owner seqs used: 1-3.
func rvBase(t *testing.T) []entry.Entry {
	t.Helper()
	g := gtGenesis(t)
	nb := gtNodeEnrol(t, gtHash(t, g), gtNodeB, TierTrusted, 2)
	add := rvCredAdd(t, "cred-phone", nb)
	appr := rvE(t, "cred-owner", 3, KindCredentialApprove, TargetBody{Target: gtHash(t, add)}, add)
	return []entry.Entry{g, nb, add, appr}
}

func last(es []entry.Entry) entry.Entry { return es[len(es)-1] }

func TestG3Revoke_RetroactiveVoidNotAncestor(t *testing.T) {
	base := rvBase(t)
	appr := last(base)
	r := rvE(t, "cred-owner", 4, KindCredentialRevoke, TargetBody{Target: "cred-phone"}, appr)
	var xs []entry.Entry
	for i := 0; i < 10; i++ {
		xs = append(xs, rvCreate(t, "cred-phone", uint64(2+i), "agent-x"+string(rune('0'+i)), appr))
	}
	log := append(append(append([]entry.Entry{}, base...), xs...), r)
	st := rvFold(t, log)
	sortedBefore := 0
	for i, x := range xs {
		id := "agent-x" + string(rune('0'+i))
		if st.Principals[id] != nil {
			t.Fatalf("%s applied although its signer was revoked concurrently", id)
		}
		if _, refused := st.Rejected[gtHash(t, x)]; !refused {
			t.Fatalf("%s not recorded as refused", id)
		}
		if before(t, st, x, r) {
			sortedBefore++
			v := voidsOf(st, gtHash(t, x))
			if len(v) != 1 || v[0].Entry != gtHash(t, r) {
				t.Fatalf("%s: void annotations %+v", id, v)
			}
		}
	}
	if sortedBefore == 0 {
		t.Fatal("no variant sorted before the revocation: the retroactive path did not run")
	}
}

func TestG3Revoke_AncestorsStay(t *testing.T) {
	base := rvBase(t)
	y := rvCreate(t, "cred-phone", 2, "agent-y", last(base))
	r := rvE(t, "cred-owner", 4, KindCredentialRevoke, TargetBody{Target: "cred-phone"}, y)
	st := rvFold(t, append(append([]entry.Entry{}, base...), y, r))
	if st.Principals["agent-y"] == nil || len(voidsOf(st, gtHash(t, y))) != 0 {
		t.Fatal("an entry in the revocation's causal past was voided")
	}
	if st.Credentials["cred-phone"].Status != CredRevoked {
		t.Fatalf("revocation did not apply: %+v", st.Credentials["cred-phone"])
	}
}

func TestG3Revoke_AnnotationOnceAndRebuild(t *testing.T) {
	base := rvBase(t)
	appr := last(base)
	r := rvE(t, "cred-owner", 4, KindCredentialRevoke, TargetBody{Target: "cred-phone"}, appr)
	var xs []entry.Entry
	for i := 0; i < 8; i++ {
		xs = append(xs, rvCreate(t, "cred-phone", uint64(2+i), "agent-z"+string(rune('0'+i)), appr))
	}
	// A later entry on top of everything, so the void is replayed in a refold.
	tail := rvCreate(t, "cred-owner", 5, "agent-tail", append(append([]entry.Entry{}, xs...), r)...)
	log := append(append(append([]entry.Entry{}, base...), xs...), r, tail)
	st := rvFold(t, log)
	seen := map[string]int{}
	for _, a := range st.Annotations {
		if a.Kind == AnnotationVoid {
			seen[a.Subject]++
		}
	}
	for s, n := range seen {
		if n != 1 {
			t.Fatalf("void of %s recorded %d times", s, n)
		}
	}
	if len(seen) == 0 || st.Principals["agent-tail"] == nil {
		t.Fatalf("voids %v, tail applied %v", seen, st.Principals["agent-tail"] != nil)
	}
}

func TestG3Revoke_WinsOverConcurrentGrant(t *testing.T) {
	entries, issueHash := gtGranted(t, gtDevAdult, devTierPersonal)
	revoke := gtEntry(t, KindGrantRevoke, "cred-adult", 3, []string{issueHash}, GrantRevokeBody{ID: "grant-1"}, gtDevAdult, gtAdult, devTierPersonal)
	var children []entry.Entry
	for i := 0; i < 8; i++ {
		b := gtIssueBody("grant-c"+string(rune('0'+i)), gtAdult, gtExpiry, gtNowMs)
		b.Parent = "grant-1"
		children = append(children, gtEntry(t, KindGrantIssue, "cred-adult", uint64(4+i), []string{issueHash}, b, gtDevAdult, gtAdult, devTierPersonal))
	}
	st := rvApply(t, append(append(append([]entry.Entry{}, entries...), children...), revoke), gtSeed)
	if st.Grants["grant-1"].RevokedIn != gtHash(t, revoke) {
		t.Fatalf("parent revoke: %+v (%s)", st.Grants["grant-1"], st.Rejected[gtHash(t, revoke)])
	}
	lost := 0
	for i, c := range children {
		g := st.Grants["grant-c"+string(rune('0'+i))]
		if g != nil && g.RevokedIn == "" {
			t.Fatalf("child %d stands although its parent was revoked concurrently", i)
		}
		if g != nil && g.RevokedIn == gtHash(t, revoke) {
			lost++
			if len(voidsOf(st, gtHash(t, c))) != 1 {
				t.Fatalf("child %d: no void annotation", i)
			}
		}
	}
	if lost == 0 {
		t.Fatal("no child was issued before the revoke: the rule did not run")
	}
}

func TestG3Revoke_ConcurrentApprovalDoesNotCount(t *testing.T) {
	base := rvBase(t)
	appr := last(base)
	r := rvE(t, "cred-owner", 4, KindCredentialRevoke, TargetBody{Target: "cred-phone"}, appr)
	log := append([]entry.Entry{}, base...)
	var approvals []entry.Entry
	for i := 0; i < 6; i++ {
		cred := "cred-tab" + string(rune('0'+i))
		add := rvCredAdd(t, cred, appr)
		a := rvE(t, "cred-phone", uint64(2+i), KindCredentialApprove, TargetBody{Target: gtHash(t, add)}, add)
		approvals = append(approvals, a)
		log = append(log, add, a)
	}
	st := rvFold(t, append(log, r))
	early := 0
	for i, a := range approvals {
		cred := "cred-tab" + string(rune('0'+i))
		if c := st.Credentials[cred]; c == nil || c.Status != CredPending {
			t.Fatalf("%s: approval by a concurrently revoked credential counted: %+v", cred, c)
		}
		if before(t, st, a, r) {
			early++
		}
	}
	if early == 0 {
		t.Fatal("no approval sorted before the revocation")
	}
}

func TestG3Revoke_ConcurrentAckDoesNotCount(t *testing.T) {
	g := gtGenesis(t)
	nb := gtNodeEnrol(t, gtHash(t, g), gtNodeB, TierTrusted, 2)
	ch := rvE(t, "cred-owner", 3, KindQuorumChange, QuorumChangeBody{Old: []string{gtHexKey(t, gtNodeA)}, New: []string{gtHexKey(t, gtNodeA), gtHexKey(t, gtNodeB)}}, nb)
	ackA := rvNode(t, gtNodeA, 1, KindQuorumAck, QuorumAckBody{Change: gtHash(t, ch)}, ch)
	sawEarly, sawLate := false, false
	for v := 0; v < 16 && !(sawEarly && sawLate); v++ {
		r := rvReenrol(t, 1, gtNodeB, "node-b2-"+string(rune('a'+v)), ch)
		log := []entry.Entry{g, nb, ch, ackA}
		var acks []entry.Entry
		for i := 0; i < 6; i++ {
			a := rvNode(t, gtNodeB, uint64(1+i), KindQuorumAck, QuorumAckBody{Change: gtHash(t, ch)}, ackA)
			acks = append(acks, a)
			log = append(log, a)
		}
		st := rvFold(t, append(log, r))
		if _, bad := st.Rejected[gtHash(t, r)]; bad {
			t.Fatalf("re-enrolment refused: %s", st.Rejected[gtHash(t, r)])
		}
		if len(st.Quorum) != 1 || st.QuorumChange == nil {
			t.Fatalf("an ack by a concurrently retired member switched the quorum: %v", st.Quorum)
		}
		if _, ok := st.QuorumChange.Acks[gtHexKey(t, gtNodeB)]; ok {
			t.Fatal("the retired member's ack is still recorded")
		}
		for _, a := range acks {
			if before(t, st, a, r) {
				// The first early ack is void; later early acks were refused
				// already (the switch had happened) and stay refused.
				if len(voidsOf(st, gtHash(t, a))) == 1 {
					sawEarly = true
				}
			} else {
				sawLate = true
				if !strings.Contains(st.Rejected[gtHash(t, a)], "retired") {
					t.Fatalf("late ack: %q", st.Rejected[gtHash(t, a)])
				}
			}
		}
	}
	if !sawEarly || !sawLate {
		t.Fatalf("want acks on both sides of the re-enrolment (early %v, late %v)", sawEarly, sawLate)
	}
}

// rvMutual returns base plus cred-tab (active, uninvolved) and the two
// concurrent revocations: owner revokes phone, phone revokes owner.
func rvMutual(t *testing.T, seqOwner, seqPhone uint64) (log []entry.Entry, r1, r2 entry.Entry) {
	base := rvBase(t)
	add := rvCredAdd(t, "cred-tab", last(base))
	ok := rvE(t, "cred-owner", 4, KindCredentialApprove, TargetBody{Target: gtHash(t, add)}, add)
	r1 = rvE(t, "cred-owner", seqOwner, KindCredentialRevoke, TargetBody{Target: "cred-phone"}, ok)
	r2 = rvE(t, "cred-phone", seqPhone, KindCredentialRevoke, TargetBody{Target: "cred-owner"}, ok)
	return append(append([]entry.Entry{}, base...), add, ok, r1, r2), r1, r2
}

func TestG3Revoke_MutualCredentialRevocationSuspendsBoth(t *testing.T) {
	orders := map[bool]bool{}
	for i := uint64(0); i < 12 && len(orders) < 2; i++ {
		log, r1, r2 := rvMutual(t, 5+i, 2+i)
		st := rvFold(t, log)
		orders[before(t, st, r1, r2)] = true
		for _, c := range []string{"cred-owner", "cred-phone"} {
			if st.Credentials[c].Status != CredSuspended {
				t.Fatalf("%s: %s, want suspended", c, st.Credentials[c].Status)
			}
		}
		if st.Credentials["cred-tab"].Status != CredActive {
			t.Fatal("the uninvolved credential changed")
		}
		// A suspended credential cannot sign.
		x := rvCreate(t, "cred-phone", 40, "agent-s", log[len(log)-1], log[len(log)-2])
		if _, err := Apply(st, x, allowAllVerifier{}); err == nil {
			t.Fatal("a suspended credential signed")
		}
	}
	if len(orders) < 2 {
		t.Fatal("did not see both fold orders of the pair")
	}
}

func TestG3Revoke_UninvolvedCredentialClears(t *testing.T) {
	log, r1, r2 := rvMutual(t, 5, 2)
	clear := rvE(t, "cred-tab", 2, KindCredentialUnsuspend, TargetBody{Target: "cred-owner"}, r1, r2)
	st := rvFold(t, append(log, clear))
	if st.Credentials["cred-owner"].Status != CredActive || st.Credentials["cred-phone"].Status != CredSuspended {
		t.Fatalf("after clear: owner %s phone %s", st.Credentials["cred-owner"].Status, st.Credentials["cred-phone"].Status)
	}
	// Refusals: a suspended signer, a target that is not suspended.
	bySuspended := rvE(t, "cred-phone", 9, KindCredentialUnsuspend, TargetBody{Target: "cred-phone"}, clear)
	if _, err := Apply(st, bySuspended, allowAllVerifier{}); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("clear by a suspended credential: %v", err)
	}
	notSuspended := rvE(t, "cred-tab", 3, KindCredentialUnsuspend, TargetBody{Target: "cred-owner"}, clear)
	if _, err := Apply(st, notSuspended, allowAllVerifier{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("clear of an active credential: %v", err)
	}
}

func TestG3Revoke_SheetWins(t *testing.T) {
	log, r1, r2 := rvMutual(t, 5, 2)
	bySheet := rvSheet(t, rvE(t, "", 1, KindCredentialUnsuspend, TargetBody{Target: "cred-phone"}, r1, r2))
	byTab := rvE(t, "cred-tab", 2, KindCredentialUnsuspend, TargetBody{Target: "cred-owner"}, r1, r2) // concurrent, the other way
	st := rvFold(t, append(log, bySheet, byTab))
	if st.Credentials["cred-phone"].Status != CredActive || st.Credentials["cred-owner"].Status != CredRevoked {
		t.Fatalf("sheet did not win: phone %s owner %s", st.Credentials["cred-phone"].Status, st.Credentials["cred-owner"].Status)
	}
}

// rvRetire is base plus n owner entries admitted by node-b, concurrent with
// node-b's re-enrolment.
func rvRetire(t *testing.T, n int) (log, admitted []entry.Entry, r entry.Entry) {
	base := rvBase(t)
	nb := base[1]
	r = rvReenrol(t, 1, gtNodeB, "node-b2", nb)
	log = append([]entry.Entry{}, base...)
	for i := 0; i < n; i++ {
		x := rvAdmitted(t, rvCreate(t, "cred-owner", uint64(10+i), "agent-b"+string(rune('0'+i)), last(base)), gtNodeB)
		admitted = append(admitted, x)
		log = append(log, x)
	}
	return append(log, r), admitted, r
}

func TestG3Revoke_ConcurrentWithReenrolRefusedWhateverOrder(t *testing.T) {
	log, admitted, r := rvRetire(t, 10)
	st := rvFold(t, log)
	early, late := 0, 0
	for _, x := range admitted {
		if _, refused := st.Rejected[gtHash(t, x)]; !refused {
			t.Fatal("an entry admitted by a node retired concurrently applied")
		}
		if before(t, st, x, r) {
			early++
		} else {
			late++
		}
	}
	if early == 0 || late == 0 {
		t.Fatalf("want both sides of the re-enrolment, got %d before and %d after", early, late)
	}
}

func TestG3Revoke_RetirementCausalReplacesGate2Todo(t *testing.T) {
	log, admitted, r := rvRetire(t, 10)
	st := rvFold(t, log)
	checked := 0
	for i, x := range admitted {
		if !before(t, st, x, r) {
			continue
		}
		checked++
		// Gate 2 canonical order applied it (the node was not yet retired).
		if st.Principals["agent-b"+string(rune('0'+i))] != nil {
			t.Fatal("entry that sorted before the re-enrolment still applies")
		}
		if v := voidsOf(st, gtHash(t, x)); len(v) != 1 || v[0].Entry != gtHash(t, r) {
			t.Fatalf("void annotation: %+v", v)
		}
		if !strings.Contains(st.Rejected[gtHash(t, x)], ErrVoided.Error()) {
			t.Fatalf("refusal: %q", st.Rejected[gtHash(t, x)])
		}
	}
	if checked == 0 {
		t.Fatal("no entry sorted before the re-enrolment")
	}
	// An entry admitted by node-b in the re-enrolment's causal past stays.
	base := rvBase(t)
	anc := rvAdmitted(t, rvCreate(t, "cred-owner", 30, "agent-anc", last(base)), gtNodeB)
	r2 := rvReenrol(t, 1, gtNodeB, "node-b2", anc)
	st = rvFold(t, append(append([]entry.Entry{}, base...), anc, r2))
	if st.Principals["agent-anc"] == nil {
		t.Fatal("an ancestor admitted by the retired node was refused")
	}
}

func TestG3Revoke_QuarantineStaysCanonicalOrder(t *testing.T) {
	base := rvBase(t)
	fault := rvNode(t, gtNodeA, 1, KindFaultCheckpoint, CheckpointFaultBody{Node: gtHexKey(t, gtNodeB), Reason: "fork", Seq: 1}, last(base))
	log := append([]entry.Entry{}, base...)
	var admitted []entry.Entry
	for i := 0; i < 10; i++ {
		x := rvAdmitted(t, rvCreate(t, "cred-owner", uint64(10+i), "agent-q"+string(rune('0'+i)), last(base)), gtNodeB)
		admitted = append(admitted, x)
		log = append(log, x)
	}
	st := rvFold(t, append(log, fault))
	if _, bad := st.Rejected[gtHash(t, fault)]; bad {
		t.Fatalf("fault refused: %s", st.Rejected[gtHash(t, fault)])
	}
	early, late := 0, 0
	for i, x := range admitted {
		applied := st.Principals["agent-q"+string(rune('0'+i))] != nil
		if before(t, st, x, fault) {
			early++
			if !applied || len(voidsOf(st, gtHash(t, x))) != 0 {
				t.Fatal("quarantine refolded an entry that sorted before it")
			}
		} else {
			late++
			if applied {
				t.Fatal("entry admitted after the quarantine in canonical order applied")
			}
		}
	}
	if early == 0 || late == 0 {
		t.Fatalf("want both sides, got %d and %d", early, late)
	}
}

func TestG3Revoke_ThreeNode(t *testing.T) {
	log, _, _ := rvRetire(t, 6)
	appr := log[3]
	r := rvE(t, "cred-owner", 4, KindCredentialRevoke, TargetBody{Target: "cred-phone"}, appr)
	for i := 0; i < 6; i++ {
		log = append(log, rvCreate(t, "cred-phone", uint64(2+i), "agent-t"+string(rune('0'+i)), appr))
	}
	log = append(log, r)
	_ = rvFold(t, log) // three arrival orders, a rebuild and a canonical apply agree
}

// Refolding moves every per-state side table of the fold; a new one that
// revocation.go does not move would make a refolded state lose it.
func TestG3Revoke_RefoldMovesEveryPerStateTable(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile("revocation.go")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?m)^\s*(\w+)\s*=\s*map\[(?:\*State|weak\.Pointer\[State\])\]`)
	found := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllSubmatch(raw, -1) {
			found++
			name := string(m[1])
			if !regexp.MustCompile(`\b` + name + `\b`).Match(src) {
				t.Errorf("per-state table %s (%s) is not moved by the refold", name, f)
			}
		}
	}
	// G3-FX12: the side tables are State fields (State.side) and the refold
	// carries them by copying the refolded state into st; any package-level
	// per-state table found above must still be moved by name.
	_ = found
	if !strings.Contains(string(src), "*st = *ns") {
		t.Error("the refold no longer copies the refolded state (and its side tables) into st")
	}
}

func TestG3Revoke_NoClockRead(t *testing.T) {
	src, err := os.ReadFile("revocation.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, pat := range []string{`"time"`, `time\.`, `Sleep`, `go func`} {
		if regexp.MustCompile(pat).Match(src) {
			t.Errorf("revocation.go matches %s", pat)
		}
	}
}
