package fold_test

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"skeinworks/shim/internal/node/entry"
	. "skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/fold/foldtest"
)

// credLog builds a linear log: each entry's parent is the previous entry.
type credLog struct {
	t       *testing.T
	entries []entry.Entry
	seq     map[string]uint64
}

func newCredLog(t *testing.T) *credLog {
	return &credLog{t: t, entries: []entry.Entry{genesisEntry(t)}, seq: map[string]uint64{ownerCred: 1}}
}

func (l *credLog) last() entry.Entry { return l.entries[len(l.entries)-1] }

func (l *credLog) push(signer, kind string, body any) entry.Entry {
	l.t.Helper()
	l.seq[signer]++
	e := signed(l.t, signer, l.seq[signer], kind, body, l.last())
	l.entries = append(l.entries, e)
	return e
}

func (l *credLog) add(principal, credID string, pendingSeq uint64) entry.Entry {
	l.t.Helper()
	return l.push(credID, KindCredentialAdd, CredentialAddBody{
		Principal: principal, CredentialID: credID, PubCOSE: bytes.Repeat([]byte{9}, 40),
		Alg: -7, Device: "device-" + credID, AuthorPendingSeq: pendingSeq,
	})
}

func (l *credLog) fold() *State {
	l.t.Helper()
	st, err := Fold(l.entries, allowAll{})
	if err != nil {
		l.t.Fatal(err)
	}
	foldtest.Determinism(l.t, l.entries, newFolder)
	return st
}

// rejectedFor returns the recorded refusal for an entry.
func rejectedFor(t *testing.T, st *State, e entry.Entry) string {
	t.Helper()
	return st.Rejected[h(t, e)]
}

func TestG2FoldCred_SelfAddedIsPendingAndCannotSignAuthority(t *testing.T) {
	l := newCredLog(t)
	add := l.add(ownerID, "cred-phone", 1)
	byPending := l.push("cred-phone", KindPrincipalCreate, PrincipalCreateBody{ID: "agent-x", AccountType: AccountAgent, Rank: RankAgent})
	st := l.fold()
	c := st.Credentials["cred-phone"]
	if c == nil || c.Status != CredPending || c.AddedBy != h(t, add) {
		t.Fatalf("self-added credential: %+v", c)
	}
	if p := st.Pending[h(t, add)]; p == nil || p.Status != PendingOpen || p.Author != ownerID || p.Subject != "cred-phone" {
		t.Fatalf("pending change: %+v", p)
	}
	if st.Principals["agent-x"] != nil || rejectedFor(t, st, byPending) == "" {
		t.Fatal("a pending credential signed an authority entry")
	}
	for _, kind := range []string{KindPrincipalCreate, KindNodeEnrol, KindCredentialApprove, KindCredentialRevoke, "grant.issue", "recovery.sheet"} {
		if CanSign(c, kind) {
			t.Errorf("a pending credential may sign %s", kind)
		}
	}
	for _, kind := range []string{CapSignIn, CapContentWrite, CapSessionCert, KindGrantReduce, KindGrantRevoke} {
		if !CanSign(c, kind) {
			t.Errorf("a pending credential may not %s", kind)
		}
	}
	if !CanSign(st.Credentials[ownerCred], KindPrincipalCreate) {
		t.Fatal("the active genesis credential cannot sign authority")
	}
}

func TestG2FoldCred_GenesisCredentialNeverPending(t *testing.T) {
	st := newCredLog(t).fold()
	if st.Credentials[ownerCred].Status != CredActive || len(st.Pending) != 0 {
		t.Fatal("the genesis credential is pending")
	}
}

func TestG2FoldCred_ApprovalByOwnerPasskeyActivates(t *testing.T) {
	l := newCredLog(t)
	add := l.add(ownerID, "cred-phone", 1)
	appr := l.push(ownerCred, KindCredentialApprove, TargetBody{Target: h(t, add)})
	after := l.push("cred-phone", KindPrincipalCreate, PrincipalCreateBody{ID: "agent-x", AccountType: AccountAgent, Rank: RankAgent})
	st := l.fold()
	c := st.Credentials["cred-phone"]
	if c.Status != CredActive || c.ActivatedBy != h(t, appr) {
		t.Fatalf("credential after approval: %+v", c)
	}
	if p := st.Pending[h(t, add)]; p.Status != PendingApproved || p.ResolvedBy != h(t, appr) {
		t.Fatalf("pending after approval: %+v", p)
	}
	if st.Principals["agent-x"] == nil {
		t.Fatalf("the approved credential cannot sign authority: %s", rejectedFor(t, st, after))
	}
}

func TestG2FoldCred_ApprovalByPendingCredentialItselfRefused(t *testing.T) {
	l := newCredLog(t)
	add := l.add(ownerID, "cred-phone", 1)
	self := l.push("cred-phone", KindCredentialApprove, TargetBody{Target: h(t, add)})
	st := l.fold()
	if st.Credentials["cred-phone"].Status != CredPending || rejectedFor(t, st, self) == "" {
		t.Fatal("a pending credential approved itself")
	}
}

func TestG2FoldCred_ApprovalByAnotherPrincipalRefused(t *testing.T) {
	g := genesisEntry(t)
	admin := create(t, 2, "human-1", AccountHuman, RankAdmin, g)
	add := signed(t, "cred-phone", 1, KindCredentialAdd, CredentialAddBody{Principal: ownerID, CredentialID: "cred-phone", PubCOSE: []byte{1}, Alg: -7, Device: "device-1", AuthorPendingSeq: 1}, admin)
	st := NewState()
	for _, e := range []entry.Entry{g, admin, add} {
		if _, err := Apply(st, e, allowAll{}); err != nil {
			t.Fatal(err)
		}
	}
	st.Credentials["cred-admin"] = &Credential{ID: "cred-admin", Principal: "human-1", Status: CredActive, AddedBy: h(t, admin), ActivatedBy: h(t, admin)}
	other := signed(t, "cred-admin", 1, KindCredentialApprove, TargetBody{Target: h(t, add)}, add)
	if _, err := Apply(st, other, allowAll{}); !errors.Is(err, ErrNotInGate2) {
		t.Fatalf("approval by another person: want ErrNotInGate2, got %v", err)
	}
	if st.Credentials["cred-phone"].Status != CredPending {
		t.Fatal("another principal activated the credential")
	}
}

func TestG2FoldCred_NoTimeActivates(t *testing.T) {
	for _, at := range []uint64{0, 1, 1e12} {
		l := newCredLog(t)
		add := l.add(ownerID, "cred-phone", 1)
		// Later entries admitted at any checkpoint, carrying any claimed time.
		for i := 0; i < 3; i++ {
			e := l.push(ownerCred, KindPrincipalCreate, PrincipalCreateBody{ID: fmt.Sprintf("agent-%d", i), AccountType: AccountAgent, Rank: RankAgent, DisplayNameOpaque: fmt.Sprintf("time=%d", at)})
			e.Admission = &entry.Admission{Node: keyHex(0x4e), Parents: []string{h(t, add)}, CheckpointSeq: at + uint64(i), Nonce: fmt.Sprintf("n-%d-%d", at, i)}
			l.entries[len(l.entries)-1] = e
		}
		st := l.fold()
		if st.Credentials["cred-phone"].Status != CredPending || st.Pending[h(t, add)].Status != PendingOpen {
			t.Fatalf("time %d activated a pending credential", at)
		}
	}
}

func TestG2FoldCred_StillPendingAMillionCheckpointsLater(t *testing.T) {
	l := newCredLog(t)
	add := l.add(ownerID, "cred-phone", 1)
	e := l.push(ownerCred, KindNodeEnrol, NodeEnrolBody{Key: keyHex(0x71), Tier: TierShared})
	e.Admission = &entry.Admission{Node: keyHex(0x4e), Parents: []string{h(t, add)}, CheckpointSeq: 1_000_000, Nonce: "late"}
	l.entries[len(l.entries)-1] = e
	st := l.fold()
	if st.Credentials["cred-phone"].Status != CredPending {
		t.Fatal("a million checkpoints activated a pending credential")
	}
}

func TestG2FoldCred_WithdrawThenApproveRefused(t *testing.T) {
	l := newCredLog(t)
	add := l.add(ownerID, "cred-phone", 1)
	l.push(ownerCred, KindPendingWithdraw, TargetBody{Target: h(t, add)})
	appr := l.push(ownerCred, KindCredentialApprove, TargetBody{Target: h(t, add)})
	st := l.fold()
	if st.Pending[h(t, add)].Status != PendingWithdrawn || rejectedFor(t, st, appr) == "" {
		t.Fatal("an approval after a withdrawal took effect")
	}
	if c := st.Credentials["cred-phone"]; c.Status == CredActive || CanSign(c, CapSignIn) {
		t.Fatal("a withdrawn credential can still be used")
	}
}

func TestG2FoldCred_WithdrawOnlyByAuthor(t *testing.T) {
	g := genesisEntry(t)
	admin := create(t, 2, "human-1", AccountHuman, RankAdmin, g)
	add := signed(t, "cred-phone", 1, KindCredentialAdd, CredentialAddBody{Principal: ownerID, CredentialID: "cred-phone", PubCOSE: []byte{1}, Alg: -7, Device: "d", AuthorPendingSeq: 1}, admin)
	st := NewState()
	for _, e := range []entry.Entry{g, admin, add} {
		if _, err := Apply(st, e, allowAll{}); err != nil {
			t.Fatal(err)
		}
	}
	st.Credentials["cred-admin"] = &Credential{ID: "cred-admin", Principal: "human-1", Status: CredActive, AddedBy: h(t, admin), ActivatedBy: h(t, admin)}
	for _, kind := range []string{KindPendingWithdraw, KindPendingCleanup} {
		x := signed(t, "cred-admin", 1, kind, TargetBody{Target: h(t, add)}, add)
		if _, err := Apply(st, x, allowAll{}); !errors.Is(err, ErrNotAuthorized) {
			t.Fatalf("%s by someone else: want ErrNotAuthorized, got %v", kind, err)
		}
	}
}

func TestG2FoldCred_CleanupOnlyAfterWithdrawOrSupersede(t *testing.T) {
	l := newCredLog(t)
	a := l.add(ownerID, "cred-a", 1)
	b := l.add(ownerID, "cred-b", 2)
	early := l.push(ownerCred, KindPendingCleanup, TargetBody{Target: h(t, a)})
	l.push(ownerCred, KindPendingSupersede, SupersedeBody{Old: h(t, a), New: h(t, b)})
	clean := l.push(ownerCred, KindPendingCleanup, TargetBody{Target: h(t, a)})
	st := l.fold()
	if rejectedFor(t, st, early) == "" {
		t.Fatal("cleanup of an open pending change was accepted")
	}
	if rejectedFor(t, st, clean) != "" || st.Pending[h(t, a)].Status != PendingCleaned {
		t.Fatalf("cleanup after supersede: %s %+v", rejectedFor(t, st, clean), st.Pending[h(t, a)])
	}
	if st.Pending[h(t, b)].Status != PendingOpen || st.Credentials["cred-a"].Status == CredActive {
		t.Fatal("supersede had the wrong effect")
	}
}

func TestG2FoldCred_PendingCap(t *testing.T) {
	l := newCredLog(t)
	var adds []entry.Entry
	for i := 1; i <= 25; i++ {
		adds = append(adds, l.add(ownerID, fmt.Sprintf("cred-%02d", i), uint64(i)))
	}
	dropped := adds[:5]
	appr := l.push(ownerCred, KindCredentialApprove, TargetBody{Target: h(t, dropped[0])})
	keptAppr := l.push(ownerCred, KindCredentialApprove, TargetBody{Target: h(t, adds[5])})
	clean := l.push(ownerCred, KindPendingCleanup, TargetBody{Target: h(t, dropped[1])})
	st := l.fold()
	open := 0
	for _, p := range st.Pending {
		if p.Status == PendingOpen {
			open++
		}
	}
	if open != 19 { // 20 kept, one of them then approved
		t.Fatalf("open pending: %d", open)
	}
	for i, d := range dropped {
		p := st.Pending[h(t, d)]
		if i == 1 {
			if p.Status != PendingCleaned {
				t.Fatalf("cleanup of a dropped change: %+v", p)
			}
		} else if p.Status != PendingDropped {
			t.Fatalf("change %d not dropped: %+v", i, p)
		}
		c := st.Credentials[fmt.Sprintf("cred-%02d", i+1)]
		if c.Status == CredActive || CanSign(c, CapSignIn) {
			t.Fatalf("dropped credential %d still has effect", i)
		}
	}
	if rejectedFor(t, st, appr) == "" {
		t.Fatal("an approval of a dropped change took effect")
	}
	if rejectedFor(t, st, keptAppr) != "" || st.Credentials["cred-06"].Status != CredActive {
		t.Fatal("an approval of a kept change failed")
	}
	if rejectedFor(t, st, clean) != "" {
		t.Fatalf("cleanup of a dropped change refused: %s", rejectedFor(t, st, clean))
	}
}

func TestG2FoldCred_CapDropOrderUsesSeqThenHash(t *testing.T) {
	l := newCredLog(t)
	// 21 changes, two of them sharing the lowest author_pending_seq: the one
	// with the smaller entry hash is dropped.
	a := l.add(ownerID, "cred-a", 1)
	b := l.add(ownerID, "cred-b", 1)
	for i := 2; i <= 20; i++ {
		l.add(ownerID, fmt.Sprintf("cred-%02d", i), uint64(i))
	}
	st := l.fold()
	lo, hi := a, b
	if h(t, b) < h(t, a) {
		lo, hi = b, a
	}
	if st.Pending[h(t, lo)].Status != PendingDropped || st.Pending[h(t, hi)].Status != PendingOpen {
		t.Fatal("the drop order is not (author_pending_seq, entry hash)")
	}
}

func TestG2FoldCred_RevokeOnlyCredentialRefused(t *testing.T) {
	g := genesisEntry(t)
	admin := create(t, 2, "human-1", AccountHuman, RankAdmin, g)
	st := NewState()
	for _, e := range []entry.Entry{g, admin} {
		if _, err := Apply(st, e, allowAll{}); err != nil {
			t.Fatal(err)
		}
	}
	st.Credentials["cred-admin"] = &Credential{ID: "cred-admin", Principal: "human-1", Status: CredActive, AddedBy: h(t, admin), ActivatedBy: h(t, admin)}
	rv := signed(t, "cred-admin", 1, KindCredentialRevoke, TargetBody{Target: "cred-admin"}, admin)
	if _, err := Apply(st, rv, allowAll{}); !errors.Is(err, ErrLastCredential) {
		t.Fatalf("want ErrLastCredential, got %v", err)
	}
	if st.Credentials["cred-admin"].Status != CredActive {
		t.Fatal("the only credential was revoked")
	}
}

func TestG2FoldCred_RevokeOwnCredentialWithAnotherLeft(t *testing.T) {
	l := newCredLog(t)
	add := l.add(ownerID, "cred-phone", 1)
	l.push(ownerCred, KindCredentialApprove, TargetBody{Target: h(t, add)})
	rv := l.push("cred-phone", KindCredentialRevoke, TargetBody{Target: ownerCred})
	after := l.push(ownerCred, KindPrincipalCreate, PrincipalCreateBody{ID: "agent-x", AccountType: AccountAgent, Rank: RankAgent})
	st := l.fold()
	if rejectedFor(t, st, rv) != "" || st.Credentials[ownerCred].Status != CredRevoked {
		t.Fatalf("revoke: %s", rejectedFor(t, st, rv))
	}
	if rejectedFor(t, st, after) == "" {
		t.Fatal("a revoked credential still signs")
	}
}

func TestG2FoldCred_RevokeRules(t *testing.T) {
	l := newCredLog(t)
	add := l.add(ownerID, "cred-phone", 1)
	pend := l.push(ownerCred, KindCredentialRevoke, TargetBody{Target: "cred-phone"})
	ghost := l.push(ownerCred, KindCredentialRevoke, TargetBody{Target: "cred-nobody"})
	st := l.fold()
	if rejectedFor(t, st, pend) == "" {
		t.Fatal("a pending credential was revoked instead of withdrawn")
	}
	if rejectedFor(t, st, ghost) == "" {
		t.Fatal("an unknown credential was revoked")
	}
	_ = add
}

func TestG2FoldCred_SoloOwnerWithSheetMayRevokeLastPasskey(t *testing.T) {
	l := newCredLog(t)
	rv := l.push(ownerCred, KindCredentialRevoke, TargetBody{Target: ownerCred})
	st := l.fold()
	if rejectedFor(t, st, rv) != "" || st.Credentials[ownerCred].Status != CredRevoked {
		t.Fatalf("the sheet holder could not revoke the last passkey: %s", rejectedFor(t, st, rv))
	}
}

func TestG2FoldCred_AddRules(t *testing.T) {
	l := newCredLog(t)
	cosigned := l.add(ownerID, "cred-a", 1)
	cosigned.Signatures = []entry.Signature{{Signer: entry.Signer{Kind: entry.SignerCredential, ID: ownerCred}, Alg: "es256", Sig: []byte{1}}}
	l.entries[len(l.entries)-1] = cosigned
	other := l.push(ownerCred, KindCredentialAdd, CredentialAddBody{Principal: ownerID, CredentialID: "cred-b", PubCOSE: []byte{1}, Alg: -7, Device: "d", AuthorPendingSeq: 2})
	dup := l.push(ownerCred, KindCredentialAdd, CredentialAddBody{Principal: ownerID, CredentialID: ownerCred, PubCOSE: []byte{1}, Alg: -7, Device: "d", AuthorPendingSeq: 3})
	ghost := l.add("nobody", "cred-c", 4)
	badAlg := l.push("cred-d", KindCredentialAdd, CredentialAddBody{Principal: ownerID, CredentialID: "cred-d", PubCOSE: []byte{1}, Alg: 99, Device: "d", AuthorPendingSeq: 5})
	st := l.fold()
	for name, e := range map[string]entry.Entry{"co-signed": cosigned, "signed by another key": other, "existing id": dup, "unknown principal": ghost, "bad alg": badAlg} {
		if rejectedFor(t, st, e) == "" {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestG2FoldCred_DeclineRecordsObjectionOnly(t *testing.T) {
	l := newCredLog(t)
	add := l.add(ownerID, "cred-phone", 1)
	l.push(ownerCred, KindCredentialDecline, TargetBody{Target: h(t, add)})
	st := l.fold()
	if st.Pending[h(t, add)].Status != PendingOpen || st.Credentials["cred-phone"].Status != CredPending {
		t.Fatal("a decline changed the pending change")
	}
}

func TestG2FoldCred_MultiUserKindsRefused(t *testing.T) {
	g := genesisEntry(t)
	for _, kind := range []string{"mode.switch", "rank.change", "peer.approve"} {
		st := NewState()
		Apply(st, g, allowAll{})
		x := signed(t, ownerCred, 2, kind, map[string]string{"x": "y"}, g)
		if _, err := Apply(st, x, allowAll{}); !errors.Is(err, ErrNotInGate2) {
			t.Fatalf("%s: want ErrNotInGate2, got %v", kind, err)
		}
	}
}

func TestG2FoldCred_EventsOncePerEntry(t *testing.T) {
	l := newCredLog(t)
	f := newFolder()
	f.Add(l.entries[0])
	add := l.add(ownerID, "cred-a", 1)
	count := map[string]int{}
	record := func(ev []Event) {
		for _, e := range ev {
			count[e.Kind]++
			if e.Kind != EventChangePending && e.Kind != EventCredentialAdded && e.Kind != EventChangeApproved &&
				e.Kind != EventChangeObjected && e.Kind != EventChangeWithdrawn {
				continue
			}
			if e.Principal != ownerID {
				t.Errorf("event %s names principal %q", e.Kind, e.Principal)
			}
		}
	}
	ev, _ := f.Add(add)
	record(ev)
	for _, e := range ev {
		if e.Kind == EventCredentialAdded && e.Device != "device-cred-a" {
			t.Errorf("credential.added names device %q", e.Device)
		}
	}
	for _, e := range []entry.Entry{
		l.push(ownerCred, KindCredentialDecline, TargetBody{Target: h(t, add)}),
		l.push(ownerCred, KindCredentialApprove, TargetBody{Target: h(t, add)}),
	} {
		ev, _ := f.Add(e)
		record(ev)
	}
	b := l.add(ownerID, "cred-b", 2)
	ev, _ = f.Add(b)
	record(ev)
	ev, _ = f.Add(l.push(ownerCred, KindPendingWithdraw, TargetBody{Target: h(t, b)}))
	record(ev)
	want := map[string]int{EventCredentialAdded: 2, EventChangePending: 2, EventChangeObjected: 1, EventChangeApproved: 1, EventChangeWithdrawn: 1}
	for k, n := range want {
		if count[k] != n {
			t.Errorf("event %s emitted %d times, want %d", k, count[k], n)
		}
	}
	for k := range count {
		for _, e := range []string{"pub", "cose", "secret"} {
			if bytes.Contains([]byte(k), []byte(e)) {
				t.Errorf("event kind %s looks like it carries key material", k)
			}
		}
	}
	foldtest.Determinism(t, l.entries, newFolder)
}

func TestG2FoldCred_ConcurrentWithdrawBeatsApproval(t *testing.T) {
	g := genesisEntry(t)
	add := signed(t, "cred-phone", 1, KindCredentialAdd, CredentialAddBody{Principal: ownerID, CredentialID: "cred-phone", PubCOSE: []byte{1}, Alg: -7, Device: "d", AuthorPendingSeq: 1}, g)
	appr := signed(t, ownerCred, 2, KindCredentialApprove, TargetBody{Target: h(t, add)}, add)
	wd := signed(t, ownerCred, 3, KindPendingWithdraw, TargetBody{Target: h(t, add)}, add)
	entries := []entry.Entry{g, add, appr, wd}
	foldtest.Determinism(t, entries, newFolder)
	st, _ := Fold(entries, allowAll{})
	if st.Credentials["cred-phone"].Status == CredActive || st.Pending[h(t, add)].Status != PendingWithdrawn {
		t.Fatalf("a concurrent approval beat the withdrawal: %+v %+v", st.Credentials["cred-phone"], st.Pending[h(t, add)])
	}
}
