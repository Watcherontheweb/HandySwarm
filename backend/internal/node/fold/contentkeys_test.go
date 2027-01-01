package fold

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// G3-41: content-key generations and per-credential wraps (plan 4.9). The
// G3-30 household; flag 1 default: generation starts are derived by the fold.

func ckE(t *testing.T, who string, seq uint64, kind string, body any, parents ...entry.Entry) entry.Entry {
	return hhE(t, who, seq, kind, body, parents...)
}

func ckPub(t *testing.T, who string, seq uint64, p string, gen uint32, parents ...entry.Entry) entry.Entry {
	return ckE(t, who, seq, KindContentKeyPublish, ContentKeyPublishBody{Principal: p, Generation: gen, PublicKey: strings.Repeat("ab", 32)}, parents...)
}

func ckWrap(t *testing.T, who string, seq uint64, p string, gen uint32, cred string, parents ...entry.Entry) entry.Entry {
	return ckE(t, who, seq, KindContentKeyWrap, ContentKeyWrapBody{Principal: p, Generation: gen, CredentialID: cred, Wrapped: []byte("ciphertext")}, parents...)
}

// ckBase: adult-a publishes generation 1 and wraps it to cred-adult-a.
func ckBase(t *testing.T) (log []entry.Entry, pub, wrap entry.Entry) {
	_, log = ipState(t)
	pub = ckPub(t, "adult-a", 10, "adult-a", 1, log[1])
	wrap = ckWrap(t, "adult-a", 11, "adult-a", 1, "cred-adult-a", pub)
	return log, pub, wrap
}

func ckState(t *testing.T, log []entry.Entry, extra ...entry.Entry) *State {
	return rcSeeded(t, log, hhMut, extra...)
}

func ckGen(t *testing.T, st *State, p string) (uint32, bool) {
	v := ckFull(st)
	return CurrentGeneration(v, p), Wrappable(v, p)
}

func ckRevokeAll(t *testing.T, seq uint64, p string, parents ...entry.Entry) entry.Entry {
	return ckE(t, gtOwner, seq, KindSessionRevokeAll, SessionRevokeAllBody{Principal: p}, parents...)
}

func TestG3ContentKeys_PublishAndWrap(t *testing.T) {
	log, pub, wrap := ckBase(t)
	st := ckState(t, log, pub, wrap)
	coApplied(t, st, pub, wrap)
	if g, ok := ckGen(t, st, "adult-a"); g != 1 || !ok {
		t.Fatalf("generation %d wrappable %v", g, ok)
	}
	if !HasWrap(ckFull(st), "adult-a", "cred-adult-a") {
		t.Fatal("wrap not recorded")
	}
}

func TestG3ContentKeys_GenerationStartsOnRevocationForCause(t *testing.T) {
	log, pub, wrap := ckBase(t)
	rv := ckRevokeAll(t, 20, "adult-a", wrap)
	st := ckState(t, log, pub, wrap, rv)
	coApplied(t, st, rv)
	if g, ok := ckGen(t, st, "adult-a"); g != 1 || ok {
		t.Fatalf("after a revocation for cause: generation %d wrappable %v", g, ok)
	}
	if p := PendingGeneration(ckFull(st), "adult-a"); p != 2 {
		t.Fatalf("started generation %d, want 2", p)
	}
}

func TestG3ContentKeys_GenerationStartsOnKeyHoldingCredentialRevocation(t *testing.T) {
	log, pub, wrap := ckBase(t)
	// cred-adult-a is adult-a's sole credential and holds a wrap.
	rv := ckE(t, gtOwner, 20, KindCredentialRevoke, TargetBody{Target: "cred-adult-a"}, wrap)
	st := ckState(t, log, pub, wrap, rv)
	coApplied(t, st, rv)
	if PendingGeneration(ckFull(st), "adult-a") != 2 {
		t.Fatal("revoking the sole key-holding credential did not start a generation")
	}
	// A credential that never held a wrap starts nothing.
	rz := ckE(t, gtOwner, 20, KindCredentialRevoke, TargetBody{Target: "cred-adult-z"}, wrap)
	st = ckState(t, log, pub, wrap, rz)
	coApplied(t, st, rz)
	if PendingGeneration(ckFull(st), "adult-z") != 0 {
		t.Fatal("a credential without keys started a generation")
	}
}

func TestG3ContentKeys_StartIdempotent(t *testing.T) {
	log, pub, wrap := ckBase(t)
	r1 := ckRevokeAll(t, 20, "adult-a", wrap)
	r2 := ckRevokeAll(t, 21, "adult-a", r1)
	st := ckState(t, log, pub, wrap, r1, r2)
	if PendingGeneration(ckFull(st), "adult-a") != 2 {
		t.Fatal("two starts made more than one unpublished generation")
	}
	// The start kind itself is not appended by nodes (flag 1 default).
	s := ckE(t, "adult-a", 30, KindContentKeyGenerationStart, ContentKeyGenerationStartBody{Principal: "adult-a", Generation: 2, Cause: "x"}, r2)
	if why := prRefused(t, ckState(t, log, pub, wrap, r1, r2, s), s); why == "" {
		t.Fatal("an appended generation start applied")
	}
}

func TestG3ContentKeys_PublishedByRemainingCredentialOrSheet(t *testing.T) {
	log, pub, wrap := ckBase(t)
	rv := ckRevokeAll(t, 20, "adult-a", wrap)
	p2 := ckPub(t, "adult-a", 21, "adult-a", 2, rv)
	st := ckState(t, log, pub, wrap, rv, p2)
	coApplied(t, st, p2)
	if g, ok := ckGen(t, st, "adult-a"); g != 2 || !ok {
		t.Fatalf("published generation %d wrappable %v", g, ok)
	}
	// The sheet may publish.
	ps := rvSheet(t, rvE(t, "", 40, KindContentKeyPublish, ContentKeyPublishBody{Principal: "adult-a", Generation: 2, PublicKey: strings.Repeat("cd", 32)}, rv))
	st = ckState(t, log, pub, wrap, rv, ps)
	coApplied(t, st, ps)
	// Another person may not; nor a skipped or repeated generation.
	other := ckPub(t, "adult-z", 21, "adult-a", 2, rv)
	if why := prRefused(t, ckState(t, log, pub, wrap, rv, other), other); why == "" {
		t.Fatal("another person published")
	}
	skip := ckPub(t, "adult-a", 21, "adult-a", 3, rv)
	if why := prRefused(t, ckState(t, log, pub, wrap, rv, skip), skip); why == "" {
		t.Fatal("a skipped generation published")
	}
	again := ckPub(t, "adult-a", 21, "adult-a", 2, wrap)
	if why := prRefused(t, ckState(t, log, pub, wrap, again), again); why == "" {
		t.Fatal("a generation published with none started")
	}
}

func TestG3ContentKeys_CarriedByRecoveryEntry(t *testing.T) {
	_, log := ipState(t)
	on := log[1]
	pub := ckPub(t, "adult-c", 10, "adult-c", 1, on)
	wrap := ckWrap(t, "adult-c", 11, "adult-c", 1, "cred-adult-c", pub)
	offer := prOffer(t, "adult-a", 10, "adult-c", "rec-k", prCode(51), wrap)
	reg := prRegister(t, prCode(51), "rec-k", "cred-ck", "dev-ck", "personal", offer)
	carry := func(gen uint32) entry.Entry {
		ck, _ := json.Marshal(CarriedContentKey{Generation: gen, PublicKey: strings.Repeat("ef", 32), Wrap: []byte("ciphertext")})
		b := RecoveryBindBody{Target: "adult-c", RecoveryID: "rec-k", CredentialID: "cred-ck", PubHash: prPubHash("cred-ck"), ContentKey: ck}
		return ppSigned(t, rvE(t, "cred-adult-a", 11, KindRecoveryBind, b, reg), "dev-adult-a", "adult-a")
	}
	bind := carry(2)
	st := ckState(t, log, pub, wrap, offer, reg, bind)
	coApplied(t, st, bind)
	v := ckFull(st)
	if CurrentGeneration(v, "adult-c") != 2 || !Wrappable(v, "adult-c") || !HasWrap(v, "adult-c", "cred-ck") {
		t.Fatalf("carried generation not published: gen %d", CurrentGeneration(v, "adult-c"))
	}
	// A carried generation that is not the next one publishes nothing.
	st = ckState(t, log, pub, wrap, offer, reg, carry(5))
	v = ckFull(st)
	if CurrentGeneration(v, "adult-c") != 1 || Wrappable(v, "adult-c") {
		t.Fatal("a wrong carried generation was published")
	}
}

func TestG3ContentKeys_NoWrapToOldGeneration(t *testing.T) {
	log, pub, wrap := ckBase(t)
	rv := ckRevokeAll(t, 20, "adult-a", wrap)
	old := ckWrap(t, "adult-a", 21, "adult-a", 1, "cred-adult-a", rv)
	if why := prRefused(t, ckState(t, log, pub, wrap, rv, old), old); why == "" {
		t.Fatal("wrapped to the old generation after a start")
	}
	p2 := ckPub(t, "adult-a", 21, "adult-a", 2, rv)
	old2 := ckWrap(t, "adult-a", 22, "adult-a", 1, "cred-adult-a", p2)
	if why := prRefused(t, ckState(t, log, pub, wrap, rv, p2, old2), old2); why == "" {
		t.Fatal("wrapped to the old generation after publishing a new one")
	}
}

func TestG3ContentKeys_PendingCredentialNoWrap(t *testing.T) {
	log, pub, wrap := ckBase(t)
	w := ckWrap(t, "adult-a", 20, "adult-a", 1, "cred-adult-a-pend", wrap)
	if why := prRefused(t, ckState(t, log, pub, wrap, w), w); why == "" {
		t.Fatal("a pending credential received a wrap")
	}
	// Nor a credential of someone else.
	x := ckWrap(t, "adult-a", 20, "adult-a", 1, "cred-adult-z", wrap)
	if why := prRefused(t, ckState(t, log, pub, wrap, x), x); why == "" {
		t.Fatal("wrapped to another person's credential")
	}
}

func TestG3ContentKeys_NotOnSignOutOrExpiry(t *testing.T) {
	log, pub, wrap := ckBase(t)
	// Signing out one session is not a revocation for cause of the person.
	so := ckE(t, "adult-a", 20, KindSessionRevoke, SessionRevokeBody{SessionID: "s-1"}, wrap)
	st := ckState(t, log, pub, wrap, so)
	coApplied(t, st, so)
	if g, ok := ckGen(t, st, "adult-a"); g != 1 || !ok {
		t.Fatal("a sign-out started a generation")
	}
}

func TestG3ContentKeys_ThreeNode(t *testing.T) {
	log, pub, wrap := ckBase(t)
	rv := ckRevokeAll(t, 20, "adult-a", wrap)
	p2 := ckPub(t, "adult-a", 21, "adult-a", 2, rv)
	w2 := ckWrap(t, "adult-a", 22, "adult-a", 2, "cred-adult-a", p2)
	st := ckState(t, log, pub, wrap, rv, p2, w2)
	coApplied(t, st, pub, wrap, rv, p2, w2)
	h0, _ := st.Hash()
	if h1, _ := ckState(t, log, w2, p2, rv, wrap, pub).Hash(); h1 != h0 {
		t.Fatal("arrival order changed the content-key fold")
	}
	if g, ok := ckGen(t, st, "adult-a"); g != 2 || !ok {
		t.Fatalf("generation %d wrappable %v", g, ok)
	}
}

// ckFull is a view over the whole state (the derivation reads the state).
func ckFull(st *State) *View { return &View{st: st} }

// ckSheet signs e as the sheet with key tag.
func ckSheet(e entry.Entry, tag byte) entry.Entry {
	e.Signer = entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(smPub(tag))}
	e.Signatures = []entry.Signature{{Signer: e.Signer, Alg: "Ed25519", Sig: []byte{1}}}
	return e
}

// G3-41b: a sheet.recover starts the owner's next generation (post-apply
// hook); the sheet then publishes it and wraps it to the recovered credential.
func TestG3ContentKeys_SheetRecoverStartsGeneration(t *testing.T) {
	g := gtGenesis(t)
	pk := strings.Repeat("ab", 32)
	pub := rvE(t, "cred-owner", 2, KindContentKeyPublish, ContentKeyPublishBody{Principal: gtOwner, Generation: 1, PublicKey: pk}, g)
	wrap := rvE(t, "cred-owner", 3, KindContentKeyWrap, ContentKeyWrapBody{Principal: gtOwner, Generation: 1, CredentialID: "cred-owner", Wrapped: []byte("ciphertext")}, pub)
	body := SheetRecoverBody{
		Generation: 1, RecoveryNonce: strings.Repeat("0", 30) + "01", PreviousRecoveryHash: gtHash(t, g),
		Credential: RecoveryCredential{ID: "cred-rec", PubCOSE: []byte{9, 9}, Alg: -7},
		Device:     RecoveryDevice{Node: "node-new"},
		NewSheet:   &SheetSpec{Generation: 2, SignPub: smPub(0x54), AgeRecipient: bytes.Repeat([]byte{0x54}, 32), Wraps: json.RawMessage(`{"owner":"wrapped"}`)},
	}
	rec := ckSheet(rvE(t, "", 1, KindSheetRecover, body, wrap), 0x53)
	st := rvApply(t, []entry.Entry{g, pub, wrap, rec}, nil)
	coApplied(t, st, pub, wrap, rec)
	v := ckFull(st)
	if PendingGeneration(v, gtOwner) != 2 || Wrappable(v, gtOwner) {
		t.Fatalf("sheet.recover did not start generation 2 (current %d)", CurrentGeneration(v, gtOwner))
	}
	p2 := ckSheet(rvE(t, "", 2, KindContentKeyPublish, ContentKeyPublishBody{Principal: gtOwner, Generation: 2, PublicKey: pk}, rec), 0x54)
	w2 := ckSheet(rvE(t, "", 3, KindContentKeyWrap, ContentKeyWrapBody{Principal: gtOwner, Generation: 2, CredentialID: "cred-rec", Wrapped: []byte("ciphertext")}, p2), 0x54)
	st = rvApply(t, []entry.Entry{g, pub, wrap, rec, p2, w2}, nil)
	coApplied(t, st, p2, w2)
	v = ckFull(st)
	if CurrentGeneration(v, gtOwner) != 2 || !Wrappable(v, gtOwner) || !HasWrap(v, gtOwner, "cred-rec") {
		t.Fatal("the sheet did not publish and wrap the new generation")
	}
	// The retired sheet may not publish.
	old := ckSheet(rvE(t, "", 2, KindContentKeyPublish, ContentKeyPublishBody{Principal: gtOwner, Generation: 2, PublicKey: pk}, rec), 0x53)
	st = rvApply(t, []entry.Entry{g, pub, wrap, rec, old}, nil)
	if prRefused(t, st, old) == "" {
		t.Fatal("the retired sheet published")
	}
}

func TestG3ContentKeys_AfterKindHookRegistered(t *testing.T) {
	if len(afterKinds[KindSheetRecover]) == 0 {
		t.Fatal("no post-apply hook on sheet.recover")
	}
}
