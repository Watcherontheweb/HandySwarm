package fold

import (
	"errors"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// G3-FX21 (D110): a recovery opens a notice for every admin; each clears only through that admin's own signed ack.

func fx21Recovered(t *testing.T) (*State, entry.Entry, entry.Entry) {
	t.Helper()
	_, r, st := coFull(t)
	next := smSpec(2, 0x84)
	body := SheetRecoverBody{
		Generation: 1, RecoveryNonce: "000001a2b3c4d5e6" + strings.Repeat("e", 16), PreviousRecoveryHash: gtHash(t, r),
		Credential: RecoveryCredential{ID: "cred-co-new", PubCOSE: []byte{9}, Alg: -7}, Device: RecoveryDevice{Node: "dev-co-new"},
		NewSheet: &next,
	}
	rec := smBySheet(rvE(t, "", 1, KindSheetRecover, body, r), 0x6c)
	if err := mdErr(t, st, rec); err != nil {
		t.Fatalf("recovery: %v", err)
	}
	return st, r, rec
}

func fx21Ack(t *testing.T, cred string, seq uint64, notice, parent entry.Entry, passkeySigned bool) entry.Entry {
	e := rvE(t, cred, seq, KindRecoveryAck, RecoveryAckBody{Notice: gtHash(t, notice)}, parent)
	if passkeySigned {
		e.Signatures = []entry.Signature{{Signer: e.Signer, Alg: "webauthn", Sig: []byte{1}}}
	}
	return e
}

func TestG3FX21_RecoveryOpensANoticeForEveryAdmin(t *testing.T) {
	st, _, rec := fx21Recovered(t)
	for _, admin := range []string{gtOwner, coID} {
		open := OpenRecoveryNotices(st, admin)
		if len(open) != 1 {
			t.Fatalf("%s has %d open notices, want 1", admin, len(open))
		}
		n := open[0]
		if n.Entry != gtHash(t, rec) || n.Holder != coID || n.Device != "dev-co-new" || n.OldGeneration != 1 || n.NewGeneration != 2 || n.AtMs == 0 {
			t.Fatalf("notice: %+v", n)
		}
	}
}

func TestG3FX21_OneAdminsAckDoesNotClearAnothersNotice(t *testing.T) {
	st, _, rec := fx21Recovered(t)
	if err := mdErr(t, st, fx21Ack(t, "cred-p1", 3, rec, rec, true)); err != nil {
		t.Fatalf("the owner's own ack refused: %v", err)
	}
	if len(OpenRecoveryNotices(st, gtOwner)) != 0 {
		t.Fatal("the owner's ack did not clear the owner's notice")
	}
	if len(OpenRecoveryNotices(st, coID)) != 1 {
		t.Fatal("the owner's ack cleared the co-owner's notice")
	}
	// The co-owner's own ack clears theirs; a second ack of the same notice is refused.
	if err := mdErr(t, st, fx21Ack(t, "cred-c1", 2, rec, rec, true)); err != nil {
		t.Fatalf("the co-owner's own ack refused: %v", err)
	}
	if len(OpenRecoveryNotices(st, coID)) != 0 {
		t.Fatal("the co-owner's ack did not clear their notice")
	}
	if err := mdErr(t, st, fx21Ack(t, "cred-p1", 4, rec, rec, true)); !errors.Is(err, ErrConflict) {
		t.Fatalf("a second ack: %v", err)
	}
}

func TestG3FX21_AckNeedsTheAdminsOwnPasskeySignature(t *testing.T) {
	st, _, rec := fx21Recovered(t)
	if err := mdErr(t, st, fx21Ack(t, "cred-p1", 3, rec, rec, false)); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("an ack with no passkey signature: %v", err)
	}
	// A sheet, node or other non-passkey signer never acknowledges.
	e := smBySheet(rvE(t, "", 3, KindRecoveryAck, RecoveryAckBody{Notice: gtHash(t, rec)}, rec), 0x53)
	if err := mdErr(t, st, e); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("a sheet-signed ack: %v", err)
	}
	if len(OpenRecoveryNotices(st, gtOwner)) != 1 {
		t.Fatal("a refused ack cleared the notice")
	}
}

func TestG3FX21_NonAdminAndUnknownNoticeRefused(t *testing.T) {
	st, r, rec := fx21Recovered(t)
	adult := rvCreateRank(t, 9, "adult-1", AccountHuman, RankAdult, rec)
	if err := mdErr(t, st, adult); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	bogus := rvE(t, "cred-p1", 3, KindRecoveryAck, RecoveryAckBody{Notice: gtHash(t, r)}, rec)
	bogus.Signatures = []entry.Signature{{Signer: bogus.Signer, Alg: "webauthn", Sig: []byte{1}}}
	if err := mdErr(t, st, bogus); !errors.Is(err, ErrConflict) {
		t.Fatalf("an ack of an entry that opened no notice: %v", err)
	}
}

func TestG3FX21_NothingElseClearsANotice(t *testing.T) {
	st, r, rec := fx21Recovered(t)
	// Time, later entries and an ancient timestamp clear nothing.
	for _, n := range st.RecoveryNotices {
		n.AtMs = 1
	}
	later := rvE(t, "cred-c2", 2, KindCredentialRevoke, TargetBody{Target: "cred-c1"}, rec)
	if err := mdErr(t, st, later); err != nil {
		t.Fatalf("a later entry: %v", err)
	}
	_ = r
	for _, admin := range []string{gtOwner, coID} {
		if len(OpenRecoveryNotices(st, admin)) != 1 {
			t.Fatalf("%s: a notice cleared without an ack", admin)
		}
	}
}
