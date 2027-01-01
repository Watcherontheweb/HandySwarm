package session

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"

	"skeinworks/shim/internal/node/fold"
)

// G2-47R HIGH-1: the bridge must not lose a revocation to ordering or to a revoker error.

func TestG2RevokeBridge47R_OutOfOrderPositionsBothApplied(t *testing.T) {
	spy := &bridgeSpy{}
	b := NewBridge(spy)
	if err := b.Apply([]RevokeEvent{{Pos: 6, Kind: fold.KindSessionRevoke, SessionID: "s2"}}); err != nil {
		t.Fatal(err)
	}
	if err := b.Apply([]RevokeEvent{{Pos: 5, Kind: fold.KindSessionRevokeAll, Principal: "p1"}}); err != nil {
		t.Fatal(err)
	}
	if len(spy.sessions) != 1 || len(spy.all) != 1 {
		t.Fatalf("both revocations must reach the registry, sessions %v principals %v", spy.sessions, spy.all)
	}
}

func TestG2RevokeBridge47R_ErrorThenRetryEndsSession(t *testing.T) {
	spy := &bridgeSpy{failAll: true}
	b := NewBridge(spy)
	ev := []RevokeEvent{{Pos: 5, Kind: fold.KindSessionRevokeAll, Principal: "p1"}}
	if err := b.Apply(ev); err == nil {
		t.Fatal("a revoker error must be returned")
	}
	spy.failAll = false
	if err := b.Apply(ev); err != nil {
		t.Fatal(err)
	}
	if len(spy.all) != 2 {
		t.Fatalf("the retry must reach the revoker again, calls %v", spy.all)
	}
	if err := b.Apply(ev); err != nil || len(spy.all) != 2 {
		t.Fatalf("a handled position runs once, err %v calls %v", err, spy.all)
	}
}

func TestG2RevokeBridge47R_ErrorDoesNotSkipLaterEvents(t *testing.T) {
	spy := &bridgeSpy{failAll: true}
	b := NewBridge(spy)
	_ = b.Apply([]RevokeEvent{{Pos: 5, Kind: fold.KindSessionRevokeAll, Principal: "p1"}})
	if err := b.Apply([]RevokeEvent{{Pos: 7, Kind: fold.KindSessionRevoke, SessionID: "s9"}}); err != nil {
		t.Fatal(err)
	}
	if len(spy.sessions) != 1 {
		t.Fatalf("a later event must still be handled, sessions %v", spy.sessions)
	}
}

type endedSpy struct{ bridgeSpy }

func (e *endedSpy) RevokeSession(string) error { return ErrSessionEnded }

func TestG2RevokeBridge47R_AlreadyEndedSessionIsHandled(t *testing.T) {
	b := NewBridge(&endedSpy{})
	if err := b.Apply([]RevokeEvent{{Pos: 3, Kind: fold.KindSessionRevoke, SessionID: "s1"}}); err != nil {
		t.Fatalf("a session that already ended needs nothing more: %v", err)
	}
}

// G2-47R HIGH-2: SignIns consults the fold side and its own revoke-all latch.

type foldsFake struct {
	revoked map[string]bool
	asked   []uint64
}

func (f *foldsFake) SessionRevoked(principal, sessionID string, certPos uint64) bool {
	f.asked = append(f.asked, certPos)
	return f.revoked[sessionID]
}

func signInDone47R(t *testing.T, s *SignIns, foldPos uint64) string {
	t.Helper()
	pub := make([]byte, 32)
	rand.Read(pub)
	rid, n, _ := s.OpenSignIn(context.Background(), pub, "client-1", "browser-1", TierPersonal, "https://gui.example")
	cred, _ := s.ExchangeSignIn(n, "client-1", "tab-1")
	cert := Certificate{Principal: "owner-1", SessionPub: pub, Node: "node-a", ClientNode: "client-1", DeviceTier: TierPersonal, IssuedAtMs: 1000, FoldPos: foldPos, Scope: []string{ScopeContent, ScopeChat, ScopeToolLow, ScopeToolMedium}}
	if err := s.FinishSignIn(cred, "client-1", "tab-1", CertPreimage(cert), []byte("sig")); err != nil {
		t.Fatal(err)
	}
	return rid
}

func TestG2SignIn47R_BeginRefusedAfterRevokeAll(t *testing.T) {
	s := testSignIns(t, &signinClock{now: 1000})
	rid := signInDone47R(t, s, 0)
	if err := NewBridge(s).Apply([]RevokeEvent{{Pos: 5, Kind: fold.KindSessionRevokeAll, Principal: "owner-1"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BeginSession(rid, "sess-1", "browser-1"); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("a certificate issued before the revoke_all must not start a session, got %v", err)
	}
}

func TestG2SignIn47R_SignInAfterRevokeAllStillWorks(t *testing.T) {
	s := testSignIns(t, &signinClock{now: 1000})
	if err := s.ApplyRevocation("owner-1", true); err != nil {
		t.Fatal(err)
	}
	rid := signInDone47R(t, s, 0)
	if _, err := s.BeginSession(rid, "sess-1", "browser-1"); err != nil {
		t.Fatalf("a fresh sign-in after the revoke_all is allowed: %v", err)
	}
}

func TestG2SignIn47R_FinishRefusedWhenPinnedBeforeRevokeAll(t *testing.T) {
	s := testSignIns(t, &signinClock{now: 1000})
	pub := make([]byte, 32)
	rid, n, _ := s.OpenSignIn(context.Background(), pub, "client-1", "browser-1", TierPersonal, "https://gui.example")
	_ = rid
	cred, _ := s.ExchangeSignIn(n, "client-1", "tab-1")
	if _, err := s.ViewPageSignIn(cred, "client-1", "tab-1"); err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyRevocation("owner-1", true); err != nil {
		t.Fatal(err)
	}
	cert := Certificate{Principal: "owner-1", SessionPub: pub, Node: "node-a", ClientNode: "client-1", DeviceTier: TierPersonal, IssuedAtMs: 1000, Scope: []string{ScopeContent, ScopeChat, ScopeToolLow, ScopeToolMedium}}
	if err := s.FinishSignIn(cred, "client-1", "tab-1", CertPreimage(cert), []byte("sig")); err == nil {
		t.Fatal("a sign-in whose certificate was pinned before the revoke_all must be refused")
	}
}

func TestG2SignIn47R_BeginAsksTheFoldSide(t *testing.T) {
	folds := &foldsFake{revoked: map[string]bool{"sess-1": true}}
	s := testSignIns(t, &signinClock{now: 1000})
	s.folds = folds
	rid := signInDone47R(t, s, 0)
	if _, err := s.BeginSession(rid, "sess-1", "browser-1"); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("a fold-revoked session id must not begin, got %v", err)
	}
	if len(folds.asked) == 0 {
		t.Fatal("the fold side was never asked")
	}
}

func liveSession47R(t *testing.T, folds FoldRevocations, foldPos uint64) *SignIns {
	t.Helper()
	s := testSignIns(t, &signinClock{now: 1000})
	s.folds = folds
	s.NoteFoldPos(foldPos)
	rid := signInDone47R(t, s, foldPos)
	if _, err := s.BeginSession(rid, "sess-1", "browser-1"); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestG2SignIn47R_TouchEndsAFoldRevokedSession(t *testing.T) {
	folds := &foldsFake{revoked: map[string]bool{}}
	s := liveSession47R(t, folds, 0)
	if st, err := s.Touch("sess-1"); err != nil || st.Ended {
		t.Fatalf("not revoked yet: %v %v", st, err)
	}
	folds.revoked["sess-1"] = true
	st, err := s.Touch("sess-1")
	if !st.Ended || !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("a fold revocation the push path missed must end the session on touch: %v %v", st, err)
	}
	if !bridgeGetSession(s, "sess-1").rotationRequired {
		t.Fatal("a revocation for cause requires key rotation")
	}
}

func TestG2SignIn47R_IssueNonceRefusesAFoldRevokedSession(t *testing.T) {
	folds := &foldsFake{revoked: map[string]bool{}}
	s := liveSession47R(t, folds, 0)
	folds.revoked["sess-1"] = true
	if _, err := s.IssueNonce("sess-1"); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("IssueNonce: %v", err)
	}
}

func TestG2SignIn47R_VerifyPoPRefusesAFoldRevokedSession(t *testing.T) {
	folds := &foldsFake{revoked: map[string]bool{}}
	s := liveSession47R(t, folds, 0)
	nonce, err := s.IssueNonce("sess-1")
	if err != nil {
		t.Fatal(err)
	}
	folds.revoked["sess-1"] = true
	if err := s.VerifyPoP("sess-1", nonce, "GET", "/x", []byte("sig")); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("VerifyPoP: %v", err)
	}
}

func TestG2SignIn47R_CertPinsTheNotedFoldPosition(t *testing.T) {
	s := testSignIns(t, &signinClock{now: 1000})
	s.NoteFoldPos(11)
	pub := make([]byte, 32)
	_, n, _ := s.OpenSignIn(context.Background(), pub, "client-1", "browser-1", TierPersonal, "https://gui.example")
	cred, _ := s.ExchangeSignIn(n, "client-1", "tab-1")
	v, err := s.ViewPageSignIn(cred, "client-1", "tab-1")
	if err != nil {
		t.Fatal(err)
	}
	if v.Cert.FoldPos != 11 {
		t.Fatalf("the certificate must carry the noted fold position, got %d", v.Cert.FoldPos)
	}
}
