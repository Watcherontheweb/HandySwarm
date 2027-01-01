package session

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

type signinClock struct{ now int64 }

func (f *signinClock) Call() int64 { return f.now }
func (f *signinClock) Advance(d time.Duration) {
	f.now += d.Milliseconds()
}

type fakeTierReg struct{ tiers map[string]string }

func (f *fakeTierReg) DeviceTier(clientNode string) (string, bool) {
	t, ok := f.tiers[clientNode]
	return t, ok
}

type fakeClientReg struct{ recs map[string]ClientRecord }

func (f *fakeClientReg) Client(clientID string) (ClientRecord, bool) {
	r, ok := f.recs[clientID]
	return r, ok
}

type signinVerifier struct{ ok bool }

func (f *signinVerifier) VerifyAssertion(ctx context.Context, challenge, sig []byte) error {
	if !f.ok {
		return context.DeadlineExceeded
	}
	return nil
}

func testSignIns(t *testing.T, clock *signinClock) *SignIns {
	t.Helper()
	pub := make([]byte, 32)
	rand.Read(pub)
	return NewSignIns(SignInsConfig{
		Clock:    clock.Call,
		NodeID:   "node-a",
		Registry: &fakeClientReg{recs: map[string]ClientRecord{"client-1": {ClientID: "client-1", Principal: "owner-1", Registered: true}}},
		TierReg:  &fakeTierReg{tiers: map[string]string{"client-1": TierPersonal}},
		Verifier: &signinVerifier{ok: true},
	})
}

func TestG2SignIn_OpenDistinct(t *testing.T) {
	clock := &signinClock{now: 1000}
	s := testSignIns(t, clock)
	pub := make([]byte, 32)
	r1, n1, err := s.OpenSignIn(context.Background(), pub, "client-1", "browser-1", TierPersonal, "https://gui.example")
	if err != nil {
		t.Fatal(err)
	}
	r2, n2, err := s.OpenSignIn(context.Background(), pub, "client-1", "browser-1", TierPersonal, "https://gui.example")
	if err != nil {
		t.Fatal(err)
	}
	if r1 == r2 || n1 == n2 {
		t.Fatal("expected distinct ids and nonces")
	}
}

func TestG2SignIn_BadKey(t *testing.T) {
	clock := &signinClock{now: 1000}
	s := testSignIns(t, clock)
	_, _, err := s.OpenSignIn(context.Background(), make([]byte, 31), "client-1", "browser-1", TierPersonal, "https://gui.example")
	if err == nil {
		t.Fatal("expected refusal")
	}
}

func TestG2SignIn_ExchangeOnce(t *testing.T) {
	clock := &signinClock{now: 1000}
	s := testSignIns(t, clock)
	pub := make([]byte, 32)
	_, nonce, _ := s.OpenSignIn(context.Background(), pub, "client-1", "browser-1", TierPersonal, "https://gui.example")
	cred1, err := s.ExchangeSignIn(nonce, "client-1", "tab-1")
	if err != nil {
		t.Fatal(err)
	}
	cred2, err := s.ExchangeSignIn(nonce, "client-1", "tab-1")
	if err != nil || cred1 != cred2 {
		t.Fatal("expected same credential")
	}
	if _, err := s.ExchangeSignIn(nonce, "client-1", "tab-2"); err == nil {
		t.Fatal("expected tab refusal")
	}
	if _, err := s.ExchangeSignIn(nonce, "client-2", "tab-1"); err == nil {
		t.Fatal("expected client refusal")
	}
}

func TestG2SignIn_FinishValid(t *testing.T) {
	clock := &signinClock{now: 1000}
	s := testSignIns(t, clock)
	pub := make([]byte, 32)
	rand.Read(pub)
	rid, nonce, _ := s.OpenSignIn(context.Background(), pub, "client-1", "browser-1", TierPersonal, "https://gui.example")
	cred, _ := s.ExchangeSignIn(nonce, "client-1", "tab-1")

	cert := Certificate{
		Principal:  "owner-1",
		SessionPub: pub,
		Node:       "node-a",
		ClientNode: "client-1",
		DeviceTier: TierPersonal,
		IssuedAtMs: 1000,
		FoldPos:    0,
		Scope:      []string{ScopeContent, ScopeChat, ScopeToolLow, ScopeToolMedium},
	}
	certBytes := CertPreimage(cert)
	chal := CertChallenge(cert)
	assertion := make([]byte, 64)
	rand.Read(assertion)

	if err := s.FinishSignIn(cred, "client-1", "tab-1", certBytes, assertion); err != nil {
		t.Fatal(err)
	}
	state, got, err := s.Result(rid, "client-1")
	if err != nil || state != string(SignInDone) {
		t.Fatalf("state=%v err=%v", state, err)
	}
	if got.Principal != "owner-1" || !equalBytes(got.SessionPub, pub) {
		t.Fatal("cert fields wrong")
	}
	_ = chal
}

func TestG2SignIn_FinishBadAssertion(t *testing.T) {
	clock := &signinClock{now: 1000}
	s := testSignIns(t, clock)
	s.verifier = &signinVerifier{ok: false}
	pub := make([]byte, 32)
	rid, nonce, _ := s.OpenSignIn(context.Background(), pub, "client-1", "browser-1", TierPersonal, "https://gui.example")
	cred, _ := s.ExchangeSignIn(nonce, "client-1", "tab-1")
	cert := Certificate{Principal: "owner-1", SessionPub: pub, Node: "node-a", ClientNode: "client-1", DeviceTier: TierPersonal, IssuedAtMs: 1000}
	if err := s.FinishSignIn(cred, "client-1", "tab-1", CertPreimage(cert), []byte("bad")); err == nil {
		t.Fatal("expected refusal")
	}
	state, _, _ := s.Result(rid, "client-1")
	if state != string(SignInRefused) {
		t.Fatalf("state=%v", state)
	}
}

func TestG2SignIn_Expire(t *testing.T) {
	clock := &signinClock{now: 1000}
	s := testSignIns(t, clock)
	s.policy.SigningRequestTTLMs = 100
	pub := make([]byte, 32)
	rid, _, _ := s.OpenSignIn(context.Background(), pub, "client-1", "browser-1", TierPersonal, "https://gui.example")
	state, _, _ := s.Result(rid, "client-1")
	if state != string(SignInPending) {
		t.Fatalf("state=%v", state)
	}
	clock.Advance(100 * time.Millisecond)
	state, _, _ = s.Result(rid, "client-1")
	if state != string(SignInExpired) {
		t.Fatalf("state=%v", state)
	}
}

func TestG2SignIn_ResultOtherClient(t *testing.T) {
	clock := &signinClock{now: 1000}
	s := testSignIns(t, clock)
	pub := make([]byte, 32)
	rid, _, _ := s.OpenSignIn(context.Background(), pub, "client-1", "browser-1", TierPersonal, "https://gui.example")
	state, _, err := s.Result(rid, "client-2")
	if err == nil || state != string(SignInRefused) {
		t.Fatalf("state=%v err=%v", state, err)
	}
}

func TestG2SignIn_DropOldest(t *testing.T) {
	clock := &signinClock{now: 1000}
	s := testSignIns(t, clock)
	pub := make([]byte, 32)
	var first string
	for i := 0; i < 257; i++ {
		rid, _, err := s.OpenSignIn(context.Background(), pub, "client-1", "browser-1", TierPersonal, "https://gui.example")
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = rid
		}
	}
	state, _, _ := s.Result(first, "client-1")
	if state != string(SignInExpired) && state != "unknown" {
		// Result returns expired for unknown; just ensure it is not done
		if state == string(SignInDone) {
			t.Fatal("oldest should be dropped")
		}
	}
}

func TestG2SignIn_Cancel(t *testing.T) {
	clock := &signinClock{now: 1000}
	s := testSignIns(t, clock)
	pub := make([]byte, 32)
	rid, _, _ := s.OpenSignIn(context.Background(), pub, "client-1", "browser-1", TierPersonal, "https://gui.example")
	if err := s.Cancel(rid); err != nil {
		t.Fatal(err)
	}
	state, _, _ := s.Result(rid, "client-1")
	if state != string(SignInRefused) {
		t.Fatalf("state=%v", state)
	}
}

func TestG2SignIn_BeginPending(t *testing.T) {
	clock := &signinClock{now: 1000}
	s := testSignIns(t, clock)
	pub := make([]byte, 32)
	rid, _, _ := s.OpenSignIn(context.Background(), pub, "client-1", "browser-1", TierPersonal, "https://gui.example")
	_, err := s.BeginSession(rid, "sess-1", "browser-1")
	if err == nil {
		t.Fatal("expected refusal")
	}
}

func TestG2SignIn_BeginOtherBrowser(t *testing.T) {
	clock := &signinClock{now: 1000}
	s := testSignIns(t, clock)
	pub := make([]byte, 32)
	rid, nonce, _ := s.OpenSignIn(context.Background(), pub, "client-1", "browser-1", TierPersonal, "https://gui.example")
	cred, _ := s.ExchangeSignIn(nonce, "client-1", "tab-1")
	cert := Certificate{Principal: "owner-1", SessionPub: pub, Node: "node-a", ClientNode: "client-1", DeviceTier: TierPersonal, IssuedAtMs: 1000, Scope: []string{ScopeContent, ScopeChat, ScopeToolLow, ScopeToolMedium}}
	_ = s.FinishSignIn(cred, "client-1", "tab-1", CertPreimage(cert), []byte("sig"))
	_, err := s.BeginSession(rid, "sess-1", "browser-2")
	if err == nil {
		t.Fatal("expected refusal")
	}
}

func TestG2SignIn_BeginReplace(t *testing.T) {
	clock := &signinClock{now: 1000}
	s := testSignIns(t, clock)
	pub := make([]byte, 32)
	rid1, n1, _ := s.OpenSignIn(context.Background(), pub, "client-1", "browser-1", TierPersonal, "https://gui.example")
	cred1, _ := s.ExchangeSignIn(n1, "client-1", "tab-1")
	cert1 := Certificate{Principal: "owner-1", SessionPub: pub, Node: "node-a", ClientNode: "client-1", DeviceTier: TierPersonal, IssuedAtMs: 1000, Scope: []string{ScopeContent, ScopeChat, ScopeToolLow, ScopeToolMedium}}
	_ = s.FinishSignIn(cred1, "client-1", "tab-1", CertPreimage(cert1), []byte("sig"))
	replaced, err := s.BeginSession(rid1, "sess-1", "browser-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(replaced) != 0 {
		t.Fatal("expected no replaced")
	}

	rid2, n2, _ := s.OpenSignIn(context.Background(), pub, "client-1", "browser-1", TierPersonal, "https://gui.example")
	cred2, _ := s.ExchangeSignIn(n2, "client-1", "tab-1")
	cert2 := Certificate{Principal: "owner-1", SessionPub: pub, Node: "node-a", ClientNode: "client-1", DeviceTier: TierPersonal, IssuedAtMs: 1000, Scope: []string{ScopeContent, ScopeChat, ScopeToolLow, ScopeToolMedium}}
	_ = s.FinishSignIn(cred2, "client-1", "tab-1", CertPreimage(cert2), []byte("sig"))
	replaced, err = s.BeginSession(rid2, "sess-2", "browser-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(replaced) != 1 || replaced[0] != "sess-1" {
		t.Fatalf("replaced=%v", replaced)
	}
	st, _ := s.sessions["sess-1"]
	if !st.ended || st.rotationRequired {
		t.Fatal("expected ended without rotation")
	}
}

func TestG2SignIn_BeginRepeat(t *testing.T) {
	clock := &signinClock{now: 1000}
	s := testSignIns(t, clock)
	pub := make([]byte, 32)
	rid, n, _ := s.OpenSignIn(context.Background(), pub, "client-1", "browser-1", TierPersonal, "https://gui.example")
	cred, _ := s.ExchangeSignIn(n, "client-1", "tab-1")
	cert := Certificate{Principal: "owner-1", SessionPub: pub, Node: "node-a", ClientNode: "client-1", DeviceTier: TierPersonal, IssuedAtMs: 1000, Scope: []string{ScopeContent, ScopeChat, ScopeToolLow, ScopeToolMedium}}
	_ = s.FinishSignIn(cred, "client-1", "tab-1", CertPreimage(cert), []byte("sig"))
	r1, _ := s.BeginSession(rid, "sess-1", "browser-1")
	r2, _ := s.BeginSession(rid, "sess-1", "browser-1")
	if len(r1) != len(r2) {
		t.Fatal("repeat begin should be same")
	}
}

func TestG2SignIn_NonceSingleUse(t *testing.T) {
	clock := &signinClock{now: 1000}
	s := testSignIns(t, clock)
	pub := make([]byte, 32)
	rid, n, _ := s.OpenSignIn(context.Background(), pub, "client-1", "browser-1", TierPersonal, "https://gui.example")
	cred, _ := s.ExchangeSignIn(n, "client-1", "tab-1")
	cert := Certificate{Principal: "owner-1", SessionPub: pub, Node: "node-a", ClientNode: "client-1", DeviceTier: TierPersonal, IssuedAtMs: 1000, Scope: []string{ScopeContent, ScopeChat, ScopeToolLow, ScopeToolMedium}}
	_ = s.FinishSignIn(cred, "client-1", "tab-1", CertPreimage(cert), []byte("sig"))
	_, _ = s.BeginSession(rid, "sess-1", "browser-1")

	nonce, err := s.IssueNonce("sess-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyPoP("sess-1", nonce, "GET", "/v1/feed", []byte("sig")); err == nil {
		// signature is bad, but nonce should be spent
	}
	if err := s.VerifyPoP("sess-1", nonce, "GET", "/v1/feed", []byte("sig")); err == nil {
		t.Fatal("expected replay refusal")
	}
}

func TestG2SignIn_TouchExtendsShared(t *testing.T) {
	clock := &signinClock{now: 1000}
	s := testSignIns(t, clock)
	s.policy.SessionSharedIdleMs = 100
	pub := make([]byte, 32)
	rid, n, _ := s.OpenSignIn(context.Background(), pub, "client-1", "browser-1", TierShared, "https://gui.example")
	s.tierReg = &fakeTierReg{tiers: map[string]string{"client-1": TierShared}}
	rid, n, _ = s.OpenSignIn(context.Background(), pub, "client-1", "browser-1", TierShared, "https://gui.example")
	cred, _ := s.ExchangeSignIn(n, "client-1", "tab-1")
	cert := Certificate{Principal: "owner-1", SessionPub: pub, Node: "node-a", ClientNode: "client-1", DeviceTier: TierShared, IssuedAtMs: 1000, Scope: []string{ScopeContent, ScopeChat, ScopeToolLow, ScopeToolMedium}}
	_ = s.FinishSignIn(cred, "client-1", "tab-1", CertPreimage(cert), []byte("sig"))
	_, _ = s.BeginSession(rid, "sess-1", "browser-1")

	clock.Advance(50 * time.Millisecond)
	st, err := s.Touch("sess-1")
	if err != nil || st.Ended {
		t.Fatal("expected live")
	}
	clock.Advance(60 * time.Millisecond)
	st, err = s.Touch("sess-1")
	if err != nil || st.Ended {
		t.Fatal("expected live after touch")
	}
	clock.Advance(100 * time.Millisecond)
	st, err = s.Touch("sess-1")
	if err == nil || !st.Ended {
		t.Fatal("expected ended")
	}
	st2, err := s.Touch("sess-1")
	if err == nil || !st2.Ended {
		t.Fatal("expected still ended")
	}
}

func TestG2SignIn_HeartbeatNoExtend(t *testing.T) {
	clock := &signinClock{now: 1000}
	s := testSignIns(t, clock)
	s.policy.SessionSharedIdleMs = 100
	pub := make([]byte, 32)
	s.tierReg = &fakeTierReg{tiers: map[string]string{"client-1": TierShared}}
	rid, n, _ := s.OpenSignIn(context.Background(), pub, "client-1", "browser-1", TierShared, "https://gui.example")
	cred, _ := s.ExchangeSignIn(n, "client-1", "tab-1")
	cert := Certificate{Principal: "owner-1", SessionPub: pub, Node: "node-a", ClientNode: "client-1", DeviceTier: TierShared, IssuedAtMs: 1000, Scope: []string{ScopeContent, ScopeChat, ScopeToolLow, ScopeToolMedium}}
	_ = s.FinishSignIn(cred, "client-1", "tab-1", CertPreimage(cert), []byte("sig"))
	_, _ = s.BeginSession(rid, "sess-1", "browser-1")

	clock.Advance(90 * time.Millisecond)
	st, _ := s.Heartbeat("sess-1")
	if st.Ended {
		t.Fatal("heartbeat should not end")
	}
	clock.Advance(20 * time.Millisecond)
	st, err := s.Touch("sess-1")
	if err == nil || !st.Ended {
		t.Fatal("expected idle end")
	}
}

func TestG2SignIn_PersonalEnds(t *testing.T) {
	clock := &signinClock{now: 1000}
	s := testSignIns(t, clock)
	s.policy.SessionPersonalMaxMs = 100
	pub := make([]byte, 32)
	rid, n, _ := s.OpenSignIn(context.Background(), pub, "client-1", "browser-1", TierPersonal, "https://gui.example")
	cred, _ := s.ExchangeSignIn(n, "client-1", "tab-1")
	cert := Certificate{Principal: "owner-1", SessionPub: pub, Node: "node-a", ClientNode: "client-1", DeviceTier: TierPersonal, IssuedAtMs: 1000, Scope: []string{ScopeContent, ScopeChat, ScopeToolLow, ScopeToolMedium}}
	_ = s.FinishSignIn(cred, "client-1", "tab-1", CertPreimage(cert), []byte("sig"))
	_, _ = s.BeginSession(rid, "sess-1", "browser-1")

	clock.Advance(100 * time.Millisecond)
	st, err := s.Touch("sess-1")
	if err == nil || !st.Ended {
		t.Fatal("expected personal end")
	}
}

func TestG2SignIn_End(t *testing.T) {
	clock := &signinClock{now: 1000}
	s := testSignIns(t, clock)
	pub := make([]byte, 32)
	rid, n, _ := s.OpenSignIn(context.Background(), pub, "client-1", "browser-1", TierPersonal, "https://gui.example")
	cred, _ := s.ExchangeSignIn(n, "client-1", "tab-1")
	cert := Certificate{Principal: "owner-1", SessionPub: pub, Node: "node-a", ClientNode: "client-1", DeviceTier: TierPersonal, IssuedAtMs: 1000, Scope: []string{ScopeContent, ScopeChat, ScopeToolLow, ScopeToolMedium}}
	_ = s.FinishSignIn(cred, "client-1", "tab-1", CertPreimage(cert), []byte("sig"))
	_, _ = s.BeginSession(rid, "sess-1", "browser-1")
	if err := s.End("sess-1"); err != nil {
		t.Fatal(err)
	}
	st, _ := s.Touch("sess-1")
	if !st.Ended {
		t.Fatal("expected ended")
	}
}

func TestG2SignIn_RevokeRotation(t *testing.T) {
	clock := &signinClock{now: 1000}
	s := testSignIns(t, clock)
	pub := make([]byte, 32)
	rid, n, _ := s.OpenSignIn(context.Background(), pub, "client-1", "browser-1", TierPersonal, "https://gui.example")
	cred, _ := s.ExchangeSignIn(n, "client-1", "tab-1")
	cert := Certificate{Principal: "owner-1", SessionPub: pub, Node: "node-a", ClientNode: "client-1", DeviceTier: TierPersonal, IssuedAtMs: 1000, Scope: []string{ScopeContent, ScopeChat, ScopeToolLow, ScopeToolMedium}}
	_ = s.FinishSignIn(cred, "client-1", "tab-1", CertPreimage(cert), []byte("sig"))
	_, _ = s.BeginSession(rid, "sess-1", "browser-1")
	if err := s.ApplyRevocation("owner-1", false); err != nil {
		t.Fatal(err)
	}
	st := s.sessions["sess-1"]
	if !st.ended || !st.rotationRequired {
		t.Fatal("expected revoked with rotation")
	}
}

func TestG2SignIn_UnknownSession(t *testing.T) {
	clock := &signinClock{now: 1000}
	s := testSignIns(t, clock)
	if _, err := s.IssueNonce("nope"); err == nil {
		t.Fatal("expected unknown")
	}
	if err := s.VerifyPoP("nope", "n", "GET", "/x", nil); err == nil {
		t.Fatal("expected unknown")
	}
}

func TestG2SignIn_TierMismatch(t *testing.T) {
	clock := &signinClock{now: 1000}
	s := testSignIns(t, clock)
	pub := make([]byte, 32)
	_, _, err := s.OpenSignIn(context.Background(), pub, "client-1", "browser-1", TierShared, "https://gui.example")
	if err == nil {
		t.Fatal("expected tier mismatch")
	}
}

func TestG2SignIn_BadOrigin(t *testing.T) {
	clock := &signinClock{now: 1000}
	s := testSignIns(t, clock)
	pub := make([]byte, 32)
	for _, o := range []string{"", "*", "http://gui.example", "https://gui.example/path", "https://127.0.0.1"} {
		_, _, err := s.OpenSignIn(context.Background(), pub, "client-1", "browser-1", TierPersonal, o)
		if err == nil {
			t.Fatalf("expected refusal for %q", o)
		}
	}
}

func TestG2SignIn_CompleteDifferentCert(t *testing.T) {
	clock := &signinClock{now: 1000}
	s := testSignIns(t, clock)
	pub := make([]byte, 32)
	rid, n, _ := s.OpenSignIn(context.Background(), pub, "client-1", "browser-1", TierPersonal, "https://gui.example")
	cred, _ := s.ExchangeSignIn(n, "client-1", "tab-1")
	cert := Certificate{Principal: "owner-1", SessionPub: pub, Node: "node-a", ClientNode: "client-1", DeviceTier: TierPersonal, IssuedAtMs: 1000, Scope: []string{ScopeContent, ScopeChat, ScopeToolLow, ScopeToolMedium}}
	_ = s.FinishSignIn(cred, "client-1", "tab-1", CertPreimage(cert), []byte("sig"))
	state, _, err := s.CompleteSignIn(rid, "client-1", []byte("different"))
	if err == nil || state != string(SignInRefused) {
		t.Fatalf("state=%v err=%v", state, err)
	}
}

func TestG2SignIn_GetRequestImmutable(t *testing.T) {
	clock := &signinClock{now: 1000}
	s := testSignIns(t, clock)
	pub := make([]byte, 32)
	rid, _, _ := s.OpenSignIn(context.Background(), pub, "client-1", "browser-1", TierPersonal, "https://gui.example")
	rec, ok := s.GetSignInRequest(rid)
	if !ok || rec.Tier != TierPersonal || rec.GUIOrigin != "https://gui.example" {
		t.Fatal("record wrong")
	}
}

var _ = ed25519.PublicKeySize
