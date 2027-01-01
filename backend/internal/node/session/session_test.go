package session

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"

	"skeinworks/shim/internal/node/expiry"
	"skeinworks/shim/internal/node/wauthn"
)

func expiryExpired(l expiry.Limit, now, lastActive int64) bool {
	return expiry.Expired(l, now, lastActive)
}

type fakeClock struct{ now int64 }

func (c *fakeClock) Advance(d int64) { c.now += d }
func (c *fakeClock) Clock() Clock    { return func() int64 { return c.now } }

type fakeSigner struct {
	chal []byte
	sig  []byte
	err  error
}

func (s *fakeSigner) SignAssertion(_ context.Context, chal []byte) ([]byte, error) {
	s.chal = append([]byte(nil), chal...)
	if s.err != nil {
		return nil, s.err
	}
	return append([]byte(nil), s.sig...), nil
}

type fakeVerifier struct{ err error }

func (v fakeVerifier) VerifyAssertion(_ context.Context, _, _ []byte) error { return v.err }

type fakeRegistry struct{ recs map[string]ClientRecord }

func (r fakeRegistry) Client(id string) (ClientRecord, bool) {
	rec, ok := r.recs[id]
	return rec, ok
}

type zeroRecorder struct{ ids []string }

func (z *zeroRecorder) Zero(id string) { z.ids = append(z.ids, id) }

type foldRevoked struct{ at uint64 }

func (f foldRevoked) SessionRevoked(_, _ string, certPos uint64) bool { return certPos <= f.at }

func testKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func startReq(id, principal, tier, personalTo, browser string, pos uint64) StartRequest {
	return StartRequest{
		SessionID: id, Principal: principal, SessionPub: []byte("pub-" + id),
		Node: "node-a", ClientNode: "device-1", DeviceTier: tier,
		PersonalTo: personalTo, BrowserInstance: browser, FoldPos: pos,
		Scope: []string{ScopeContent, ScopeChat},
	}
}

func newTestManager(policy Policy) (*Manager, *fakeClock, *zeroRecorder) {
	c := &fakeClock{now: 1_000_000}
	z := &zeroRecorder{}
	return NewManager(policy, c.Clock(), z), c, z
}

func reg1() fakeRegistry {
	return fakeRegistry{recs: map[string]ClientRecord{
		"device-1": {ClientID: "device-1", Principal: "owner-1", Registered: true},
	}}
}

func startOK(t *testing.T, m *Manager, req StartRequest) StartResult {
	t.Helper()
	res, err := m.Start(context.Background(), req, &fakeSigner{sig: []byte("sig")}, fakeVerifier{}, reg1())
	if err != nil {
		t.Fatalf("start %s: %v", req.SessionID, err)
	}
	return res
}

func TestG2Session_CertVerify_Ok(t *testing.T) {
	m, _, _ := newTestManager(DefaultPolicy())
	res := startOK(t, m, startReq("s-1", "owner-1", TierPersonal, "owner-1", "b-1", 7))
	if res.Cert.FoldPos != 7 || res.Cert.IssuedAtMs != 1_000_000 {
		t.Fatalf("cert fields: %+v", res.Cert)
	}
	if res.Session.Shared || res.Session.KeyInMemoryOnly {
		t.Fatalf("a personal session must not be shared: %+v", res.Session)
	}
	if err := m.Check("s-1"); err != nil {
		t.Fatalf("check: %v", err)
	}
}

func TestG2Session_CertVerify_RefuseUnregisteredClient(t *testing.T) {
	m, _, _ := newTestManager(DefaultPolicy())
	_, err := m.Start(context.Background(), startReq("s-1", "owner-1", TierPersonal, "owner-1", "b-1", 1),
		&fakeSigner{sig: []byte("sig")}, fakeVerifier{}, fakeRegistry{recs: map[string]ClientRecord{}})
	if !errors.Is(err, ErrClientUnregistered) {
		t.Fatalf("want unregistered refusal, got %v", err)
	}
}

func TestG2Session_CertVerify_RefuseMinorUsedClientForAdult(t *testing.T) {
	m, _, _ := newTestManager(DefaultPolicy())
	reg := fakeRegistry{recs: map[string]ClientRecord{
		"device-1": {ClientID: "device-1", Registered: true, MinorUsed: true},
	}}
	req := startReq("s-1", "owner-1", TierPersonal, "owner-1", "b-1", 1)
	req.Adult = true
	_, err := m.Start(context.Background(), req, &fakeSigner{sig: []byte("sig")}, fakeVerifier{}, reg)
	if !errors.Is(err, ErrClientMinorUsed) {
		t.Fatalf("want minor-used refusal, got %v", err)
	}
}

func TestG2Session_CertVerify_RefuseBadAssertion(t *testing.T) {
	m, _, _ := newTestManager(DefaultPolicy())
	_, err := m.Start(context.Background(), startReq("s-1", "owner-1", TierPersonal, "owner-1", "b-1", 1),
		&fakeSigner{sig: []byte("sig")}, fakeVerifier{err: errors.New("bad assertion")}, reg1())
	if err == nil {
		t.Fatal("want refusal for a failed assertion")
	}
}

func TestG2Session_CertVerify_ChallengeIsSessionCert(t *testing.T) {
	m, _, _ := newTestManager(DefaultPolicy())
	signer := &fakeSigner{sig: []byte("sig")}
	if _, err := m.Start(context.Background(), startReq("s-1", "owner-1", TierPersonal, "owner-1", "b-1", 3),
		signer, fakeVerifier{}, reg1()); err != nil {
		t.Fatal(err)
	}
	cert := Certificate{
		SessionID: "s-1", Principal: "owner-1", SessionPub: []byte("pub-s-1"),
		Node: "node-a", ClientNode: "device-1", DeviceTier: TierPersonal,
		PersonalTo: "owner-1", IssuedAtMs: 1_000_000, FoldPos: 3,
		Scope: []string{ScopeContent, ScopeChat},
	}
	want := wauthn.Challenge(wauthn.SessionCert, CertPreimage(cert))
	if string(signer.chal) != string(want) {
		t.Fatal("the signer did not receive the SessionCert challenge")
	}
	if string(want) == string(wauthn.Challenge(wauthn.Register, CertPreimage(cert))) {
		t.Fatal("the SessionCert challenge collides with another type")
	}
}

func TestG2Session_ScopeTable(t *testing.T) {
	c := Certificate{Scope: []string{ScopeContent, ScopeChat, ScopeToolLow, ScopeToolMedium}}
	for _, k := range []string{ScopeContent, ScopeChat, ScopeToolLow, ScopeToolMedium} {
		if !c.ScopeAllows(k) {
			t.Errorf("scope %q must be allowed", k)
		}
	}
	for _, k := range []string{"authority", "approval", "grant", "recovery", "owner.recover"} {
		if c.ScopeAllows(k) {
			t.Errorf("scope %q must never be allowed", k)
		}
		if !IsAuthorityKind(k) {
			t.Errorf("kind %q must be an authority kind", k)
		}
	}
	if c.ScopeAllows("unknown.kind") {
		t.Error("an unlisted kind must not be allowed")
	}
	narrow := Certificate{Scope: []string{ScopeChat}}
	if narrow.ScopeAllows(ScopeContent) {
		t.Error("a chat-only certificate must not allow content")
	}
}

func TestG2Session_Personal_Expiry(t *testing.T) {
	m, c, _ := newTestManager(DefaultPolicy())
	startOK(t, m, startReq("s-1", "owner-1", TierPersonal, "owner-1", "b-1", 1))
	c.Advance(DefaultPersonalMaxMs - 1)
	if err := m.Check("s-1"); err != nil {
		t.Fatalf("a session must be alive before 8 h: %v", err)
	}
	c.Advance(1)
	if err := m.Check("s-1"); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("a session must end at 8 h, got %v", err)
	}
}

func TestG2Session_Personal_NoRevive(t *testing.T) {
	m, c, _ := newTestManager(DefaultPolicy())
	startOK(t, m, startReq("s-1", "owner-1", TierPersonal, "owner-1", "b-1", 1))
	c.Advance(DefaultPersonalMaxMs + 1000)
	if err := m.Check("s-1"); err == nil {
		t.Fatal("want expiry")
	}
	for _, d := range []int64{0, 1, 1000, 100000} {
		c.Advance(d)
		if err := m.Check("s-1"); err == nil {
			t.Fatalf("a later check revived the session at +%d", d)
		}
		if err := m.Touch("s-1"); err == nil {
			t.Fatalf("touch revived the session at +%d", d)
		}
	}
}

func TestG2Session_Shared_HeartbeatDoesNotExtend(t *testing.T) {
	m, c, _ := newTestManager(DefaultPolicy())
	startOK(t, m, startReq("s-1", "owner-1", TierShared, "", "b-1", 1))
	c.Advance(DefaultSharedIdleMs - 1)
	if err := m.Heartbeat("s-1"); err != nil {
		t.Fatal(err)
	}
	if err := m.Check("s-1"); err != nil {
		t.Fatalf("a heartbeat must not end the session early: %v", err)
	}
	c.Advance(1)
	if err := m.Check("s-1"); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("want idle expiry, got %v", err)
	}
}

func TestG2Session_Shared_TouchExtends(t *testing.T) {
	m, c, _ := newTestManager(DefaultPolicy())
	startOK(t, m, startReq("s-2", "owner-1", TierShared, "", "b-1", 1))
	for i := 0; i < 3; i++ {
		c.Advance(DefaultSharedIdleMs - 1)
		if err := m.Touch("s-2"); err != nil {
			t.Fatal(err)
		}
		if err := m.Check("s-2"); err != nil {
			t.Fatalf("touch must extend: %v", err)
		}
	}
	c.Advance(DefaultSharedIdleMs)
	if err := m.Check("s-2"); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("want idle expiry after a quiet 30 min, got %v", err)
	}
}

func TestG2Session_Shared_Detected(t *testing.T) {
	if !IsShared(TierShared, "owner-1", "owner-1") {
		t.Error("a shared tier must be shared")
	}
	if !IsShared(TierTrusted, "owner-1", "owner-1") {
		t.Error("a trusted tier must be shared")
	}
	if !IsShared(TierPersonal, "agent-1", "owner-1") {
		t.Error("a personal device of another principal must be shared")
	}
	if IsShared(TierPersonal, "owner-1", "owner-1") {
		t.Error("one's own personal device must not be shared")
	}
}

func TestG2Session_Shared_KeyInMemoryOnlyAndNoStorage(t *testing.T) {
	m, _, _ := newTestManager(DefaultPolicy())
	res := startOK(t, m, startReq("s-1", "owner-1", TierShared, "", "b-1", 1))
	if !res.Session.KeyInMemoryOnly {
		t.Error("a shared session must be in memory only")
	}
	pp := res.Session.PagePolicy()
	if pp.StorageUseAllowed {
		t.Error("page storage must never be used for a session key")
	}
	if !pp.KeyInMemoryOnly {
		t.Error("the page policy must say the key is in memory only")
	}
}

func TestG2Session_Replace_SameBrowserInstanceEndsOld(t *testing.T) {
	m, _, z := newTestManager(DefaultPolicy())
	startOK(t, m, startReq("s-1", "owner-1", TierShared, "", "b-1", 1))
	second, err := m.Start(context.Background(), startReq("s-2", "owner-1", TierShared, "", "b-1", 2),
		&fakeSigner{sig: []byte("sig")}, fakeVerifier{}, reg1())
	if err != nil {
		t.Fatal(err)
	}
	if !second.Result.Ended || second.Result.Rotated {
		t.Fatalf("a replacement ends, never rotates: %+v", second.Result)
	}
	if second.Result.RotationRequired {
		t.Fatal("a replacement must not require a rotation")
	}
	if err := m.Check("s-1"); !errors.Is(err, ErrSessionReplaced) {
		t.Fatalf("the old session must be ended, got %v", err)
	}
	if err := m.Check("s-2"); err != nil {
		t.Fatalf("the new session: %v", err)
	}
	if len(z.ids) != 1 || z.ids[0] != "s-1" {
		t.Fatalf("zero must be called for the ended session: %v", z.ids)
	}
}

func TestG2Session_Replace_OtherBrowserUntouched(t *testing.T) {
	m, _, _ := newTestManager(DefaultPolicy())
	startOK(t, m, startReq("s-1", "owner-1", TierShared, "", "b-1", 1))
	res, err := m.Start(context.Background(), startReq("s-2", "owner-1", TierShared, "", "b-2", 2),
		&fakeSigner{sig: []byte("sig")}, fakeVerifier{}, reg1())
	if err != nil {
		t.Fatal(err)
	}
	if res.Result.Ended {
		t.Fatal("another browser instance must be untouched")
	}
	if err := m.Check("s-1"); err != nil {
		t.Fatalf("the first browser instance must survive: %v", err)
	}
}

func TestG2Session_ReloadEndsSharedSession(t *testing.T) {
	m, _, _ := newTestManager(DefaultPolicy())
	startOK(t, m, startReq("s-1", "owner-1", TierShared, "", "b-1", 1))
	res, err := m.Reload("s-1")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Ended || res.RotationRequired {
		t.Fatalf("a reload ends a shared session without a rotation: %+v", res)
	}
	if err := m.Check("s-1"); err == nil {
		t.Fatal("want the reloaded session ended")
	}
}

func TestG2Session_SignOut_RotationRequiredFalse(t *testing.T) {
	m, _, z := newTestManager(DefaultPolicy())
	startOK(t, m, startReq("s-1", "owner-1", TierPersonal, "owner-1", "b-1", 1))
	res, err := m.SignOut("s-1")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Ended || res.Rotated || res.RotationRequired {
		t.Fatalf("sign-out ends without a rotation: %+v", res)
	}
	if len(z.ids) != 1 || z.ids[0] != "s-1" {
		t.Fatalf("sign-out must zero the key: %v", z.ids)
	}
}

func TestG2Session_Expiry_RotationRequiredFalse(t *testing.T) {
	m, c, _ := newTestManager(DefaultPolicy())
	startOK(t, m, startReq("s-1", "owner-1", TierPersonal, "owner-1", "b-1", 1))
	c.Advance(DefaultPersonalMaxMs)
	if err := m.Check("s-1"); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("want expiry, got %v", err)
	}
	res, err := m.SignOut("s-1")
	if err == nil {
		t.Fatal("an ended session cannot be signed out again")
	}
	if res.RotationRequired {
		t.Fatal("expiry must not require a rotation")
	}
}

func TestG2Session_Revoke_RotationRequiredTrue(t *testing.T) {
	m, _, _ := newTestManager(DefaultPolicy())
	startOK(t, m, startReq("s-1", "owner-1", TierPersonal, "owner-1", "b-1", 4))
	res, err := m.Revoke("s-1")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Ended || !res.RotationRequired {
		t.Fatalf("a revocation for cause requires a rotation: %+v", res)
	}
	if res.Rotated {
		t.Fatal("a revocation never rotates")
	}
	if err := m.Check("s-1"); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("want revoked, got %v", err)
	}
}

func TestG2Session_RevokeAll_UsesFoldPosition(t *testing.T) {
	m, _, _ := newTestManager(DefaultPolicy())
	startOK(t, m, startReq("s-1", "owner-1", TierPersonal, "owner-1", "b-1", 4))
	m.NoteFoldPos(9)
	res, err := m.RevokeAll("owner-1")
	if err != nil {
		t.Fatal(err)
	}
	if !res.RotationRequired || !res.Ended {
		t.Fatalf("revoke_all is a revocation for cause: %+v", res)
	}
	if err := m.Check("s-1"); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("want revoked, got %v", err)
	}
}

func TestG2Session_FoldRevocationSeen(t *testing.T) {
	m, _, _ := newTestManager(DefaultPolicy())
	startOK(t, m, startReq("s-1", "owner-1", TierPersonal, "owner-1", "b-1", 4))
	m.SetFoldRevocations(foldRevoked{at: 5})
	if err := m.Check("s-1"); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("a fold revocation at or after the cert position must end the session, got %v", err)
	}
}

func TestG2Session_Monotonic_PersonalLimit(t *testing.T) {
	m, c, _ := newTestManager(DefaultPolicy())
	startOK(t, m, startReq("s-1", "owner-1", TierPersonal, "owner-1", "b-1", 1))
	s, _ := m.State("s-1")
	lim := m.Limit(&s)
	ended := false
	for _, d := range []int64{0, 1, 1000, 60000, 3600000, DefaultPersonalMaxMs - 1, DefaultPersonalMaxMs, DefaultPersonalMaxMs + 1, 10 * DefaultPersonalMaxMs} {
		c.now = 1000000 + d
		got := expiryExpired(lim, c.now, s.LastActiveMs)
		if got && !ended {
			ended = true
		}
		if ended && !got {
			t.Fatalf("the personal limit is not monotone at +%d", d)
		}
	}
}

func TestG2Session_Monotonic_SharedIdle(t *testing.T) {
	m, c, _ := newTestManager(DefaultPolicy())
	startOK(t, m, startReq("s-1", "owner-1", TierShared, "", "b-1", 1))
	s, _ := m.State("s-1")
	lim := m.Limit(&s)
	ended := false
	for _, d := range []int64{0, 1, 60000, DefaultSharedIdleMs - 1, DefaultSharedIdleMs, DefaultSharedIdleMs + 1, 10 * DefaultSharedIdleMs} {
		c.now = 1000000 + d
		got := expiryExpired(lim, c.now, s.LastActiveMs)
		if got && !ended {
			ended = true
		}
		if ended && !got {
			t.Fatalf("the shared idle limit is not monotone at +%d", d)
		}
	}
}

func TestG2Session_ZeroPolicy_NoLimit(t *testing.T) {
	m, c, _ := newTestManager(Policy{})
	startOK(t, m, startReq("s-1", "owner-1", TierPersonal, "owner-1", "b-1", 1))
	startOK(t, m, startReq("s-2", "owner-1", TierShared, "", "b-2", 2))
	c.Advance(100 * DefaultPersonalMaxMs)
	if err := m.Check("s-1"); err != nil {
		t.Fatalf("a zero personal limit means no limit: %v", err)
	}
	if err := m.Check("s-2"); err != nil {
		t.Fatalf("a zero shared idle means no limit: %v", err)
	}
}

func TestG2Session_PoP_SingleUse(t *testing.T) {
	priv := testKey(t)
	pub := priv.Public().(ed25519.PublicKey)
	n := NewNonceIssuer()
	nonce, err := n.IssueNonce("s-1")
	if err != nil {
		t.Fatal(err)
	}
	req, err := ConnectPoP("s-1", pub, Ed25519PoPSigner{Priv: priv})
	if err != nil {
		t.Fatal(err)
	}
	req.Nonce = nonce
	req, err = n.Sign(req, Ed25519PoPSigner{Priv: priv})
	if err != nil {
		t.Fatal(err)
	}
	if err := n.VerifyPoP(req); err != nil {
		t.Fatalf("first proof: %v", err)
	}
	if err := n.VerifyPoP(req); !errors.Is(err, ErrNonceUsed) {
		t.Fatalf("a replay must be refused, got %v", err)
	}
}

func TestG2Session_PoP_ReplayAndBinding(t *testing.T) {
	priv := testKey(t)
	pub := priv.Public().(ed25519.PublicKey)
	n := NewNonceIssuer()
	nonce, _ := n.IssueNonce("s-1")
	req, _ := ConnectPoP("s-1", pub, Ed25519PoPSigner{Priv: priv})
	req.Nonce = nonce
	req, _ = n.Sign(req, Ed25519PoPSigner{Priv: priv})
	if err := n.VerifyPoP(req); err != nil {
		t.Fatal(err)
	}
	other, _ := n.IssueNonce("s-1")
	replay := req
	replay.Nonce = other
	replay.Sig, _ = Ed25519PoPSigner{Priv: priv}.SignPoP(PopPreimage(other, req.Method, req.Path))
	if err := n.VerifyPoP(replay); err != nil {
		t.Fatalf("a fresh nonce with the same request must verify: %v", err)
	}
	// A proof whose path is not the one it was signed for must fail on the
	// signature. It carries its own fresh nonce, so the refusal below is the
	// binding check and not the single-use one.
	wrongNonce, _ := n.IssueNonce("s-1")
	wrongPath := PoPRequest{
		SessionID: "s-1", SessionPub: pub, Nonce: wrongNonce,
		Method: req.Method, Path: "ws/other", Sig: req.Sig,
	}
	if err := n.VerifyPoP(wrongPath); !errors.Is(err, ErrPoPSig) {
		t.Fatalf("a proof bound to another path must fail, got %v", err)
	}
	// The spent nonce stays spent: presenting the same request again is a
	// replay, whatever the path.
	if err := n.VerifyPoP(replay); !errors.Is(err, ErrNonceUsed) {
		t.Fatalf("a spent nonce must stay spent, got %v", err)
	}
	if err := n.VerifyPoP(PoPRequest{SessionID: "s-1", SessionPub: pub, Nonce: "nope", Method: "GET", Path: connectPath}); !errors.Is(err, ErrNonceUnknown) {
		t.Fatalf("want unknown nonce, got %v", err)
	}
}

func TestG2Session_PoP_FrameHelpers(t *testing.T) {
	priv := testKey(t)
	pub := priv.Public().(ed25519.PublicKey)
	n := NewNonceIssuer()
	nonce, _ := n.IssueNonce("s-1")
	req, err := FramePoP("s-1", pub, "message.send", Ed25519PoPSigner{Priv: priv})
	if err != nil {
		t.Fatal(err)
	}
	req.Nonce = nonce
	req, _ = n.Sign(req, Ed25519PoPSigner{Priv: priv})
	if err := n.VerifyPoP(req); err != nil {
		t.Fatalf("frame proof: %v", err)
	}
	nonce2, _ := n.IssueNonce("s-1")
	connect, _ := ConnectPoP("s-1", pub, Ed25519PoPSigner{Priv: priv})
	connect.Nonce = nonce2
	connect, _ = n.Sign(connect, Ed25519PoPSigner{Priv: priv})
	if err := n.VerifyPoP(connect); err != nil {
		t.Fatalf("connect proof: %v", err)
	}
	nonce3, _ := n.IssueNonce("s-1")
	cross := connect
	cross.Nonce = nonce3
	cross.Method = "FRAME"
	cross.Path = framePathPrefix + "message.send"
	cross.Sig, _ = Ed25519PoPSigner{Priv: priv}.SignPoP(PopPreimage(nonce3, cross.Method, cross.Path))
	if err := n.VerifyPoP(cross); err != nil {
		t.Fatalf("a frame proof with its own path: %v", err)
	}
}
