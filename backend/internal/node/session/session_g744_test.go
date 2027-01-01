package session

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"

	"skeinworks/shim/internal/node/expiry"
)

// g744Signer is a fake passkey signer that records the challenge it was asked
// to sign.
type g744Signer struct {
	sig       []byte
	err       error
	challenge []byte
}

func (s *g744Signer) SignAssertion(_ context.Context, challenge []byte) ([]byte, error) {
	s.challenge = append([]byte(nil), challenge...)
	if s.err != nil {
		return nil, s.err
	}
	return append([]byte(nil), s.sig...), nil
}

// g744Verifier is a fake passkey verifier that records every challenge it saw.
type g744Verifier struct {
	err  error
	seen [][]byte
}

func (v *g744Verifier) VerifyAssertion(_ context.Context, challenge, _ []byte) error {
	v.seen = append(v.seen, append([]byte(nil), challenge...))
	return v.err
}

// g744EdVerifier verifies an Ed25519 signature over the challenge.
type g744EdVerifier struct {
	pub ed25519.PublicKey
}

func (v g744EdVerifier) VerifyAssertion(_ context.Context, challenge, sig []byte) error {
	if !ed25519.Verify(v.pub, challenge, sig) {
		return errors.New("session: test verifier: bad signature")
	}
	return nil
}

// g744Registry is a fake client registry.
type g744Registry map[string]ClientRecord

func (r g744Registry) Client(id string) (ClientRecord, bool) {
	rec, ok := r[id]
	return rec, ok
}

// g744Folds is a fake fold-side revocation view.
type g744Folds struct {
	principal string
	sessionID string
}

func (f g744Folds) SessionRevoked(principal, sessionID string, _ uint64) bool {
	return principal == f.principal && sessionID == f.sessionID
}

// g744Zeroer records which session ids were zeroed.
type g744Zeroer struct {
	zeroed []string
}

func (z *g744Zeroer) Zero(id string) { z.zeroed = append(z.zeroed, id) }

func g744StartReq(id, principal, tier string) StartRequest {
	return StartRequest{
		SessionID:       id,
		Principal:       principal,
		Adult:           true,
		SessionPub:      []byte("pub-" + id),
		Node:            "node-a",
		ClientNode:      "node-a",
		DeviceTier:      tier,
		BrowserInstance: "browser-" + id,
		FoldPos:         1,
		Scope:           []string{ScopeContent},
	}
}

func g744RegistryOK() g744Registry {
	return g744Registry{
		"node-a": {ClientID: "node-a", Principal: "owner-1", Registered: true},
	}
}

func TestG3Session_CertPreimage_ScopeOrderIsCanonical(t *testing.T) {
	a := Certificate{
		SessionID: "sess-1", Principal: "owner-1", SessionPub: []byte("pub-1"),
		Node: "node-a", ClientNode: "node-a", DeviceTier: TierPersonal,
		IssuedAtMs: 1000, FoldPos: 2, Scope: []string{ScopeChat, ScopeContent},
	}
	b := a
	b.Scope = []string{ScopeContent, ScopeChat}
	if !bytes.Equal(CertPreimage(a), CertPreimage(b)) {
		t.Fatal("certificate preimage depends on scope order")
	}
	c := a
	c.SessionID = "sess-2"
	if bytes.Equal(CertPreimage(a), CertPreimage(c)) {
		t.Fatal("certificate preimage ignores the session id")
	}
}

func TestG3Session_CertChallenge_IsHashedAndDeterministic(t *testing.T) {
	c := Certificate{
		SessionID: "sess-1", Principal: "owner-1", SessionPub: []byte("pub-1"),
		Node: "node-a", ClientNode: "node-a", DeviceTier: TierPersonal,
		IssuedAtMs: 1000, FoldPos: 2, Scope: []string{ScopeContent},
	}
	ch1 := CertChallenge(c)
	ch2 := CertChallenge(c)
	if !bytes.Equal(ch1, ch2) {
		t.Fatal("certificate challenge is not deterministic")
	}
	if bytes.Equal(ch1, CertPreimage(c)) {
		t.Fatal("certificate challenge is the raw preimage, not a challenge")
	}
	if len(ch1) == 0 {
		t.Fatal("certificate challenge is empty")
	}
}

func TestG3Session_IsAuthorityKind(t *testing.T) {
	for _, kind := range []string{
		"authority", "approval", "grant", "recovery",
		"authority.grant", "approval.request", "recovery.sheet",
		"owner.recover", "class.change", "node.enrol",
	} {
		if !IsAuthorityKind(kind) {
			t.Errorf("kind %q should be an authority kind", kind)
		}
	}
	for _, kind := range []string{ScopeContent, ScopeChat, ScopeToolLow, ScopeToolMedium, "", "nope"} {
		if IsAuthorityKind(kind) {
			t.Errorf("kind %q should not be an authority kind", kind)
		}
	}
}

func TestG3Session_ScopeAllows(t *testing.T) {
	c := Certificate{Scope: []string{ScopeContent, ScopeChat}}
	if !c.ScopeAllows(ScopeContent) || !c.ScopeAllows(ScopeChat) {
		t.Fatal("certificate does not allow a listed scope kind")
	}
	if c.ScopeAllows(ScopeToolLow) {
		t.Fatal("certificate allows an unlisted scope kind")
	}
	if c.ScopeAllows("authority") {
		t.Fatal("certificate allows an authority kind")
	}
	if c.ScopeAllows("nope") {
		t.Fatal("certificate allows an unknown kind")
	}
	listed := Certificate{Scope: []string{"authority"}}
	if listed.ScopeAllows("authority") {
		t.Fatal("certificate allows an authority kind even when listed")
	}
}

func TestG3Session_IsShared(t *testing.T) {
	if IsShared(TierPersonal, "", "owner-1") {
		t.Fatal("a personal device of its owner is not shared")
	}
	if IsShared(TierPersonal, "owner-1", "owner-1") {
		t.Fatal("a personal device of its owner is not shared")
	}
	if !IsShared(TierPersonal, "coowner-1", "owner-1") {
		t.Fatal("a personal device of somebody else is shared")
	}
	if !IsShared(TierShared, "", "owner-1") {
		t.Fatal("a shared tier is shared")
	}
	if !IsShared(TierTrusted, "", "owner-1") {
		t.Fatal("a trusted tier is shared")
	}
}

func TestG3Session_Start_PersonalSuccess(t *testing.T) {
	now := int64(1000)
	m := NewManager(DefaultPolicy(), func() int64 { return now }, nil)
	signer := &g744Signer{sig: []byte("sig-1")}
	verifier := &g744Verifier{}
	res, err := m.Start(context.Background(), g744StartReq("sess-1", "owner-1", TierPersonal), signer, verifier, g744RegistryOK())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if res.Session == nil {
		t.Fatal("Start returned no session")
	}
	if res.Session.Shared || res.Session.KeyInMemoryOnly {
		t.Fatal("a personal-device session must not be shared or memory-only")
	}
	if res.Cert.SessionID != "sess-1" || res.Cert.Principal != "owner-1" || res.Cert.IssuedAtMs != 1000 {
		t.Fatalf("certificate fields wrong: %+v", res.Cert)
	}
	if !bytes.Equal(res.Sig, []byte("sig-1")) {
		t.Fatal("Start did not return the signer's signature")
	}
	if !bytes.Equal(signer.challenge, CertChallenge(res.Cert)) {
		t.Fatal("signer was asked over a challenge that is not the certificate challenge")
	}
	if len(verifier.seen) != 1 || !bytes.Equal(verifier.seen[0], signer.challenge) {
		t.Fatal("verifier did not see the same challenge the signer signed")
	}
	st, ok := m.State("sess-1")
	if !ok || st.ID != "sess-1" || st.Ended {
		t.Fatalf("session record wrong: %+v %v", st, ok)
	}
	if err := m.Check("sess-1"); err != nil {
		t.Fatalf("Check on a fresh session: %v", err)
	}
}

func TestG3Session_Start_SharedSuccess(t *testing.T) {
	m := NewManager(DefaultPolicy(), func() int64 { return 1000 }, nil)
	res, err := m.Start(context.Background(), g744StartReq("sess-1", "owner-1", TierShared), &g744Signer{sig: []byte("s")}, &g744Verifier{}, g744RegistryOK())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if !res.Session.Shared || !res.Session.KeyInMemoryOnly {
		t.Fatal("a shared-device session must be shared and memory-only")
	}
	pp := res.Session.PagePolicy()
	if pp.KeyInMemoryOnly != true || pp.StorageUseAllowed != false {
		t.Fatalf("page policy wrong: %+v", pp)
	}
}

func TestG3Session_Start_Ed25519SignerVerifies(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	m := NewManager(DefaultPolicy(), func() int64 { return 1000 }, nil)
	res, err := m.Start(context.Background(), g744StartReq("sess-1", "owner-1", TierPersonal), Ed25519SessionSigner{Priv: priv}, g744EdVerifier{pub: pub}, g744RegistryOK())
	if err != nil {
		t.Fatalf("Start with a real Ed25519 signer: %v", err)
	}
	if res.Session == nil {
		t.Fatal("Start returned no session")
	}
	if !ed25519.Verify(pub, CertChallenge(res.Cert), res.Sig) {
		t.Fatal("the returned signature does not verify over the certificate challenge")
	}
}

func TestG3Session_Start_Refusals(t *testing.T) {
	signerErr := errors.New("signer failed")
	verifierErr := errors.New("verifier failed")
	cases := []struct {
		name     string
		mutate   func(*StartRequest)
		signer   AssertionSigner
		verifier AssertionVerifier
		reg      ClientRegistry
		want     error
	}{
		{name: "no session id", mutate: func(r *StartRequest) { r.SessionID = "" }, signer: &g744Signer{}, verifier: &g744Verifier{}, reg: g744RegistryOK(), want: ErrBadCertificate},
		{name: "no principal", mutate: func(r *StartRequest) { r.Principal = "" }, signer: &g744Signer{}, verifier: &g744Verifier{}, reg: g744RegistryOK(), want: ErrBadCertificate},
		{name: "no client node", mutate: func(r *StartRequest) { r.ClientNode = "" }, signer: &g744Signer{}, verifier: &g744Verifier{}, reg: g744RegistryOK(), want: ErrBadCertificate},
		{name: "no public key", mutate: func(r *StartRequest) { r.SessionPub = nil }, signer: &g744Signer{}, verifier: &g744Verifier{}, reg: g744RegistryOK(), want: ErrBadCertificate},
		{name: "unknown tier", mutate: func(r *StartRequest) { r.DeviceTier = "enterprise" }, signer: &g744Signer{}, verifier: &g744Verifier{}, reg: g744RegistryOK(), want: ErrBadCertificate},
		{name: "authority scope", mutate: func(r *StartRequest) { r.Scope = []string{"authority"} }, signer: &g744Signer{}, verifier: &g744Verifier{}, reg: g744RegistryOK(), want: ErrBadScope},
		{name: "unknown scope", mutate: func(r *StartRequest) { r.Scope = []string{"tool.high"} }, signer: &g744Signer{}, verifier: &g744Verifier{}, reg: g744RegistryOK(), want: ErrBadScope},
		{name: "no signer", mutate: func(*StartRequest) {}, signer: nil, verifier: &g744Verifier{}, reg: g744RegistryOK(), want: ErrBadCertificate},
		{name: "no verifier", mutate: func(*StartRequest) {}, signer: &g744Signer{}, verifier: nil, reg: g744RegistryOK(), want: ErrBadCertificate},
		{name: "signer fails", mutate: func(*StartRequest) {}, signer: &g744Signer{err: signerErr}, verifier: &g744Verifier{}, reg: g744RegistryOK(), want: signerErr},
		{name: "verifier fails", mutate: func(*StartRequest) {}, signer: &g744Signer{}, verifier: &g744Verifier{err: verifierErr}, reg: g744RegistryOK(), want: verifierErr},
		{name: "no registry", mutate: func(*StartRequest) {}, signer: &g744Signer{}, verifier: &g744Verifier{}, reg: nil, want: ErrClientUnregistered},
		{name: "unknown client", mutate: func(*StartRequest) {}, signer: &g744Signer{}, verifier: &g744Verifier{}, reg: g744Registry{}, want: ErrClientUnregistered},
		{name: "unregistered client", mutate: func(*StartRequest) {}, signer: &g744Signer{}, verifier: &g744Verifier{}, reg: g744Registry{"node-a": {ClientID: "node-a", Registered: false}}, want: ErrClientUnregistered},
		{name: "minor used by an adult", mutate: func(*StartRequest) {}, signer: &g744Signer{}, verifier: &g744Verifier{}, reg: g744Registry{"node-a": {ClientID: "node-a", Registered: true, MinorUsed: true}}, want: ErrClientMinorUsed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := NewManager(DefaultPolicy(), func() int64 { return 1000 }, nil)
			req := g744StartReq("sess-1", "owner-1", TierPersonal)
			tc.mutate(&req)
			res, err := m.Start(context.Background(), req, tc.signer, tc.verifier, tc.reg)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Start error = %v, want %v", err, tc.want)
			}
			if res.Session != nil {
				t.Fatal("a refused sign-in must not open a session")
			}
			if _, ok := m.State("sess-1"); ok {
				t.Fatal("a refused sign-in must not leave a session record")
			}
		})
	}
}

func TestG3Session_Start_MinorUsedClientAllowedForNonAdult(t *testing.T) {
	m := NewManager(DefaultPolicy(), func() int64 { return 1000 }, nil)
	req := g744StartReq("sess-1", "minor-1", TierPersonal)
	req.Adult = false
	reg := g744Registry{"node-a": {ClientID: "node-a", Registered: true, MinorUsed: true}}
	if _, err := m.Start(context.Background(), req, &g744Signer{sig: []byte("s")}, &g744Verifier{}, reg); err != nil {
		t.Fatalf("Start for a non-adult principal: %v", err)
	}
}

func TestG3Session_Start_ReplacesSameBrowserInstance(t *testing.T) {
	m := NewManager(DefaultPolicy(), func() int64 { return 1000 }, nil)
	first := g744StartReq("sess-1", "owner-1", TierPersonal)
	second := g744StartReq("sess-2", "owner-1", TierPersonal)
	second.BrowserInstance = first.BrowserInstance
	if _, err := m.Start(context.Background(), first, &g744Signer{sig: []byte("a")}, &g744Verifier{}, g744RegistryOK()); err != nil {
		t.Fatalf("first Start: %v", err)
	}
	res, err := m.Start(context.Background(), second, &g744Signer{sig: []byte("b")}, &g744Verifier{}, g744RegistryOK())
	if err != nil {
		t.Fatalf("second Start: %v", err)
	}
	if !res.Result.Ended || res.Result.Reason != ReasonReplaced || res.Result.Rotated {
		t.Fatalf("replacement result wrong: %+v", res.Result)
	}
	st, ok := m.State("sess-1")
	if !ok || !st.Ended || st.EndReason != ReasonReplaced {
		t.Fatalf("old session not replaced: %+v %v", st, ok)
	}
	if err := m.Check("sess-1"); !errors.Is(err, ErrSessionReplaced) {
		t.Fatalf("Check on a replaced session = %v, want %v", err, ErrSessionReplaced)
	}
	if err := m.Check("sess-2"); err != nil {
		t.Fatalf("Check on the new session: %v", err)
	}
}

func TestG3Session_Touch_Unknown(t *testing.T) {
	m := NewManager(DefaultPolicy(), func() int64 { return 1000 }, nil)
	if err := m.Touch("sess-none"); !errors.Is(err, ErrSessionUnknown) {
		t.Fatalf("Touch = %v, want %v", err, ErrSessionUnknown)
	}
}

func TestG3Session_Touch_UpdatesLastActive(t *testing.T) {
	now := int64(1000)
	m := NewManager(DefaultPolicy(), func() int64 { return now }, nil)
	if _, err := m.Start(context.Background(), g744StartReq("sess-1", "owner-1", TierPersonal), &g744Signer{sig: []byte("s")}, &g744Verifier{}, g744RegistryOK()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	now = 2000
	if err := m.Touch("sess-1"); err != nil {
		t.Fatalf("Touch: %v", err)
	}
	st, _ := m.State("sess-1")
	if st.LastActiveMs != 2000 {
		t.Fatalf("LastActiveMs = %d, want 2000", st.LastActiveMs)
	}
}

func TestG3Session_Touch_OnEndedSession(t *testing.T) {
	m := NewManager(DefaultPolicy(), func() int64 { return 1000 }, nil)
	if _, err := m.Start(context.Background(), g744StartReq("sess-1", "owner-1", TierPersonal), &g744Signer{sig: []byte("s")}, &g744Verifier{}, g744RegistryOK()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if _, err := m.SignOut("sess-1"); err != nil {
		t.Fatalf("SignOut: %v", err)
	}
	if err := m.Touch("sess-1"); !errors.Is(err, ErrSessionEnded) {
		t.Fatalf("Touch on an ended session = %v, want %v", err, ErrSessionEnded)
	}
}

func TestG3Session_Touch_ExpiresPersonalSession(t *testing.T) {
	now := int64(0)
	zero := &g744Zeroer{}
	m := NewManager(Policy{SessionPersonalMaxMs: 1000}, func() int64 { return now }, zero)
	if _, err := m.Start(context.Background(), g744StartReq("sess-1", "owner-1", TierPersonal), &g744Signer{sig: []byte("s")}, &g744Verifier{}, g744RegistryOK()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	now = 60000
	if err := m.Touch("sess-1"); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("Touch after expiry = %v, want %v", err, ErrSessionExpired)
	}
	st, _ := m.State("sess-1")
	if !st.Ended || st.EndReason != ReasonExpiry {
		t.Fatalf("session not ended by expiry: %+v", st)
	}
	if len(zero.zeroed) != 1 || zero.zeroed[0] != "sess-1" {
		t.Fatalf("key material not zeroed: %v", zero.zeroed)
	}
	if err := m.Check("sess-1"); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("Check after expiry = %v, want %v", err, ErrSessionExpired)
	}
}

func TestG3Session_Heartbeat_NeverExtendsIdle(t *testing.T) {
	now := int64(0)
	m := NewManager(Policy{SessionSharedIdleMs: 1000}, func() int64 { return now }, nil)
	if _, err := m.Start(context.Background(), g744StartReq("sess-1", "owner-1", TierShared), &g744Signer{sig: []byte("s")}, &g744Verifier{}, g744RegistryOK()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	now = 60000
	if err := m.Heartbeat("sess-1"); err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	st, _ := m.State("sess-1")
	if st.LastHeartbeatMs != 60000 {
		t.Fatalf("LastHeartbeatMs = %d, want 60000", st.LastHeartbeatMs)
	}
	if st.LastActiveMs != 0 {
		t.Fatalf("Heartbeat moved LastActiveMs to %d", st.LastActiveMs)
	}
	if err := m.Check("sess-1"); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("Check after idle = %v, want %v", err, ErrSessionExpired)
	}
	st, _ = m.State("sess-1")
	if !st.Ended || st.EndReason != ReasonIdle {
		t.Fatalf("session not ended by idle: %+v", st)
	}
}

func TestG3Session_Heartbeat_UnknownAndEnded(t *testing.T) {
	m := NewManager(DefaultPolicy(), func() int64 { return 1000 }, nil)
	if err := m.Heartbeat("sess-none"); !errors.Is(err, ErrSessionUnknown) {
		t.Fatalf("Heartbeat = %v, want %v", err, ErrSessionUnknown)
	}
	if _, err := m.Start(context.Background(), g744StartReq("sess-1", "owner-1", TierPersonal), &g744Signer{sig: []byte("s")}, &g744Verifier{}, g744RegistryOK()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if _, err := m.SignOut("sess-1"); err != nil {
		t.Fatalf("SignOut: %v", err)
	}
	if err := m.Heartbeat("sess-1"); !errors.Is(err, ErrSessionEnded) {
		t.Fatalf("Heartbeat on an ended session = %v, want %v", err, ErrSessionEnded)
	}
}

func TestG3Session_Check_Unknown(t *testing.T) {
	m := NewManager(DefaultPolicy(), func() int64 { return 1000 }, nil)
	if err := m.Check("sess-none"); !errors.Is(err, ErrSessionUnknown) {
		t.Fatalf("Check = %v, want %v", err, ErrSessionUnknown)
	}
}

func TestG3Session_Check_FoldRevocation(t *testing.T) {
	m := NewManager(DefaultPolicy(), func() int64 { return 1000 }, nil)
	m.SetFoldRevocations(g744Folds{principal: "owner-1", sessionID: "sess-1"})
	if _, err := m.Start(context.Background(), g744StartReq("sess-1", "owner-1", TierPersonal), &g744Signer{sig: []byte("s")}, &g744Verifier{}, g744RegistryOK()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := m.Check("sess-1"); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("Check = %v, want %v", err, ErrSessionRevoked)
	}
	st, _ := m.State("sess-1")
	if !st.Ended || st.EndReason != ReasonRevoke {
		t.Fatalf("session not ended by fold revocation: %+v", st)
	}
}

func TestG3Session_SignOut(t *testing.T) {
	m := NewManager(DefaultPolicy(), func() int64 { return 1000 }, nil)
	if _, err := m.SignOut("sess-none"); !errors.Is(err, ErrSessionUnknown) {
		t.Fatalf("SignOut = %v, want %v", err, ErrSessionUnknown)
	}
	if _, err := m.Start(context.Background(), g744StartReq("sess-1", "owner-1", TierPersonal), &g744Signer{sig: []byte("s")}, &g744Verifier{}, g744RegistryOK()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	res, err := m.SignOut("sess-1")
	if err != nil {
		t.Fatalf("SignOut: %v", err)
	}
	if !res.Ended || res.RotationRequired || res.Reason != ReasonSignOut {
		t.Fatalf("sign-out result wrong: %+v", res)
	}
	res2, err := m.SignOut("sess-1")
	if !errors.Is(err, ErrSessionEnded) {
		t.Fatalf("second SignOut = %v, want %v", err, ErrSessionEnded)
	}
	if !res2.Ended || res2.Reason != ReasonSignOut {
		t.Fatalf("second sign-out result wrong: %+v", res2)
	}
}

func TestG3Session_Reload(t *testing.T) {
	m := NewManager(DefaultPolicy(), func() int64 { return 1000 }, nil)
	if _, err := m.Reload("sess-none"); !errors.Is(err, ErrSessionUnknown) {
		t.Fatalf("Reload = %v, want %v", err, ErrSessionUnknown)
	}
	if _, err := m.Start(context.Background(), g744StartReq("sess-personal", "owner-1", TierPersonal), &g744Signer{sig: []byte("s")}, &g744Verifier{}, g744RegistryOK()); err != nil {
		t.Fatalf("Start personal: %v", err)
	}
	res, err := m.Reload("sess-personal")
	if err != nil || res.Ended {
		t.Fatalf("reload of a personal session must not end it: %+v %v", res, err)
	}
	if err := m.Check("sess-personal"); err != nil {
		t.Fatalf("personal session ended by reload: %v", err)
	}
	if _, err := m.Start(context.Background(), g744StartReq("sess-shared", "owner-1", TierShared), &g744Signer{sig: []byte("s")}, &g744Verifier{}, g744RegistryOK()); err != nil {
		t.Fatalf("Start shared: %v", err)
	}
	res, err = m.Reload("sess-shared")
	if err != nil {
		t.Fatalf("Reload shared: %v", err)
	}
	if !res.Ended || res.Reason != ReasonReload || !res.KeyInMemoryOnly {
		t.Fatalf("reload result wrong: %+v", res)
	}
	if err := m.Check("sess-shared"); !errors.Is(err, ErrSessionEnded) {
		t.Fatalf("Check after reload = %v, want %v", err, ErrSessionEnded)
	}
	if _, err := m.Reload("sess-shared"); !errors.Is(err, ErrSessionEnded) {
		t.Fatalf("Reload of an ended session = %v, want %v", err, ErrSessionEnded)
	}
}

func TestG3Session_Revoke(t *testing.T) {
	m := NewManager(DefaultPolicy(), func() int64 { return 1000 }, nil)
	if _, err := m.Revoke("sess-none"); !errors.Is(err, ErrSessionUnknown) {
		t.Fatalf("Revoke = %v, want %v", err, ErrSessionUnknown)
	}
	if _, err := m.Start(context.Background(), g744StartReq("sess-1", "owner-1", TierPersonal), &g744Signer{sig: []byte("s")}, &g744Verifier{}, g744RegistryOK()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	res, err := m.Revoke("sess-1")
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if !res.Ended || !res.RotationRequired || res.Reason != ReasonRevoke {
		t.Fatalf("revoke result wrong: %+v", res)
	}
	if err := m.Check("sess-1"); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("Check after revoke = %v, want %v", err, ErrSessionRevoked)
	}
	res, err = m.Revoke("sess-1")
	if err != nil {
		t.Fatalf("Revoke of an ended session: %v", err)
	}
	if !res.Ended || !res.RotationRequired {
		t.Fatalf("revoke of an ended session result wrong: %+v", res)
	}
}

func TestG3Session_RevokeAll(t *testing.T) {
	m := NewManager(DefaultPolicy(), func() int64 { return 1000 }, nil)
	if _, err := m.RevokeAll(""); !errors.Is(err, ErrSessionUnknown) {
		t.Fatalf("RevokeAll with no principal = %v, want %v", err, ErrSessionUnknown)
	}
	if _, err := m.Start(context.Background(), g744StartReq("sess-a", "owner-1", TierPersonal), &g744Signer{sig: []byte("s")}, &g744Verifier{}, g744RegistryOK()); err != nil {
		t.Fatalf("Start sess-a: %v", err)
	}
	if _, err := m.Start(context.Background(), g744StartReq("sess-b", "coowner-1", TierPersonal), &g744Signer{sig: []byte("s")}, &g744Verifier{}, g744RegistryOK()); err != nil {
		t.Fatalf("Start sess-b: %v", err)
	}
	res, err := m.RevokeAll("owner-1")
	if err != nil {
		t.Fatalf("RevokeAll: %v", err)
	}
	if !res.Ended || !res.RotationRequired || res.Reason != ReasonRevokeAl {
		t.Fatalf("RevokeAll result wrong: %+v", res)
	}
	if err := m.Check("sess-a"); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("Check on a revoked-all session = %v, want %v", err, ErrSessionRevoked)
	}
	if err := m.Check("sess-b"); err != nil {
		t.Fatalf("another principal's session was ended: %v", err)
	}
}

func TestG3Session_RevokeAll_CoversOnlyCertifiedUpToFoldPos(t *testing.T) {
	now := int64(1000)
	m := NewManager(DefaultPolicy(), func() int64 { return now }, nil)
	m.NoteFoldPos(5)
	m.NoteFoldPos(3) // must not move the position backwards
	if _, err := m.Start(context.Background(), g744StartReq("sess-old", "owner-1", TierPersonal), &g744Signer{sig: []byte("s")}, &g744Verifier{}, g744RegistryOK()); err != nil {
		t.Fatalf("Start sess-old: %v", err)
	}
	if _, err := m.RevokeAll("owner-1"); err != nil {
		t.Fatalf("RevokeAll: %v", err)
	}
	low := g744StartReq("sess-low", "owner-1", TierPersonal)
	low.FoldPos = 6
	if _, err := m.Start(context.Background(), low, &g744Signer{sig: []byte("s")}, &g744Verifier{}, g744RegistryOK()); err != nil {
		t.Fatalf("Start sess-low: %v", err)
	}
	high := g744StartReq("sess-high", "owner-1", TierPersonal)
	high.FoldPos = 20
	if _, err := m.Start(context.Background(), high, &g744Signer{sig: []byte("s")}, &g744Verifier{}, g744RegistryOK()); err != nil {
		t.Fatalf("Start sess-high: %v", err)
	}
	if err := m.Check("sess-low"); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("a session certified up to the fold position must be revoked: %v", err)
	}
	if err := m.Check("sess-high"); err != nil {
		t.Fatalf("a session certified after the revocation must survive: %v", err)
	}
}

func TestG3Session_State_Unknown(t *testing.T) {
	m := NewManager(DefaultPolicy(), func() int64 { return 1000 }, nil)
	if _, ok := m.State("sess-none"); ok {
		t.Fatal("State returned a record for an unknown session")
	}
}

func TestG3Session_Nonces_IsTheManagersIssuer(t *testing.T) {
	m := NewManager(DefaultPolicy(), func() int64 { return 1000 }, nil)
	if m.Nonces() == nil {
		t.Fatal("Nonces returned no issuer")
	}
	nonce, err := m.Nonces().IssueNonce("sess-1")
	if err != nil {
		t.Fatalf("IssueNonce: %v", err)
	}
	if nonce == "" {
		t.Fatal("IssueNonce returned an empty nonce")
	}
}

func TestG3Session_Limit(t *testing.T) {
	m := NewManager(DefaultPolicy(), func() int64 { return 1000 }, nil)
	if got := m.Limit(nil); got != (expiry.Limit{}) {
		t.Fatalf("Limit(nil) = %+v, want the zero limit", got)
	}
	shared := &Session{Shared: true}
	if got := m.Limit(shared); got.IdleMs != DefaultSharedIdleMs || got.NotAfterMs != 0 {
		t.Fatalf("shared limit = %+v", got)
	}
	personal := &Session{Cert: Certificate{IssuedAtMs: 1000}}
	if got := m.Limit(personal); got.NotAfterMs != 1000+DefaultPersonalMaxMs || got.IdleMs != 0 {
		t.Fatalf("personal limit = %+v", got)
	}
	noPolicy := NewManager(Policy{}, func() int64 { return 1000 }, nil)
	if got := noPolicy.Limit(personal); got != (expiry.Limit{}) {
		t.Fatalf("personal limit with no policy = %+v, want the zero limit", got)
	}
}

func TestG3Session_Ed25519SessionSigner(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	s := Ed25519SessionSigner{Priv: priv}
	chal := []byte("challenge-bytes")
	sig, err := s.SignAssertion(context.Background(), chal)
	if err != nil {
		t.Fatalf("SignAssertion: %v", err)
	}
	if !ed25519.Verify(pub, chal, sig) {
		t.Fatal("signature does not verify")
	}
	if _, err := (Ed25519SessionSigner{}).SignAssertion(context.Background(), chal); err == nil {
		t.Fatal("a signer with no key must fail")
	}
}

func TestG3Session_PopPreimageIsCanonical(t *testing.T) {
	a := PopPreimage("nonce-1", "GET", "/v1/thing")
	b := PopPreimage("nonce-1", "GET", "/v1/thing")
	if !bytes.Equal(a, b) {
		t.Fatal("PopPreimage is not deterministic")
	}
	if len(a) == 0 {
		t.Fatal("PopPreimage is empty")
	}
	c := PopPreimage("nonce-2", "GET", "/v1/thing")
	if bytes.Equal(a, c) {
		t.Fatal("PopPreimage ignores the nonce")
	}
	d := PopPreimage("nonce-1", "POST", "/v1/thing")
	if bytes.Equal(a, d) {
		t.Fatal("PopPreimage ignores the method")
	}
}

func TestG3Session_PopDigest(t *testing.T) {
	pre := PopPreimage("nonce-1", "GET", "/v1/thing")
	d1 := PopDigest(pre)
	d2 := PopDigest(pre)
	if d1 == "" || d1 != d2 {
		t.Fatalf("PopDigest not deterministic: %q vs %q", d1, d2)
	}
	if PopDigest(PopPreimage("nonce-2", "GET", "/v1/thing")) == d1 {
		t.Fatal("PopDigest collides for different preimages")
	}
}

func TestG3Session_Ed25519PoPSigner(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	s := Ed25519PoPSigner{Priv: priv}
	pre := PopPreimage("nonce-1", "GET", "/v1/thing")
	sig, err := s.SignPoP(pre)
	if err != nil {
		t.Fatalf("SignPoP: %v", err)
	}
	if len(sig) == 0 {
		t.Fatal("SignPoP returned no signature")
	}
	if !ed25519.Verify(pub, pre, sig) {
		t.Fatal("the proof-of-possession signature does not verify over the preimage")
	}
	if _, err := (Ed25519PoPSigner{}).SignPoP(pre); err == nil {
		t.Fatal("a PoP signer with no key must fail")
	}
}

func TestG3Session_NonceIssuer(t *testing.T) {
	n := NewNonceIssuer()
	a, err := n.IssueNonce("sess-1")
	if err != nil {
		t.Fatalf("IssueNonce: %v", err)
	}
	if a == "" {
		t.Fatal("IssueNonce returned an empty nonce")
	}
	b, err := n.IssueNonce("sess-1")
	if err != nil {
		t.Fatalf("IssueNonce: %v", err)
	}
	if a == b {
		t.Fatal("IssueNonce repeated the same nonce")
	}
	if err := n.VerifyPoP(PoPRequest{}); err == nil {
		t.Fatal("VerifyPoP accepted an empty request")
	}
}

func TestG3Session_ConnectAndFramePoP(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	signer := Ed25519PoPSigner{Priv: priv}
	if _, err := ConnectPoP("sess-1", pub, signer); err != nil {
		t.Fatalf("ConnectPoP: %v", err)
	}
	if _, err := FramePoP("sess-1", pub, "frame-type-1", signer); err != nil {
		t.Fatalf("FramePoP: %v", err)
	}
}

func TestG3Session_MemoryLockStore_RoundTrip(t *testing.T) {
	store := NewMemoryLockStore()
	ids, err := store.LoadLocks()
	if err != nil {
		t.Fatalf("LoadLocks on a fresh store: %v", err)
	}
	if len(ids) != 0 {
		t.Fatalf("fresh store holds locks: %v", ids)
	}
	want := []string{"lock-a", "lock-b"}
	if err := store.SaveLocks(want); err != nil {
		t.Fatalf("SaveLocks: %v", err)
	}
	got, err := store.LoadLocks()
	if err != nil {
		t.Fatalf("LoadLocks: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("LoadLocks returned %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("LoadLocks returned %v, want %v", got, want)
		}
	}
}

func TestG3Session_FileLockStore_RoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "locks.json")
	store := NewFileLockStore(path)
	want := []string{"lock-a", "lock-b", "lock-c"}
	if err := store.SaveLocks(want); err != nil {
		t.Fatalf("SaveLocks: %v", err)
	}
	got, err := store.LoadLocks()
	if err != nil {
		t.Fatalf("LoadLocks: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("LoadLocks returned %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("LoadLocks returned %v, want %v", got, want)
		}
	}
}
