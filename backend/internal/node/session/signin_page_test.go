package session

import (
	"context"
	"testing"
)

type principalVerifier struct{ got string }

func (p *principalVerifier) VerifyAssertion(ctx context.Context, _, _ []byte) error {
	p.got = PrincipalFrom(ctx)
	return nil
}

// G2-47: the signing page views the certificate the node built (pinned at first view), FinishSignIn accepts exactly
// those bytes even after the clock moved, the verifier is told the certificate's principal, and Cancel refuses it.
func TestG2SignInPage_ViewPinsTheCertFinishAcceptsItCancelRefuses(t *testing.T) {
	clock := &signinClock{now: 1000}
	s := testSignIns(t, clock)
	pv := &principalVerifier{}
	s.verifier = pv
	pub := make([]byte, 32)
	pub[0] = 9
	rid, nonce, err := s.OpenSignIn(context.Background(), pub, "client-1", "browser-1", TierPersonal, "https://gui.example")
	if err != nil {
		t.Fatal(err)
	}
	cred, err := s.ExchangeSignIn(nonce, "client-1", "tab-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ViewPageSignIn(cred, "client-1", "tab-2"); err == nil {
		t.Fatal("another tab viewed the sign-in")
	}
	if _, err := s.ViewPageSignIn(cred, "client-2", "tab-1"); err == nil {
		t.Fatal("another client viewed the sign-in")
	}
	v, err := s.ViewPageSignIn(cred, "client-1", "tab-1")
	if err != nil {
		t.Fatal(err)
	}
	if v.RequestID != rid || v.GUIOrigin != "https://gui.example" || v.Tier != TierPersonal || v.Cert.Principal != "owner-1" ||
		!equalBytes(v.CertBytes, CertPreimage(v.Cert)) || !equalBytes(v.Challenge, CertChallenge(v.Cert)) {
		t.Fatalf("view: %+v", v)
	}
	clock.now += 5000
	again, _ := s.ViewPageSignIn(cred, "client-1", "tab-1")
	if !equalBytes(again.CertBytes, v.CertBytes) {
		t.Fatal("the pinned certificate changed between views")
	}
	if err := s.FinishSignIn(cred, "client-1", "tab-1", v.CertBytes, []byte("assertion")); err != nil {
		t.Fatalf("the viewed certificate was refused: %v", err)
	}
	if pv.got != "owner-1" {
		t.Fatalf("the verifier was told principal %q", pv.got)
	}

	rid2, nonce2, _ := s.OpenSignIn(context.Background(), pub, "client-1", "browser-2", TierPersonal, "https://gui.example")
	cred2, _ := s.ExchangeSignIn(nonce2, "client-1", "tab-9")
	if err := s.CancelPageSignIn(cred2, "client-1", "tab-8"); err == nil {
		t.Fatal("another tab cancelled the sign-in")
	}
	if err := s.CancelPageSignIn(cred2, "client-1", "tab-9"); err != nil {
		t.Fatal(err)
	}
	if st, _, _ := s.Result(rid2, "client-1"); st != string(SignInRefused) {
		t.Fatalf("state after cancel: %s", st)
	}
	if _, err := s.ViewPageSignIn(cred2, "client-1", "tab-9"); err == nil {
		t.Fatal("a cancelled sign-in can still be viewed")
	}
}
