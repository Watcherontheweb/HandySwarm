package api_test

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/wauthn"
)

// One sign counter per credential per process (G2-47): an entry signature, a sign-in and an unlock by the same
// passkey all advance and check the same counter, so an assertion counter replayed from one to another is refused.
func TestG2Counters_OneCounterPerCredentialAcrossEntriesSignInsAndUnlocks(t *testing.T) {
	a := newPVAuth(21)
	raw := "cred-shared-1"
	credID := base64.RawURLEncoding.EncodeToString([]byte(raw))
	st := &fold.State{Household: pvHH, Applied: 4, Credentials: map[string]*fold.Credential{
		credID: {ID: credID, Principal: "owner-1", PubCOSE: a.cose(), Alg: wauthn.AlgEdDSA, Status: fold.CredActive},
	}}
	state := func() *fold.State { return st }
	cfg := wauthn.Config{RPID: pvRP, Origins: []string{pvOrigin}}
	pv := newPV(t)
	unlock, err := api.NewUnlockVerifier(cfg, state)
	if err != nil {
		t.Fatal(err)
	}
	unlock.ShareCounters(pv)
	certs, err := api.NewSessionCertVerifier(cfg, state, pv)
	if err != nil {
		t.Fatal(err)
	}
	ctx := session.WithPrincipal(context.Background(), "owner-1")

	// An entry signed with counter 5 at fold position 4.
	e := entry.Entry{V: 1, Kind: "credential.add", Household: pvHH, Signer: entry.Signer{Kind: entry.SignerCredential, ID: credID},
		SignerSeq: 1, Parents: []string{}, Body: []byte("{\"n\":1}")}
	h, _ := entry.Hash(e)
	if err := pv.VerifyEntrySignatureAt(st, e, h, a.sign(t, credID, h, 5)); err != nil {
		t.Fatal(err)
	}
	st.Applied = 5
	chal := session.UnlockChallenge(session.UnlockPreimage("rid-1", "nonce-1", "owner-1", "client-1", make([]byte, 32)))
	if err := unlock.VerifyUnlock(context.Background(), "owner-1", chal, ulAssertion(a, raw, chal, 5, "session-unlock")); err == nil {
		t.Fatal("an unlock replaying the entry's counter was accepted")
	}
	if err := unlock.VerifyUnlock(context.Background(), "owner-1", chal, ulAssertion(a, raw, chal, 6, "session-unlock")); err != nil {
		t.Fatalf("a fresh unlock was refused: %v", err)
	}
	certChal := session.CertChallenge(session.Certificate{Principal: "owner-1", SessionPub: make([]byte, 32), Node: "n", ClientNode: "c"})
	if err := certs.VerifyAssertion(ctx, certChal, ulAssertion(a, raw, certChal, 6, "session-cert")); err == nil {
		t.Fatal("a sign-in replaying the unlock's counter was accepted")
	}
	if err := certs.VerifyAssertion(ctx, certChal, ulAssertion(a, raw, certChal, 7, "session-cert")); err != nil {
		t.Fatalf("a fresh sign-in was refused: %v", err)
	}
	// A later entry must beat the sign-in's counter too.
	e2 := e
	e2.SignerSeq = 2
	h2, _ := entry.Hash(e2)
	st.Applied = 6
	if err := pv.VerifyEntrySignatureAt(st, e2, h2, a.sign(t, credID, h2, 7)); !errors.Is(err, entry.ErrBadSignature) {
		t.Fatalf("an entry replaying the sign-in's counter was accepted: %v", err)
	}
	if err := pv.VerifyEntrySignatureAt(st, e2, h2, a.sign(t, credID, h2, 8)); err != nil {
		t.Fatal(err)
	}
	// Replaying the log from the start still accepts the first entry: live counters taken after it never apply.
	st.Applied = 4
	if err := pv.VerifyEntrySignatureAt(st, e, h, a.sign(t, credID, h, 5)); err != nil {
		t.Fatalf("a log replay was refused by a later live counter: %v", err)
	}
}

func TestG2SessionCertVerifier_ChecksPrincipalTypeAndKey(t *testing.T) {
	a := newPVAuth(31)
	other := newPVAuth(32)
	credID := base64.RawURLEncoding.EncodeToString([]byte("cred-cert-1"))
	st := &fold.State{Household: pvHH, Credentials: map[string]*fold.Credential{
		credID: {ID: credID, Principal: "owner-1", PubCOSE: a.cose(), Alg: wauthn.AlgEdDSA, Status: fold.CredActive},
	}}
	v, err := api.NewSessionCertVerifier(wauthn.Config{RPID: pvRP, Origins: []string{pvOrigin}}, func() *fold.State { return st }, newPV(t))
	if err != nil {
		t.Fatal(err)
	}
	chal := session.CertChallenge(session.Certificate{Principal: "owner-1", SessionPub: make([]byte, 32), Node: "n", ClientNode: "c"})
	own := session.WithPrincipal(context.Background(), "owner-1")
	bad := map[string]struct {
		ctx context.Context
		a   []byte
	}{
		"no principal":       {context.Background(), ulAssertion(a, "cred-cert-1", chal, 1, "session-cert")},
		"another principal":  {session.WithPrincipal(context.Background(), "other-1"), ulAssertion(a, "cred-cert-1", chal, 2, "session-cert")},
		"unlock type":        {own, ulAssertion(a, "cred-cert-1", chal, 3, "session-unlock")},
		"wrong key":          {own, ulAssertion(other, "cred-cert-1", chal, 4, "session-cert")},
		"another challenge":  {own, ulAssertion(a, "cred-cert-1", []byte("other"), 5, "session-cert")},
		"unknown credential": {own, ulAssertion(a, "cred-cert-x", chal, 6, "session-cert")},
		"not json":           {own, []byte("sig")},
	}
	for name, c := range bad {
		if err := v.VerifyAssertion(c.ctx, chal, c.a); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := v.VerifyAssertion(own, chal, ulAssertion(a, "cred-cert-1", chal, 10, "session-cert")); err != nil {
		t.Fatal(err)
	}
}
