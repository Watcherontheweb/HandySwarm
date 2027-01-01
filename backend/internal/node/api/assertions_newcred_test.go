package api_test

import (
	"encoding/json"
	"errors"
	"testing"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/wauthn"
)

// newCredEntry is a credential.add signed by the new credential itself, carrying body's key.
func newCredEntry(t *testing.T, id string, body fold.CredentialAddBody, kind string) (entry.Entry, string) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	e := entry.Entry{V: 1, Kind: kind, Household: pvHH, Signer: entry.Signer{Kind: entry.SignerCredential, ID: id},
		SignerSeq: 1, Parents: []string{}, Body: raw}
	h, err := entry.Hash(e)
	if err != nil {
		t.Fatal(err)
	}
	return e, h
}

func emptyCredState() *fold.State {
	return &fold.State{Household: pvHH, Applied: 4, Credentials: map[string]*fold.Credential{}}
}

// A new passkey is not active when it asks to join, so its own signature is checked against the key in the entry's
// body. The entry gets no power from it: the credential stays pending until someone approves.
func TestG4PasskeyVerifier_NewCredentialSignsItsOwnAdd(t *testing.T) {
	a := newPVAuth(2)
	body := fold.CredentialAddBody{CredentialID: "cred-new", Principal: "owner-1", PubCOSE: a.cose(), Alg: wauthn.AlgEdDSA}
	e, h := newCredEntry(t, "cred-new", body, fold.KindCredentialAdd)
	if err := newPV(t).VerifyEntrySignatureAt(emptyCredState(), e, h, a.sign(t, "cred-new", h, 1)); err != nil {
		t.Fatalf("a credential.add signed by the key it adds was refused: %v", err)
	}
}

func TestG4PasskeyVerifier_NewCredentialRefusals(t *testing.T) {
	a, other := newPVAuth(2), newPVAuth(3)
	good := fold.CredentialAddBody{CredentialID: "cred-new", Principal: "owner-1", PubCOSE: a.cose(), Alg: wauthn.AlgEdDSA}
	t.Run("signed by another key than the body adds", func(t *testing.T) {
		e, h := newCredEntry(t, "cred-new", good, fold.KindCredentialAdd)
		if err := newPV(t).VerifyEntrySignatureAt(emptyCredState(), e, h, other.sign(t, "cred-new", h, 1)); err == nil {
			t.Fatal("a signature by a different key was accepted")
		}
	})
	t.Run("body names another credential", func(t *testing.T) {
		b := good
		b.CredentialID = "cred-other"
		e, h := newCredEntry(t, "cred-new", b, fold.KindCredentialAdd)
		err := newPV(t).VerifyEntrySignatureAt(emptyCredState(), e, h, a.sign(t, "cred-new", h, 1))
		if !errors.Is(err, api.ErrPasskeyInactive) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("only credential.add may be self-signed", func(t *testing.T) {
		e, h := newCredEntry(t, "cred-new", good, "chat.post")
		err := newPV(t).VerifyEntrySignatureAt(emptyCredState(), e, h, a.sign(t, "cred-new", h, 1))
		if !errors.Is(err, api.ErrPasskeyInactive) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a known pending credential stays inactive", func(t *testing.T) {
		st := emptyCredState()
		st.Credentials["cred-new"] = &fold.Credential{ID: "cred-new", Principal: "owner-1", PubCOSE: other.cose(), Alg: wauthn.AlgEdDSA, Status: fold.CredPending}
		e, h := newCredEntry(t, "cred-new", good, fold.KindCredentialAdd)
		err := newPV(t).VerifyEntrySignatureAt(st, e, h, a.sign(t, "cred-new", h, 1))
		if !errors.Is(err, api.ErrPasskeyInactive) {
			t.Fatalf("got %v", err)
		}
	})
}
