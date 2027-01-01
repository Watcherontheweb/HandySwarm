package api_test

import (
	"errors"
	"fmt"
	"testing"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/wauthn"
)

// G3-FX21 (D110): a recovery.ack is a passkey-signed entry like any other, so the verifier's user-verification rule
// binds it: an ack signed without the UV flag is refused, one with UV passes.
func TestG3FX21_AckWithoutUserVerificationRefused(t *testing.T) {
	ack := entry.Entry{V: 1, Kind: fold.KindRecoveryAck, Household: pvHH, Signer: entry.Signer{Kind: entry.SignerCredential, ID: pvCred},
		SignerSeq: 1, Parents: []string{}, Body: []byte(fmt.Sprintf("{\"notice\":%q}", "aa"))}
	h, err := entry.Hash(ack)
	if err != nil {
		t.Fatal(err)
	}
	noUV := newPVAuth(1)
	noUV.flags = wauthn.FlagUserPresent
	bad := ack
	bad.Signatures = []entry.Signature{noUV.sign(t, pvCred, h, 1)}
	if err := api.NewSignatureVerifier(newPV(t)).Authorize(pvState(noUV, fold.CredActive, 3), bad); !errors.Is(err, entry.ErrBadSignature) {
		t.Fatalf("an ack without user verification was accepted: %v", err)
	}
	good := newPVAuth(1)
	ok := ack
	ok.Signatures = []entry.Signature{good.sign(t, pvCred, h, 1)}
	if err := api.NewSignatureVerifier(newPV(t)).Authorize(pvState(good, fold.CredActive, 3), ok); err != nil {
		t.Fatalf("a user-verified ack refused: %v", err)
	}
}
