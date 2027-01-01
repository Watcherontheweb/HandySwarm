// G4-10 tests for turn requests as conversation log entries. Synthetic ids only;
// no clock, no sleep, no network, no secret in an error string.
package convlog

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/contentcrypto"
)

func turnTestKeys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key generation failed: %v", err)
	}
	return pub, priv
}

func turnTestBody() TurnRequestBody {
	return TurnRequestBody{
		IdempotencyKey: "req-owner-1",
		LeaseToken:     7,
		SessionID:      "session-owner-1",
		CredentialID:   "cred-owner-1",
	}
}

func turnTestEntry(t *testing.T, body TurnRequestBody) Entry {
	t.Helper()
	e, err := TurnRequestEntry("conv-1", "epoch-1",
		Signer{Kind: SignerEpoch, ID: "node-a"}, 1,
		[]string{"hash-parent-1"}, "head-1", body)
	if err != nil {
		t.Fatalf("turn request entry: %v", err)
	}
	return e
}

func TestG4TurnEntry_RoundTripCanonical(t *testing.T) {
	body := turnTestBody()
	raw, err := EncodeTurnRequest(body)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	got, err := DecodeTurnRequest(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got != body {
		t.Fatalf("round trip changed the body")
	}
	again, err := EncodeTurnRequest(got)
	if err != nil {
		t.Fatalf("re-encode: %v", err)
	}
	if !bytes.Equal(raw, again) {
		t.Fatalf("encoding is not stable")
	}
	e := turnTestEntry(t, body)
	if e.Kind != KindTurnRequest || !kinds[e.Kind] {
		t.Fatalf("kind is not a valid turn kind")
	}
	if _, err := TurnEntryBody(e); err != nil {
		t.Fatalf("turn entry body: %v", err)
	}
}

func TestG4TurnEntry_UnknownFieldRefused(t *testing.T) {
	raw := []byte(`{"idempotency_key":"req-owner-1","lease_token":7,"session_id":"session-owner-1","credential_id":"cred-owner-1","prompt":"hello"}`)
	if _, err := DecodeTurnRequest(raw); !errors.Is(err, ErrTurnBody) {
		t.Fatalf("unknown field in a turn request body was accepted")
	}
	consumed := []byte(`{"request_hash":"hash-1","idempotency_key":"req-owner-1","node":"node-a"}`)
	if _, err := DecodeTurnConsumed(consumed); !errors.Is(err, ErrTurnConsumedBody) {
		t.Fatalf("unknown field in a turn consumed body was accepted")
	}
}

func TestG4TurnEntry_EmptyKeyRefused(t *testing.T) {
	if _, err := EncodeTurnRequest(TurnRequestBody{SessionID: "session-owner-1"}); !errors.Is(err, ErrTurnKeyEmpty) {
		t.Fatalf("empty key was encoded")
	}
	raw := []byte(`{"idempotency_key":"","lease_token":1,"session_id":"session-owner-1","credential_id":"cred-owner-1"}`)
	if _, err := DecodeTurnRequest(raw); !errors.Is(err, ErrTurnKeyEmpty) {
		t.Fatalf("empty key was decoded")
	}
	if _, err := EncodeTurnConsumed(TurnConsumedBody{RequestHash: "hash-1"}); !errors.Is(err, ErrTurnKeyEmpty) {
		t.Fatalf("empty key was encoded in a consumed body")
	}
}

func TestG4TurnEntry_OverlongKeyRefused(t *testing.T) {
	short := strings.Repeat("k", MaxTurnKeyLen)
	if _, err := EncodeTurnRequest(TurnRequestBody{IdempotencyKey: short}); err != nil {
		t.Fatalf("a key at the bound was refused: %v", err)
	}
	long := strings.Repeat("k", MaxTurnKeyLen+1)
	if _, err := EncodeTurnRequest(TurnRequestBody{IdempotencyKey: long}); !errors.Is(err, ErrTurnKeyTooLong) {
		t.Fatalf("an overlong key was encoded")
	}
	if _, err := DecodeTurnRequest([]byte(`{"idempotency_key":"` + long + `","lease_token":1,"session_id":"session-owner-1","credential_id":"cred-owner-1"}`)); !errors.Is(err, ErrTurnKeyTooLong) {
		t.Fatalf("an overlong key was decoded")
	}
	if _, err := TurnRequestID("conv-1", long); !errors.Is(err, ErrTurnKeyTooLong) {
		t.Fatalf("an overlong key was accepted as a request identity")
	}
}

func TestG4TurnEntry_WrongInnerSignerRefused(t *testing.T) {
	pubA, privA := turnTestKeys(t)
	pubB, privB := turnTestKeys(t)
	cert := InnerCert{Principal: "owner-1", SessionPub: pubA}

	// The inner claims a session key the certificate does not bind.
	other, err := TurnRequestInner("owner-1", pubB, 1, turnTestBody())
	if err != nil {
		t.Fatalf("inner: %v", err)
	}
	otherSig, err := SignTurnRequest(other, privB)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := VerifyInner(other, otherSig, cert); !errors.Is(err, ErrSessionKeyMismatch) {
		t.Fatalf("an inner signed by a session key the certificate does not bind was accepted")
	}
	auth := InnerAuthorityFunc(func(string) (InnerCert, bool) { return cert, true })
	if err := VerifyTurnRequest(auth, other, otherSig); !errors.Is(err, ErrSessionKeyMismatch) {
		t.Fatalf("VerifyTurnRequest accepted an inner signed by another session key")
	}

	// The right session key verifies.
	in, err := TurnRequestInner("owner-1", pubA, 1, turnTestBody())
	if err != nil {
		t.Fatalf("inner: %v", err)
	}
	good, err := SignTurnRequest(in, privA)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := VerifyInner(in, good, cert); err != nil {
		t.Fatalf("the session signature did not verify: %v", err)
	}
	if err := VerifyTurnRequest(auth, in, good); err != nil {
		t.Fatalf("VerifyTurnRequest refused the session signature: %v", err)
	}

	// A signature recorded as made by a node key is not a session signature.
	nodeSigned := good
	nodeSigned.Signer.Kind = SignerNode
	if err := VerifyInner(in, nodeSigned, cert); err == nil {
		t.Fatalf("a signature recorded as made by a node key was accepted")
	}
	if err := VerifyTurnRequest(auth, in, nodeSigned); err == nil {
		t.Fatalf("VerifyTurnRequest accepted a node-signed inner")
	}
}

func TestG4TurnEntry_EpochSignatureMismatchRefused(t *testing.T) {
	e := turnTestEntry(t, turnTestBody())
	pubA, privA := turnTestKeys(t)
	pubB, _ := turnTestKeys(t)
	signer := Signer{Kind: SignerEpoch, ID: "node-a"}
	if err := SignEd25519(&e, signer, privA); err != nil {
		t.Fatalf("sign: %v", err)
	}
	if len(e.Signatures) != 1 {
		t.Fatalf("expected one envelope signature")
	}
	if err := VerifyEd25519(e, e.Signatures[0], pubB); err == nil {
		t.Fatalf("an envelope signature was accepted under the wrong epoch key")
	}
	if err := VerifyEd25519(e, e.Signatures[0], pubA); err != nil {
		t.Fatalf("the envelope signature did not verify under its own epoch key: %v", err)
	}
}

func TestG4TurnEntry_SameKeyBeforeConsumedIsSameRequest(t *testing.T) {
	id1, err := TurnRequestID("conv-1", "req-owner-1")
	if err != nil {
		t.Fatalf("request id: %v", err)
	}
	id2, err := TurnRequestID("conv-1", "req-owner-1")
	if err != nil {
		t.Fatalf("request id: %v", err)
	}
	if id1 != id2 {
		t.Fatalf("the same key in the same conversation gave two identities")
	}
	other, err := TurnRequestID("conv-1", "req-owner-2")
	if err != nil {
		t.Fatalf("request id: %v", err)
	}
	if other == id1 {
		t.Fatalf("a different key gave the same identity")
	}
	otherConv, err := TurnRequestID("conv-2", "req-owner-1")
	if err != nil {
		t.Fatalf("request id: %v", err)
	}
	if otherConv == id1 {
		t.Fatalf("the same key in another conversation gave the same identity")
	}
	first := turnTestEntry(t, turnTestBody())
	second := turnTestEntry(t, turnTestBody())
	b1, err := DecodeTurnRequest(first.Body)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	b2, err := DecodeTurnRequest(second.Body)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if b1.IdempotencyKey != b2.IdempotencyKey {
		t.Fatalf("two entries with the same key disagree")
	}
	idOfFirst, err := TurnRequestID(first.Conversation, b1.IdempotencyKey)
	if err != nil {
		t.Fatalf("request id: %v", err)
	}
	idOfSecond, err := TurnRequestID(second.Conversation, b2.IdempotencyKey)
	if err != nil {
		t.Fatalf("request id: %v", err)
	}
	if idOfFirst != idOfSecond || idOfFirst != id1 {
		t.Fatalf("two entries with the same key are not the same request before either is consumed")
	}
}

func TestG4TurnEntry_ConsumedMarkerNamesTheRequest(t *testing.T) {
	req := turnTestEntry(t, turnTestBody())
	reqHash, err := Hash(req)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	marker, err := TurnConsumedEntry("conv-1", "epoch-1",
		Signer{Kind: SignerNode, ID: "node-a"}, 2,
		[]string{reqHash}, "head-1", reqHash, "req-owner-1")
	if err != nil {
		t.Fatalf("consumed entry: %v", err)
	}
	if marker.Kind != KindTurnConsumed || !kinds[marker.Kind] {
		t.Fatalf("kind is not a valid turn kind")
	}
	body, err := DecodeTurnConsumed(marker.Body)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.RequestHash != reqHash || body.IdempotencyKey != "req-owner-1" {
		t.Fatalf("the marker does not name the request it ran")
	}
	if _, err := TurnConsumedEntry("conv-1", "epoch-1", Signer{Kind: SignerNode, ID: "node-a"}, 2,
		[]string{reqHash}, "head-1", "", "req-owner-1"); !errors.Is(err, ErrTurnHash) {
		t.Fatalf("a marker with no request hash was accepted")
	}
}

func TestG4TurnEntry_SealedRoundTrip(t *testing.T) {
	pub, priv := turnTestKeys(t)
	in, err := TurnRequestInner("owner-1", pub, 1, turnTestBody())
	if err != nil {
		t.Fatalf("inner: %v", err)
	}
	sig, err := SignTurnRequest(in, priv)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	var key [contentcrypto.KeySize]byte
	var nonce [contentcrypto.NonceSize]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	for i := range nonce {
		nonce[i] = byte(i + 2)
	}
	sealed, err := SealTurnRequest(1, key, nonce, in, sig, nil)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	got, err := OpenTurnRequest(key, contentcrypto.Commitment(key), nonce, sealed.Ciphertext, sealed.AAD)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if got != turnTestBody() {
		t.Fatalf("the sealed body did not round trip")
	}
}

func TestG4TurnEntry_NoTimersInFiles(t *testing.T) {
	needles := []string{"time.After", "time.Sleep", "time.NewTimer", "time.NewTicker", "time.Tick"}
	files := []string{"turnreq.go", filepath.Join("..", "turn", "facts.go")}
	for _, name := range files {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		src := string(raw)
		for _, needle := range needles {
			if strings.Contains(src, needle) {
				t.Errorf("%s uses %s", name, needle)
			}
		}
	}
}
