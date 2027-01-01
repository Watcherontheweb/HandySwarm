package entry

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// fixedKey returns a deterministic synthetic key pair for tests.
func fixedKey(tag byte) (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = tag
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return priv.Public().(ed25519.PublicKey), priv
}

func sampleEntry() Entry {
	return Entry{
		V:              1,
		Kind:           "principal.create",
		Household:      "household-1",
		Signer:         Signer{Kind: "node", ID: "node-1"},
		SignerSeq:      1,
		PrevSignerHash: "",
		Parents:        []string{"aa", "bb"},
		Body:           json.RawMessage(`{"b":2,"a":"x"}`),
		Admission: &Admission{
			Node:          "node-1",
			Parents:       []string{"cc"},
			CheckpointSeq: 7,
			Nonce:         "nonce-1",
		},
	}
}

func mustHash(t *testing.T, e Entry) string {
	t.Helper()
	h, err := Hash(e)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	return h
}

func TestG2Entry_HashIsHexSha256Length(t *testing.T) {
	h := mustHash(t, sampleEntry())
	if len(h) != 64 || strings.ToLower(h) != h {
		t.Fatalf("hash %q is not 64 lowercase hex characters", h)
	}
}

func TestG2Entry_HashIgnoresSignatures(t *testing.T) {
	e := sampleEntry()
	before := mustHash(t, e)
	_, priv := fixedKey(1)
	if err := SignEd25519(&e, e.Signer, priv); err != nil {
		t.Fatal(err)
	}
	e.Signatures = append(e.Signatures, Signature{
		Signer: Signer{Kind: "session", ID: "session-1"},
		Alg:    "es256",
		Sig:    []byte{1, 2, 3},
		Client: json.RawMessage(`{"client":"record"}`),
	})
	if after := mustHash(t, e); after != before {
		t.Fatalf("signatures changed the hash: %s vs %s", before, after)
	}
}

func TestG2Entry_HashChangesWithAdmissionNonce(t *testing.T) {
	a := sampleEntry()
	b := sampleEntry()
	b.Admission = &Admission{Node: "node-1", Parents: []string{"cc"}, CheckpointSeq: 7, Nonce: "nonce-2"}
	if mustHash(t, a) == mustHash(t, b) {
		t.Fatal("admission nonce is not covered by the hash")
	}
}

func TestG2Entry_HashCoversWholeAdmissionBlock(t *testing.T) {
	a := sampleEntry()
	variants := map[string]func(*Entry){
		"node":       func(e *Entry) { e.Admission.Node = "node-2" },
		"parents":    func(e *Entry) { e.Admission.Parents = []string{"dd"} },
		"checkpoint": func(e *Entry) { e.Admission.CheckpointSeq = 8 },
		"removed":    func(e *Entry) { e.Admission = nil },
	}
	for name, mut := range variants {
		b := sampleEntry()
		mut(&b)
		if mustHash(t, a) == mustHash(t, b) {
			t.Errorf("admission %s is not covered by the hash", name)
		}
	}
}

func TestG2Entry_HashChangesWithBodyAndKind(t *testing.T) {
	a := sampleEntry()
	b := sampleEntry()
	b.Body = json.RawMessage(`{"b":3,"a":"x"}`)
	if mustHash(t, a) == mustHash(t, b) {
		t.Fatal("body is not covered by the hash")
	}
	c := sampleEntry()
	c.Kind = "principal.remove"
	if mustHash(t, a) == mustHash(t, c) {
		t.Fatal("kind is not covered by the hash")
	}
}

func TestG2Entry_HashCoversEnvelopeFields(t *testing.T) {
	a := sampleEntry()
	variants := map[string]func(*Entry){
		"v":         func(e *Entry) { e.V = 2 },
		"household": func(e *Entry) { e.Household = "household-2" },
		"signer":    func(e *Entry) { e.Signer.ID = "node-2" },
		"seq":       func(e *Entry) { e.SignerSeq = 2 },
		"prev":      func(e *Entry) { e.PrevSignerHash = "ab" },
		"parents":   func(e *Entry) { e.Parents = []string{"aa"} },
	}
	for name, mut := range variants {
		b := sampleEntry()
		mut(&b)
		if mustHash(t, a) == mustHash(t, b) {
			t.Errorf("%s is not covered by the hash", name)
		}
	}
}

func TestG2Entry_HashCanonicalisesBody(t *testing.T) {
	a := sampleEntry()
	b := sampleEntry()
	b.Body = json.RawMessage("{ \"a\" : \"x\",\n \"b\" : 2 }")
	if mustHash(t, a) != mustHash(t, b) {
		t.Fatal("body key order or whitespace changed the hash")
	}
}

func TestG2Entry_HashStableAcrossJSONRoundTrip(t *testing.T) {
	e := sampleEntry()
	e.Parents = nil
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	var back Entry
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if mustHash(t, e) != mustHash(t, back) {
		t.Fatal("hash changed across a JSON round trip")
	}
}

func TestG2Entry_NilAndEmptyParentsHashAlike(t *testing.T) {
	a := sampleEntry()
	a.Parents = nil
	b := sampleEntry()
	b.Parents = []string{}
	if mustHash(t, a) != mustHash(t, b) {
		t.Fatal("nil and empty parents hash differently")
	}
}

func TestG2Entry_JSONUsesSnakeCase(t *testing.T) {
	e := sampleEntry()
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"\"v\"", "\"kind\"", "\"household\"", "\"signer\"", "\"signer_seq\"", "\"prev_signer_hash\"", "\"parents\"", "\"body\"", "\"admission\"", "\"checkpoint_seq\"", "\"nonce\"", "\"signatures\""} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("JSON is missing %s: %s", want, raw)
		}
	}
}

func TestG2Entry_HashRefusesInvalidBody(t *testing.T) {
	e := sampleEntry()
	e.Body = json.RawMessage(`{"n":1.5}`)
	if _, err := Hash(e); err == nil {
		t.Fatal("expected an error for a non-integer number in the body")
	}
	e.Body = json.RawMessage(`{"a":1,"a":2}`)
	if _, err := Hash(e); err == nil {
		t.Fatal("expected an error for a duplicate key in the body")
	}
}

func TestG2Entry_SignAndVerify(t *testing.T) {
	pub, priv := fixedKey(1)
	e := sampleEntry()
	if err := SignEd25519(&e, e.Signer, priv); err != nil {
		t.Fatal(err)
	}
	if len(e.Signatures) != 1 {
		t.Fatalf("want 1 signature, got %d", len(e.Signatures))
	}
	if e.Signatures[0].Signer != e.Signer || e.Signatures[0].Alg != AlgEd25519 {
		t.Fatalf("unexpected signature record: %+v", e.Signatures[0])
	}
	if err := VerifyEd25519(e, e.Signatures[0], pub); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestG2Entry_SignatureIsOverRawHashBytes(t *testing.T) {
	pub, priv := fixedKey(1)
	e := sampleEntry()
	if err := SignEd25519(&e, e.Signer, priv); err != nil {
		t.Fatal(err)
	}
	h := mustHash(t, e)
	raw := make([]byte, 32)
	for i := range raw {
		hi, lo := h[2*i], h[2*i+1]
		raw[i] = unhex(hi)<<4 | unhex(lo)
	}
	if !ed25519.Verify(pub, raw, e.Signatures[0].Sig) {
		t.Fatal("signature is not over the raw hash bytes")
	}
	if ed25519.Verify(pub, []byte(h), e.Signatures[0].Sig) {
		t.Fatal("signature is over the hex text, not the raw bytes")
	}
}

func unhex(c byte) byte {
	if c >= 'a' {
		return c - 'a' + 10
	}
	return c - '0'
}

func TestG2Entry_TamperAfterSigningFailsVerify(t *testing.T) {
	pub, priv := fixedKey(1)
	mutations := map[string]func(*Entry){
		"body":      func(e *Entry) { e.Body = json.RawMessage(`{"a":"y","b":2}`) },
		"kind":      func(e *Entry) { e.Kind = "other" },
		"nonce":     func(e *Entry) { e.Admission.Nonce = "nonce-x" },
		"seq":       func(e *Entry) { e.SignerSeq = 9 },
		"household": func(e *Entry) { e.Household = "household-x" },
	}
	for name, mut := range mutations {
		e := sampleEntry()
		if err := SignEd25519(&e, e.Signer, priv); err != nil {
			t.Fatal(err)
		}
		sig := e.Signatures[0]
		mut(&e)
		if err := VerifyEd25519(e, sig, pub); err == nil {
			t.Errorf("tamper of %s still verifies", name)
		}
	}
}

func TestG2Entry_TamperedSignatureBytesFail(t *testing.T) {
	pub, priv := fixedKey(1)
	e := sampleEntry()
	if err := SignEd25519(&e, e.Signer, priv); err != nil {
		t.Fatal(err)
	}
	sig := e.Signatures[0]
	sig.Sig = append([]byte(nil), sig.Sig...)
	sig.Sig[0] ^= 0xff
	if err := VerifyEd25519(e, sig, pub); err == nil {
		t.Fatal("flipped signature bit still verifies")
	}
}

func TestG2Entry_WrongKeyFailsVerify(t *testing.T) {
	_, priv := fixedKey(1)
	otherPub, _ := fixedKey(2)
	e := sampleEntry()
	if err := SignEd25519(&e, e.Signer, priv); err != nil {
		t.Fatal(err)
	}
	if err := VerifyEd25519(e, e.Signatures[0], otherPub); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("want ErrBadSignature, got %v", err)
	}
}

func TestG2Entry_VerifyRefusesWrongAlgAndBadKey(t *testing.T) {
	pub, priv := fixedKey(1)
	e := sampleEntry()
	if err := SignEd25519(&e, e.Signer, priv); err != nil {
		t.Fatal(err)
	}
	wrong := e.Signatures[0]
	wrong.Alg = "es256"
	if err := VerifyEd25519(e, wrong, pub); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("wrong alg: want ErrBadSignature, got %v", err)
	}
	if err := VerifyEd25519(e, e.Signatures[0], ed25519.PublicKey([]byte{1, 2, 3})); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("short key: want ErrBadSignature, got %v", err)
	}
}

func TestG2Entry_SignRefusesBadKeyAndNil(t *testing.T) {
	e := sampleEntry()
	if err := SignEd25519(&e, e.Signer, ed25519.PrivateKey([]byte{1})); err == nil {
		t.Fatal("expected an error for a short private key")
	}
	if err := SignEd25519(nil, e.Signer, nil); err == nil {
		t.Fatal("expected an error for a nil entry")
	}
	if len(e.Signatures) != 0 {
		t.Fatal("a failed sign left a signature behind")
	}
}

func TestG2Entry_TwoSignaturesBothVerify(t *testing.T) {
	pubA, privA := fixedKey(1)
	pubB, privB := fixedKey(2)
	e := sampleEntry()
	if err := SignEd25519(&e, Signer{Kind: "node", ID: "node-1"}, privA); err != nil {
		t.Fatal(err)
	}
	if err := SignEd25519(&e, Signer{Kind: "sheet", ID: "sheet-1"}, privB); err != nil {
		t.Fatal(err)
	}
	if err := VerifyEd25519(e, e.Signatures[0], pubA); err != nil {
		t.Fatalf("first: %v", err)
	}
	if err := VerifyEd25519(e, e.Signatures[1], pubB); err != nil {
		t.Fatalf("second: %v", err)
	}
	if err := VerifyEd25519(e, e.Signatures[1], pubA); err == nil {
		t.Fatal("second signature verified under the first key")
	}
}

type fakeVerifier struct {
	gotHash string
	err     error
}

func (f *fakeVerifier) VerifyEntrySignature(e Entry, hash string, s Signature) error {
	f.gotHash = hash
	return f.err
}

func TestG2Entry_AssertionVerifierIsInjectable(t *testing.T) {
	var v AssertionVerifier = &fakeVerifier{}
	e := sampleEntry()
	h := mustHash(t, e)
	if err := v.VerifyEntrySignature(e, h, Signature{Signer: Signer{Kind: "credential", ID: "credential-1"}}); err != nil {
		t.Fatal(err)
	}
	if v.(*fakeVerifier).gotHash != h {
		t.Fatal("hash not passed through")
	}
}
