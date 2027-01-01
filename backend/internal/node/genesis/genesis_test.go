package genesis

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

var errFakeBad = errors.New("fake passkey assertion rejected")

// fakeVerifier stands in for the WebAuthn check: a passkey "signature" is valid when it equals fakeSig for the
// signer's credential id and the hash it is shown. It records every hash it was asked about.
type fakeVerifier struct{ hashes []string }

func fakeSig(credID, hash string) []byte {
	sum := sha256.Sum256([]byte("fake-assertion|" + credID + "|" + hash))
	return sum[:]
}

func (f *fakeVerifier) VerifyEntrySignature(e entry.Entry, hash string, s entry.Signature) error {
	f.hashes = append(f.hashes, hash)
	if s.Signer.Kind != entry.SignerCredential || !bytes.Equal(s.Sig, fakeSig(s.Signer.ID, hash)) {
		return errFakeBad
	}
	return nil
}

func seedKey(tag byte) (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := bytes.Repeat([]byte{tag}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	return priv.Public().(ed25519.PublicKey), priv
}

var (
	sheetPub, sheetPriv = seedKey(0x53)
	nodePub, _          = seedKey(0x4e)
)

func nodeID() string { return hex.EncodeToString(nodePub) }

func fixtureBody() Body {
	return Body{
		Household:       "00112233445566778899aabbccddeeff",
		Owner:           Principal{ID: "owner-1"},
		OwnerCredential: Credential{ID: "cred-owner-1", PubCOSE: bytes.Repeat([]byte{0x01}, 77), Alg: -7},
		FirstNode:       NodeRef{Key: nodeID(), Tier: "trusted"},
		Quorum:          []string{nodeID()},
		Policy:          DefaultPolicy(),
		Mode:            "solo",
		Sheet:           SheetRef{Generation: 1, SignPub: sheetPub, AgeRecipient: bytes.Repeat([]byte{0x07}, 32)},
	}
}

// bareEntry is Build without Validate, so Verify's own refusals can be tested on signed entries.
func bareEntry(t *testing.T, b Body) entry.Entry {
	t.Helper()
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return entry.Entry{V: 1, Kind: "genesis", Household: b.Household, Signer: OwnerSigner(b), SignerSeq: 1, Parents: []string{}, Body: raw}
}

func passkeySign(t *testing.T, e *entry.Entry, credID string) {
	t.Helper()
	h, err := entry.Hash(*e)
	if err != nil {
		t.Fatal(err)
	}
	e.Signatures = append(e.Signatures, entry.Signature{Signer: entry.Signer{Kind: entry.SignerCredential, ID: credID}, Alg: "es256", Sig: fakeSig(credID, h)})
}

func sheetSign(t *testing.T, e *entry.Entry, b Body) {
	t.Helper()
	if err := entry.SignEd25519(e, SheetSigner(b), sheetPriv); err != nil {
		t.Fatal(err)
	}
}

// bothSign adds the passkey signature and the sheet signature.
func bothSign(t *testing.T, e *entry.Entry, b Body) {
	t.Helper()
	passkeySign(t, e, b.OwnerCredential.ID)
	sheetSign(t, e, b)
}

func signedGenesis(t *testing.T) (entry.Entry, Body) {
	t.Helper()
	b := fixtureBody()
	e, err := Build(b)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	bothSign(t, &e, b)
	return e, b
}

func TestG2Genesis_BuildAndVerify(t *testing.T) {
	e, _ := signedGenesis(t)
	v := &fakeVerifier{}
	if err := Verify(e, v); err != nil {
		t.Fatalf("Verify of a correctly signed genesis: %v", err)
	}
	h, _ := entry.Hash(e)
	if len(v.hashes) != 1 || v.hashes[0] != h {
		t.Errorf("the verifier was shown %v, want the entry hash %s once", v.hashes, h)
	}
}

func TestG2Genesis_BuildShape(t *testing.T) {
	b := fixtureBody()
	e, err := Build(b)
	if err != nil {
		t.Fatal(err)
	}
	if e.Kind != "genesis" || e.V != 1 || e.Household != b.Household {
		t.Errorf("kind/v/household = %q/%d/%q", e.Kind, e.V, e.Household)
	}
	if e.Signer != (entry.Signer{Kind: "credential", ID: "cred-owner-1"}) {
		t.Errorf("signer = %+v, want the owner credential", e.Signer)
	}
	if e.SignerSeq != 1 || e.PrevSignerHash != "" || len(e.Parents) != 0 || e.Admission != nil || len(e.Signatures) != 0 {
		t.Errorf("seq/prev/parents/admission/signatures = %d/%q/%v/%v/%d", e.SignerSeq, e.PrevSignerHash, e.Parents, e.Admission, len(e.Signatures))
	}
	var back Body
	dec := json.NewDecoder(bytes.NewReader(e.Body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&back); err != nil || !reflect.DeepEqual(back, b) {
		t.Errorf("body does not round-trip: %v", err)
	}
	if got, want := SheetSigner(b), (entry.Signer{Kind: "sheet", ID: hex.EncodeToString(sheetPub)}); got != want {
		t.Errorf("sheet signer = %+v, want %+v", got, want)
	}
}

func TestG2Genesis_PasskeyOnlyIsRefused(t *testing.T) {
	b := fixtureBody()
	e, _ := Build(b)
	passkeySign(t, &e, b.OwnerCredential.ID)
	if err := Verify(e, &fakeVerifier{}); !errors.Is(err, ErrMissingSignature) {
		t.Fatalf("passkey alone = %v, want ErrMissingSignature", err)
	}
}

func TestG2Genesis_SheetOnlyIsRefused(t *testing.T) {
	b := fixtureBody()
	e, _ := Build(b)
	sheetSign(t, &e, b)
	if err := Verify(e, &fakeVerifier{}); !errors.Is(err, ErrMissingSignature) {
		t.Fatalf("sheet alone = %v, want ErrMissingSignature", err)
	}
}

func TestG2Genesis_NoSignaturesIsRefused(t *testing.T) {
	e, _ := Build(fixtureBody())
	if err := Verify(e, &fakeVerifier{}); !errors.Is(err, ErrMissingSignature) {
		t.Fatalf("unsigned = %v, want ErrMissingSignature", err)
	}
}

func TestG2Genesis_BadSheetSignatureIsRefused(t *testing.T) {
	b := fixtureBody()
	e, _ := Build(b)
	passkeySign(t, &e, b.OwnerCredential.ID)
	_, other := seedKey(0x99)
	if err := entry.SignEd25519(&e, SheetSigner(b), other); err != nil {
		t.Fatal(err)
	}
	if err := Verify(e, &fakeVerifier{}); !errors.Is(err, entry.ErrBadSignature) {
		t.Fatalf("sheet signature by another key = %v, want entry.ErrBadSignature", err)
	}
}

func TestG2Genesis_BadPasskeySignatureIsRefused(t *testing.T) {
	b := fixtureBody()
	e, _ := Build(b)
	e.Signatures = append(e.Signatures, entry.Signature{Signer: OwnerSigner(b), Alg: "es256", Sig: fakeSig(b.OwnerCredential.ID, "00")})
	sheetSign(t, &e, b)
	if err := Verify(e, &fakeVerifier{}); !errors.Is(err, errFakeBad) {
		t.Fatalf("passkey signature over another hash = %v, want the verifier's error", err)
	}
}

func TestG2Genesis_ModifiedBodyAfterSigningIsRefused(t *testing.T) {
	e, b := signedGenesis(t)
	b.Policy.AdmissionWindowK = 17 // still valid, but not what was signed
	raw, _ := json.Marshal(b)
	e.Body = raw
	if err := Verify(e, &fakeVerifier{}); err == nil {
		t.Fatal("a body changed after signing was accepted")
	}
	e2, _ := signedGenesis(t)
	e2.Household = "ffeeddccbbaa99887766554433221100"
	if err := Verify(e2, &fakeVerifier{}); err == nil {
		t.Fatal("an envelope household changed after signing was accepted")
	}
}

func TestG2Genesis_ModeOtherThanSoloIsRefused(t *testing.T) {
	for _, mode := range []string{"multi", "", "Solo", "household"} {
		b := fixtureBody()
		b.Mode = mode
		if _, err := Build(b); !errors.Is(err, ErrNotInGate2) {
			t.Errorf("Build with mode %q = %v, want ErrNotInGate2", mode, err)
		}
		e := bareEntry(t, b)
		bothSign(t, &e, b)
		if err := Verify(e, &fakeVerifier{}); !errors.Is(err, ErrNotInGate2) {
			t.Errorf("Verify of a signed genesis with mode %q = %v, want ErrNotInGate2", mode, err)
		}
	}
}

func TestG2Genesis_QuorumMustBeExactlyTheFirstNode(t *testing.T) {
	_, otherPriv := seedKey(0x22)
	other := hex.EncodeToString(otherPriv.Public().(ed25519.PublicKey))
	cases := map[string][]string{
		"two nodes":           {nodeID(), other},
		"two nodes reordered": {other, nodeID()},
		"empty":               {},
		"nil":                 nil,
		"another node":        {other},
		"the node twice":      {nodeID(), nodeID()},
	}
	for name, q := range cases {
		b := fixtureBody()
		b.Quorum = q
		if _, err := Build(b); !errors.Is(err, ErrInvalid) {
			t.Errorf("Build, quorum %s = %v, want ErrInvalid", name, err)
		}
		e := bareEntry(t, b)
		bothSign(t, &e, b)
		if err := Verify(e, &fakeVerifier{}); !errors.Is(err, ErrInvalid) {
			t.Errorf("Verify, signed genesis with quorum %s = %v, want ErrInvalid", name, err)
		}
	}
}

func TestG2Genesis_FirstNodeRules(t *testing.T) {
	cases := map[string]NodeRef{
		"tier untrusted":  {Key: nodeID(), Tier: "untrusted"},
		"tier empty":      {Key: nodeID(), Tier: ""},
		"tier upper case": {Key: nodeID(), Tier: "Trusted"},
		"key too short":   {Key: nodeID()[:62], Tier: "trusted"},
		"key too long":    {Key: nodeID() + "00", Tier: "trusted"},
		"key upper case":  {Key: strings.ToUpper(nodeID()), Tier: "trusted"},
		"key not hex":     {Key: strings.Repeat("zz", 32), Tier: "trusted"},
		"key empty":       {Key: "", Tier: "trusted"},
	}
	for name, n := range cases {
		b := fixtureBody()
		b.FirstNode = n
		b.Quorum = []string{n.Key}
		if _, err := Build(b); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Build = %v, want ErrInvalid", name, err)
		}
	}
}

func TestG2Genesis_PolicyDefaultsAreExact(t *testing.T) {
	want := Policy{
		AdmissionWindowK:     16,
		PendingCap:           20,
		OnboardingCodeTTLMs:  86400000,
		SessionPersonalMaxMs: 28800000,
		SessionSharedIdleMs:  1800000,
		SigningRequestTTLMs:  600000,
	}
	if got := DefaultPolicy(); got != want {
		t.Errorf("DefaultPolicy() = %+v, want %+v", got, want)
	}
	if got := fixtureBody().Policy; got != want {
		t.Errorf("fixture policy = %+v", got)
	}
	if err := Validate(fixtureBody()); err != nil {
		t.Errorf("the defaults do not validate: %v", err)
	}
}

func TestG2Genesis_PolicyOutOfRangeIsRefused(t *testing.T) {
	type mut struct {
		name       string
		f          func(*Policy)
		unhashable bool // a number the canonical form cannot carry: no entry can even be signed
	}
	bad := []mut{
		{"K 0", func(p *Policy) { p.AdmissionWindowK = 0 }, false},
		{"K negative", func(p *Policy) { p.AdmissionWindowK = -1 }, false},
		{"K 1025", func(p *Policy) { p.AdmissionWindowK = 1025 }, false},
		{"cap 0", func(p *Policy) { p.PendingCap = 0 }, false},
		{"cap negative", func(p *Policy) { p.PendingCap = -5 }, false},
		{"cap 1001", func(p *Policy) { p.PendingCap = 1001 }, false},
	}
	for _, f := range []struct {
		name string
		set  func(*Policy, int64)
	}{
		{"onboarding", func(p *Policy, v int64) { p.OnboardingCodeTTLMs = v }},
		{"personal max", func(p *Policy, v int64) { p.SessionPersonalMaxMs = v }},
		{"shared idle", func(p *Policy, v int64) { p.SessionSharedIdleMs = v }},
		{"signing request", func(p *Policy, v int64) { p.SigningRequestTTLMs = v }},
	} {
		for _, v := range []int64{1, 59999, -1, -60000, 1 << 53} {
			f, v := f, v
			bad = append(bad, mut{fmt.Sprintf("%s %d", f.name, v), func(p *Policy) { f.set(p, v) }, v >= 1<<53})
		}
	}
	for _, m := range bad {
		b := fixtureBody()
		m.f(&b.Policy)
		if err := Validate(b); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Validate = %v, want ErrInvalid", m.name, err)
		}
		if _, err := Build(b); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Build = %v, want ErrInvalid", m.name, err)
		}
		if m.unhashable {
			continue
		}
		e := bareEntry(t, b)
		bothSign(t, &e, b)
		if err := Verify(e, &fakeVerifier{}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Verify of a signed genesis = %v, want ErrInvalid", m.name, err)
		}
	}
}

func TestG2Genesis_PolicyEdgesAndZeroMeansNoLimitAreAccepted(t *testing.T) {
	b := fixtureBody()
	b.Policy = Policy{AdmissionWindowK: 1, PendingCap: 1, OnboardingCodeTTLMs: 60000, SessionPersonalMaxMs: 60000, SessionSharedIdleMs: 60000, SigningRequestTTLMs: 60000}
	if err := Validate(b); err != nil {
		t.Errorf("lowest values: %v", err)
	}
	b.Policy = Policy{AdmissionWindowK: 1024, PendingCap: 1000, OnboardingCodeTTLMs: 1<<53 - 1, SessionPersonalMaxMs: 1<<53 - 1, SessionSharedIdleMs: 1<<53 - 1, SigningRequestTTLMs: 1<<53 - 1}
	if err := Validate(b); err != nil {
		t.Errorf("highest values: %v", err)
	}
	b.Policy = Policy{AdmissionWindowK: 16, PendingCap: 20}
	if err := Validate(b); err != nil {
		t.Errorf("every time limit 0 (no limit): %v", err)
	}
	e, err := Build(b)
	if err != nil {
		t.Fatal(err)
	}
	bothSign(t, &e, b)
	if err := Verify(e, &fakeVerifier{}); err != nil {
		t.Errorf("Verify with no time limits: %v", err)
	}
}

func TestG2Genesis_HouseholdIDFormat(t *testing.T) {
	src := bytes.NewReader([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 99, 99})
	if got := NewHousehold(src); got != "000102030405060708090a0b0c0d0e0f" {
		t.Errorf("NewHousehold = %q", got)
	}
	if src.Len() != 2 {
		t.Errorf("NewHousehold read %d bytes, want exactly 16", 18-src.Len())
	}
	if got := NewHousehold(bytes.NewReader([]byte{1, 2, 3})); got != "" {
		t.Errorf("a short random source gave %q, want the empty string (never a partial id)", got)
	}
	for _, bad := range []string{"", strings.Repeat("a", 31), strings.Repeat("a", 33), strings.Repeat("A", 32), strings.Repeat("g", 32), "0011223344556677 8899aabbccddeeff"} {
		b := fixtureBody()
		b.Household = bad
		if err := Validate(b); !errors.Is(err, ErrInvalid) {
			t.Errorf("household %q: Validate = %v, want ErrInvalid", bad, err)
		}
	}
}

func TestG2Genesis_SheetRules(t *testing.T) {
	cases := map[string]func(*SheetRef){
		"generation 0":        func(s *SheetRef) { s.Generation = 0 },
		"generation 2":        func(s *SheetRef) { s.Generation = 2 },
		"no sign key":         func(s *SheetRef) { s.SignPub = nil },
		"short sign key":      func(s *SheetRef) { s.SignPub = s.SignPub[:31] },
		"long sign key":       func(s *SheetRef) { s.SignPub = append(append([]byte{}, s.SignPub...), 0) },
		"no age recipient":    func(s *SheetRef) { s.AgeRecipient = nil },
		"empty age recipient": func(s *SheetRef) { s.AgeRecipient = []byte{} },
	}
	for name, f := range cases {
		b := fixtureBody()
		f(&b.Sheet)
		if _, err := Build(b); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Build = %v, want ErrInvalid", name, err)
		}
	}
}

func TestG2Genesis_OwnerAndCredentialRules(t *testing.T) {
	cases := map[string]func(*Body){
		"no owner id":        func(b *Body) { b.Owner.ID = "" },
		"no credential id":   func(b *Body) { b.OwnerCredential.ID = "" },
		"no public key":      func(b *Body) { b.OwnerCredential.PubCOSE = nil },
		"unknown algorithm":  func(b *Body) { b.OwnerCredential.Alg = 0 },
		"algorithm -1":       func(b *Body) { b.OwnerCredential.Alg = -1 },
		"credential pending": func(b *Body) { b.OwnerCredential.Pending = true },
	}
	for name, f := range cases {
		b := fixtureBody()
		f(&b)
		if _, err := Build(b); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Build = %v, want ErrInvalid", name, err)
		}
	}
	for _, alg := range []int{-7, -8, -257} {
		b := fixtureBody()
		b.OwnerCredential.Alg = alg
		if err := Validate(b); err != nil {
			t.Errorf("algorithm %d: %v", alg, err)
		}
	}
}

func TestG2Genesis_PendingCredentialIsRefusedInASignedGenesis(t *testing.T) {
	b := fixtureBody()
	b.OwnerCredential.Pending = true
	e := bareEntry(t, b)
	bothSign(t, &e, b)
	if err := Verify(e, &fakeVerifier{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a genesis whose credential is pending = %v, want ErrInvalid", err)
	}
	built, _ := Build(fixtureBody())
	var back Body
	_ = json.Unmarshal(built.Body, &back)
	if back.OwnerCredential.Pending {
		t.Error("Build recorded the genesis credential as pending")
	}
	if !strings.Contains(string(built.Body), "\"pending\":false") {
		t.Errorf("the pending flag is not recorded explicitly in the body: %s", built.Body)
	}
}

func TestG2Genesis_TheCredentialInTheBodyMustBeThePasskeySigner(t *testing.T) {
	e, _ := signedGenesis(t)
	e.Signer.ID = "cred-someone-else"
	if err := Verify(e, &fakeVerifier{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("envelope signer is another credential = %v, want ErrInvalid", err)
	}
	e, _ = signedGenesis(t)
	e.Signer.Kind = entry.SignerNode
	if err := Verify(e, &fakeVerifier{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("envelope signer is not a credential = %v, want ErrInvalid", err)
	}
	// the passkey signature is by another credential than the body names
	b := fixtureBody()
	e2, _ := Build(b)
	passkeySign(t, &e2, "cred-someone-else")
	sheetSign(t, &e2, b)
	if err := Verify(e2, &fakeVerifier{}); !errors.Is(err, ErrMissingSignature) {
		t.Errorf("passkey signature by a different credential = %v, want ErrMissingSignature", err)
	}
}

func TestG2Genesis_EnvelopeRules(t *testing.T) {
	mods := map[string]func(*entry.Entry){
		"wrong kind":        func(e *entry.Entry) { e.Kind = "principal.create" },
		"version 2":         func(e *entry.Entry) { e.V = 2 },
		"signer seq 2":      func(e *entry.Entry) { e.SignerSeq = 2 },
		"signer seq 0":      func(e *entry.Entry) { e.SignerSeq = 0 },
		"previous hash set": func(e *entry.Entry) { e.PrevSignerHash = strings.Repeat("a", 64) },
		"has a parent":      func(e *entry.Entry) { e.Parents = []string{strings.Repeat("a", 64)} },
		"has admission":     func(e *entry.Entry) { e.Admission = &entry.Admission{Node: nodeID(), Parents: []string{}, Nonce: "n"} },
	}
	for name, f := range mods {
		b := fixtureBody()
		e, _ := Build(b)
		f(&e)
		bothSign(t, &e, b) // signed after the change, so only the envelope rule can refuse it
		if err := Verify(e, &fakeVerifier{}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Verify = %v, want ErrInvalid", name, err)
		}
	}
	e, b := signedGenesis(t)
	e.Household = "ffeeddccbbaa99887766554433221100" // envelope and body disagree
	e.Signatures = nil
	bothSign(t, &e, b)
	if err := Verify(e, &fakeVerifier{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("envelope household differs from the body = %v, want ErrInvalid", err)
	}
}

func TestG2Genesis_ExtraOrRepeatedSignaturesAreRefused(t *testing.T) {
	b := fixtureBody()
	e, _ := signedGenesis(t)
	_, nodePriv := seedKey(0x4e)
	if err := entry.SignEd25519(&e, entry.Signer{Kind: entry.SignerNode, ID: nodeID()}, nodePriv); err != nil {
		t.Fatal(err)
	}
	if err := Verify(e, &fakeVerifier{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("a third signature = %v, want ErrInvalid", err)
	}
	e2, _ := Build(b)
	passkeySign(t, &e2, b.OwnerCredential.ID)
	passkeySign(t, &e2, b.OwnerCredential.ID)
	sheetSign(t, &e2, b)
	if err := Verify(e2, &fakeVerifier{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("a repeated passkey signature = %v, want ErrInvalid", err)
	}
}

func TestG2Genesis_BodyMustBeExactlyTheTypedShape(t *testing.T) {
	b := fixtureBody()
	good, _ := json.Marshal(b)
	var m map[string]any
	_ = json.Unmarshal(good, &m)
	variants := map[string]func(map[string]any){
		"unknown top-level field": func(m map[string]any) { m["extra"] = 1 },
		"unknown policy field":    func(m map[string]any) { m["policy"].(map[string]any)["extra"] = 1 },
		"missing policy field":    func(m map[string]any) { delete(m["policy"].(map[string]any), "pending_cap") },
		"missing time limit":      func(m map[string]any) { delete(m["policy"].(map[string]any), "session_shared_idle_ms") },
		"missing mode":            func(m map[string]any) { delete(m, "mode") },
		"missing pending flag":    func(m map[string]any) { delete(m["owner_credential"].(map[string]any), "pending") },
	}
	for name, f := range variants {
		var mm map[string]any
		_ = json.Unmarshal(good, &mm)
		f(mm)
		raw, _ := json.Marshal(mm)
		e := bareEntry(t, b)
		e.Body = raw
		bothSign(t, &e, b)
		if err := Verify(e, &fakeVerifier{}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Verify = %v, want ErrInvalid", name, err)
		}
	}
	for name, raw := range map[string]string{"not JSON": "{", "null": "null", "array": "[]", "trailing data": string(good) + " {}"} {
		e := bareEntry(t, b)
		e.Body = json.RawMessage(raw)
		if err := Verify(e, &fakeVerifier{}); err == nil {
			t.Errorf("%s: a body that is not the typed object was accepted", name)
		}
	}
}

func TestG2Genesis_VerifyDoesNotChangeTheEntryAndAnEmptyVerifierIsRefused(t *testing.T) {
	e, _ := signedGenesis(t)
	before, _ := json.Marshal(e)
	if err := Verify(e, &fakeVerifier{}); err != nil {
		t.Fatal(err)
	}
	after, _ := json.Marshal(e)
	if !bytes.Equal(before, after) {
		t.Error("Verify changed the entry")
	}
	if err := Verify(e, nil); err == nil {
		t.Error("Verify with no AssertionVerifier succeeded")
	}
}

// goldenGenesisHash pins the hash of the fixture genesis so a change to the body layout, the field names or the
// hashing is a deliberate act. It was computed independently of this package (a short script that rebuilds the canonical bytes and hashes them with SHA-256 gave the same value).
const goldenGenesisHash = "d36352d08f72d9cec2140b6d61a1259f375295b362872b66d471726e6d8878b0"

func TestG2Genesis_HashIsStableForFixedInput(t *testing.T) {
	e, _ := Build(fixtureBody())
	h1, err := entry.Hash(e)
	if err != nil {
		t.Fatal(err)
	}
	e2, _ := Build(fixtureBody())
	h2, _ := entry.Hash(e2)
	if h1 != h2 {
		t.Fatalf("two builds of the same body hash differently: %s %s", h1, h2)
	}
	// the hash does not depend on the order or spacing of the body's keys
	var m map[string]any
	_ = json.Unmarshal(e.Body, &m)
	spaced, _ := json.MarshalIndent(m, "", "   ")
	e3 := e
	e3.Body = spaced
	if h3, _ := entry.Hash(e3); h3 != h1 {
		t.Errorf("the hash depends on body key order or spacing: %s vs %s", h3, h1)
	}
	if h1 != goldenGenesisHash {
		t.Errorf("genesis hash = %s, want %s", h1, goldenGenesisHash)
	}
	// and it covers the credential, the sheet key and the policy
	for name, f := range map[string]func(*Body){
		"policy":     func(b *Body) { b.Policy.PendingCap = 21 },
		"credential": func(b *Body) { b.OwnerCredential.ID = "cred-owner-2" },
		"sheet":      func(b *Body) { b.Sheet.AgeRecipient = bytes.Repeat([]byte{0x08}, 32) },
		"household":  func(b *Body) { b.Household = "ffeeddccbbaa99887766554433221100" },
	} {
		b := fixtureBody()
		f(&b)
		eb, err := Build(b)
		if err != nil {
			t.Fatal(err)
		}
		if h, _ := entry.Hash(eb); h == h1 {
			t.Errorf("changing the %s does not change the genesis hash", name)
		}
	}
}

// Owner ruling item 7: every time value of the policy is a limit that removes power; none may be used to unlock,
// approve or grant. The type documents it, and no field may be named like a time unlock.
func TestG2Genesis_NoPolicyFieldIsATimeUnlock(t *testing.T) {
	forbidden := strings.ToLower("Not" + "Before")
	want := map[string]bool{"AdmissionWindowK": true, "PendingCap": true, "OnboardingCodeTTLMs": true, "SessionPersonalMaxMs": true, "SessionSharedIdleMs": true, "SigningRequestTTLMs": true}
	typ := reflect.TypeOf(Policy{})
	if typ.NumField() != len(want) {
		t.Errorf("Policy has %d fields, want %d", typ.NumField(), len(want))
	}
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if !want[f.Name] {
			t.Errorf("unexpected Policy field %s", f.Name)
		}
		if strings.Contains(strings.ToLower(f.Name), forbidden) || strings.Contains(strings.ToLower(f.Tag.Get("json")), forbidden) {
			t.Errorf("Policy field %s reads as a time unlock", f.Name)
		}
		if strings.Contains(strings.ToLower(f.Name), "unlock") || strings.Contains(strings.ToLower(f.Name), "grant") {
			t.Errorf("Policy field %s reads as a time unlock or grant", f.Name)
		}
	}
	for _, tf := range []string{"OnboardingCodeTTLMs", "SessionPersonalMaxMs", "SessionSharedIdleMs", "SigningRequestTTLMs"} {
		f, _ := typ.FieldByName(tf)
		if f.Type.Kind() != reflect.Int64 {
			t.Errorf("%s is %s, want int64 milliseconds", tf, f.Type)
		}
	}
}
