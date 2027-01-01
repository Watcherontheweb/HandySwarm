package wauthn

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"testing"
)

var allTypes = []ChallengeType{Register, EntrySign, SessionCert, SheetRecoverRegister}

func registerOK(t *testing.T, s *synthAuth, chal []byte) Credential {
	t.Helper()
	cred, err := VerifyRegistration(synthConfig(), s.reg(t, chal).input())
	if err != nil {
		t.Fatalf("VerifyRegistration: %v", err)
	}
	return cred
}

// ------------------------------------------------------------------ challenges

func TestG2WAuthnCeremony_ChallengeIsPrefixedHash(t *testing.T) {
	payload := []byte("payload-1")
	for _, ct := range allTypes {
		want := sha256.Sum256(append(append([]byte("skein-chal-v1:"+string(ct)), 0), payload...))
		if got := Challenge(ct, payload); !bytes.Equal(got, want[:]) {
			t.Errorf("Challenge(%q) = %x, want %x", ct, got, want)
		}
	}
	// the type names are distinct, non-empty and plain words
	seen := map[ChallengeType]bool{}
	for _, ct := range allTypes {
		if ct == "" || seen[ct] || strings.ContainsAny(string(ct), ":\x00 ") {
			t.Errorf("bad challenge type name %q", ct)
		}
		seen[ct] = true
	}
	if len(seen) != 4 {
		t.Errorf("%d challenge types, want 4", len(seen))
	}
}

func TestG2WAuthnCeremony_ChallengesNeverCollideAcrossTypesOrPayloads(t *testing.T) {
	seen := map[string]string{}
	for _, ct := range allTypes {
		for _, p := range [][]byte{nil, {}, []byte("a"), []byte("b"), {0}, []byte("a\x00b")} {
			k := string(Challenge(ct, p))
			id := string(ct) + "/" + string(p)
			if prev, dup := seen[k]; dup && !(len(p) == 0 && strings.HasPrefix(prev, string(ct)+"/")) {
				t.Errorf("challenge collision between %q and %q", prev, id)
			}
			seen[k] = id
		}
	}
}

// ------------------------------------------------------------------ full ceremonies, one per matrix row

func TestG2WAuthnCeremony_FullRegistrationAndAssertionForEveryMatrixRow(t *testing.T) {
	rows := AuthenticatorMatrix()
	if len(rows) == 0 {
		t.Fatal("the authenticator matrix is empty")
	}
	for _, row := range rows {
		t.Run(row.Name, func(t *testing.T) {
			if row.Attestation != "none" {
				t.Fatalf("matrix row %q attestation = %q, want none", row.Name, row.Attestation)
			}
			s := newSynth(t, row.Alg, row.BackupEligible, row.BackedUp)
			regChal := Challenge(Register, []byte("enrol-1"))
			cred := registerOK(t, s, regChal)
			if !bytes.Equal(cred.ID, s.credID) {
				t.Errorf("credential id = %x, want %x", cred.ID, s.credID)
			}
			if cred.Key.Alg != row.Alg {
				t.Errorf("key alg = %d, want %d", cred.Key.Alg, row.Alg)
			}
			if string(cred.AAGUID[:]) != "synthetic-aaguid" {
				t.Errorf("aaguid = %q", cred.AAGUID[:])
			}
			if cred.BackupEligible != row.BackupEligible || cred.BackedUp != row.BackedUp {
				t.Errorf("BE/BS = %v/%v, want %v/%v", cred.BackupEligible, cred.BackedUp, row.BackupEligible, row.BackedUp)
			}
			if cred.SignCount != 0 {
				t.Errorf("registration sign count = %d, want 0", cred.SignCount)
			}
			asChal := Challenge(EntrySign, []byte("entry-hash-1"))
			a := s.asrt(t, asChal)
			a.Count = 7
			n, err := VerifyAssertion(synthConfig(), a.input(), cred)
			if err != nil {
				t.Fatalf("VerifyAssertion: %v", err)
			}
			if n != 7 {
				t.Errorf("sign count = %d, want 7", n)
			}
		})
	}
}

func TestG2WAuthnCeremony_MatrixCoversTheThreeAlgorithmsAndPlatformFlags(t *testing.T) {
	algs := map[int]bool{}
	var be, bs, neither bool
	names := map[string]bool{}
	for _, r := range AuthenticatorMatrix() {
		algs[r.Alg] = true
		be = be || r.BackupEligible
		bs = bs || r.BackedUp
		neither = neither || (!r.BackupEligible && !r.BackedUp)
		if r.Name == "" || names[r.Name] {
			t.Errorf("matrix row name %q is empty or repeated", r.Name)
		}
		names[r.Name] = true
	}
	for _, a := range []int{AlgES256, AlgRS256, AlgEdDSA} {
		if !algs[a] {
			t.Errorf("no matrix row for algorithm %d", a)
		}
	}
	if !be || !bs || !neither {
		t.Errorf("matrix lacks platform flag coverage: BE=%v BS=%v neither=%v", be, bs, neither)
	}
}

// ------------------------------------------------------------------ typed challenges never cross

func TestG2WAuthnCeremony_AssertionForTypeAFailsAgainstTypeBForEveryPair(t *testing.T) {
	s := newSynth(t, AlgES256, false, false)
	cred := registerOK(t, s, Challenge(Register, []byte("enrol")))
	payload := []byte("same-payload")
	for _, a := range allTypes {
		for _, b := range allTypes {
			in := s.asrt(t, Challenge(a, payload)).input()
			in.ExpectedChallenge = Challenge(b, payload)
			_, err := VerifyAssertion(synthConfig(), in, cred)
			if a == b && err != nil {
				t.Errorf("type %q against itself: %v", a, err)
			}
			if a != b && err == nil {
				t.Errorf("an assertion for type %q verified as type %q", a, b)
			}
		}
	}
}

func TestG2WAuthnCeremony_RegistrationForTypeAFailsAgainstTypeBForEveryPair(t *testing.T) {
	s := newSynth(t, AlgES256, false, false)
	payload := []byte("same-payload")
	for _, a := range allTypes {
		for _, b := range allTypes {
			in := s.reg(t, Challenge(a, payload)).input()
			in.ExpectedChallenge = Challenge(b, payload)
			_, err := VerifyRegistration(synthConfig(), in)
			if a == b && err != nil {
				t.Errorf("type %q against itself: %v", a, err)
			}
			if a != b && err == nil {
				t.Errorf("a registration for type %q verified as type %q", a, b)
			}
		}
	}
}

func TestG2WAuthnCeremony_ADifferentPayloadFails(t *testing.T) {
	s := newSynth(t, AlgEdDSA, false, false)
	cred := registerOK(t, s, Challenge(Register, []byte("enrol")))
	in := s.asrt(t, Challenge(EntrySign, []byte("payload-a"))).input()
	in.ExpectedChallenge = Challenge(EntrySign, []byte("payload-b"))
	if _, err := VerifyAssertion(synthConfig(), in, cred); err == nil {
		t.Error("an assertion over one payload verified against another payload")
	}
}

func TestG2WAuthnCeremony_RegistrationClientDataAsAssertionAndTheReverseFail(t *testing.T) {
	s := newSynth(t, AlgES256, false, false)
	chal := Challenge(Register, []byte("enrol"))
	cred := registerOK(t, s, chal)

	// an assertion whose client data says webauthn.create (correctly signed over that client data)
	a := s.asrt(t, chal)
	a.Type = TypeCreate
	if _, err := VerifyAssertion(synthConfig(), a.input(), cred); err == nil {
		t.Error("client data of type webauthn.create verified as an assertion")
	}
	// a registration whose client data says webauthn.get
	r := s.reg(t, chal)
	r.Type = TypeGet
	if _, err := VerifyRegistration(synthConfig(), r.input()); err == nil {
		t.Error("client data of type webauthn.get verified as a registration")
	}
	// the real registration client data and the real assertion client data are not interchangeable either
	regIn := s.reg(t, chal).input()
	asrtIn := s.asrt(t, chal).input()
	swapped := asrtIn
	swapped.ClientDataJSON = regIn.ClientDataJSON
	if _, err := VerifyAssertion(synthConfig(), swapped, cred); err == nil {
		t.Error("an assertion verified with the registration's client data swapped in")
	}
}

// ------------------------------------------------------------------ origin, RP, flags

func TestG2WAuthnCeremony_GUIOriginFails(t *testing.T) {
	s := newSynth(t, AlgES256, false, false)
	chal := Challenge(Register, []byte("enrol"))
	cred := registerOK(t, s, chal)
	r := s.reg(t, chal)
	r.Origin = guiOrigin
	if _, err := VerifyRegistration(synthConfig(), r.input()); err == nil {
		t.Error("a registration from the GUI origin verified")
	}
	a := s.asrt(t, chal)
	a.Origin = guiOrigin
	if _, err := VerifyAssertion(synthConfig(), a.input(), cred); err == nil {
		t.Error("an assertion from the GUI origin verified")
	}
	// with the GUI origin listed it would pass: the refusal is the configuration, not the code path
	both := Config{RPID: synthRP, Origins: []string{synthOrigin, guiOrigin}}
	if _, err := VerifyAssertion(both, a.input(), cred); err != nil {
		t.Errorf("assertion with the origin allowed: %v", err)
	}
}

func TestG2WAuthnCeremony_WrongRPIDFails(t *testing.T) {
	s := newSynth(t, AlgES256, false, false)
	chal := Challenge(Register, []byte("enrol"))
	cred := registerOK(t, s, chal)
	r := s.reg(t, chal)
	r.RP = "other.example"
	if _, err := VerifyRegistration(synthConfig(), r.input()); err == nil {
		t.Error("a registration for another RP id verified")
	}
	a := s.asrt(t, chal)
	a.RP = "other.example"
	if _, err := VerifyAssertion(synthConfig(), a.input(), cred); err == nil {
		t.Error("an assertion for another RP id verified")
	}
	if _, err := VerifyRegistration(Config{RPID: "other.example", Origins: []string{synthOrigin}}, s.reg(t, chal).input()); err == nil {
		t.Error("a registration verified under a configuration with another RP id")
	}
}

func TestG2WAuthnCeremony_UserPresenceAndVerificationAreRequired(t *testing.T) {
	s := newSynth(t, AlgES256, false, false)
	chal := Challenge(Register, []byte("enrol"))
	cred := registerOK(t, s, chal)
	for name, drop := range map[string]byte{"UP": FlagUserPresent, "UV": FlagUserVerified} {
		r := s.reg(t, chal)
		r.Flags &^= drop
		if _, err := VerifyRegistration(synthConfig(), r.input()); err == nil {
			t.Errorf("registration without %s verified", name)
		}
		a := s.asrt(t, chal)
		a.Flags &^= drop
		if _, err := VerifyAssertion(synthConfig(), a.input(), cred); err == nil {
			t.Errorf("assertion without %s verified", name)
		}
	}
}

func TestG2WAuthnCeremony_ConfigWithoutRPIDOrOriginsIsRefused(t *testing.T) {
	s := newSynth(t, AlgES256, false, false)
	chal := Challenge(Register, []byte("enrol"))
	for _, cfg := range []Config{{}, {RPID: synthRP}, {Origins: []string{synthOrigin}}} {
		if _, err := VerifyRegistration(cfg, s.reg(t, chal).input()); err == nil {
			t.Errorf("registration verified under config %+v", cfg)
		}
	}
}

// ------------------------------------------------------------------ attestation object

func TestG2WAuthnCeremony_PackedAttestationIsRefused(t *testing.T) {
	s := newSynth(t, AlgES256, false, false)
	chal := Challenge(Register, []byte("enrol"))
	r := s.reg(t, chal)
	r.Fmt = "packed"
	if _, err := VerifyRegistration(synthConfig(), r.input()); err == nil {
		t.Error("fmt packed was accepted")
	}
	// even with a plausible-looking statement
	st := encMapHead(nil, 2)
	st = encText(st, "alg")
	st = encInt(st, AlgES256)
	st = encText(st, "sig")
	st = encBytes(st, []byte{1, 2, 3})
	r.AttStmt = st
	if _, err := VerifyRegistration(synthConfig(), r.input()); err == nil {
		t.Error("fmt packed with a statement was accepted")
	}
}

func TestG2WAuthnCeremony_NoneAttestationWithAStatementIsRefused(t *testing.T) {
	s := newSynth(t, AlgES256, false, false)
	r := s.reg(t, Challenge(Register, []byte("enrol")))
	st := encMapHead(nil, 1)
	st = encText(st, "x")
	st = encInt(st, 1)
	r.AttStmt = st
	if _, err := VerifyRegistration(synthConfig(), r.input()); err == nil {
		t.Error("fmt none with a non-empty attStmt was accepted")
	}
	r.AttStmt = encArrayHead(nil, 0) // not a map
	if _, err := VerifyRegistration(synthConfig(), r.input()); err == nil {
		t.Error("fmt none with an attStmt that is not a map was accepted")
	}
}

func TestG2WAuthnCeremony_AttestationObjectShapeIsStrict(t *testing.T) {
	s := newSynth(t, AlgES256, false, false)
	chal := Challenge(Register, []byte("enrol"))
	r := s.reg(t, chal)
	r.Extra = true
	if _, err := VerifyRegistration(synthConfig(), r.input()); err == nil {
		t.Error("an attestation object with an extra member was accepted")
	}
	r = s.reg(t, chal)
	r.Trail = []byte{0}
	if _, err := VerifyRegistration(synthConfig(), r.input()); err == nil {
		t.Error("an attestation object with trailing bytes was accepted")
	}
	// the whole thing is not a map
	in := s.reg(t, chal).input()
	in.AttestationObject = encArrayHead(nil, 0)
	if _, err := VerifyRegistration(synthConfig(), in); err == nil {
		t.Error("an attestation object that is not a map was accepted")
	}
	// fmt of the wrong CBOR type
	att := encMapHead(nil, 3)
	att = encText(att, "fmt")
	att = encInt(att, 1)
	att = encText(att, "attStmt")
	att = encMapHead(att, 0)
	att = encText(att, "authData")
	att = encBytes(att, s.reg(t, chal).authData())
	in.AttestationObject = att
	if _, err := VerifyRegistration(synthConfig(), in); err == nil {
		t.Error("an attestation object whose fmt is not text was accepted")
	}
}

func TestG2WAuthnCeremony_TruncatedAttestationIsRefusedAtEveryLength(t *testing.T) {
	for _, alg := range []int{AlgES256, AlgEdDSA} {
		s := newSynth(t, alg, true, true)
		in := s.reg(t, Challenge(Register, []byte("enrol"))).input()
		full := in.AttestationObject
		for n := 0; n < len(full); n++ {
			in.AttestationObject = full[:n]
			if _, err := VerifyRegistration(synthConfig(), in); err == nil {
				t.Fatalf("alg %d: attestation truncated to %d of %d bytes was accepted", alg, n, len(full))
			}
		}
	}
}

func TestG2WAuthnCeremony_TruncatedAuthDataInsideAWellFormedObjectIsRefused(t *testing.T) {
	s := newSynth(t, AlgES256, false, false)
	chal := Challenge(Register, []byte("enrol"))
	good := s.reg(t, chal)
	full := good.authData()
	for n := 0; n < len(full); n++ {
		att := encMapHead(nil, 3)
		att = encText(att, "fmt")
		att = encText(att, "none")
		att = encText(att, "attStmt")
		att = encMapHead(att, 0)
		att = encText(att, "authData")
		att = encBytes(att, full[:n])
		cd, _ := good.build()
		if _, err := VerifyRegistration(synthConfig(), RegistrationInput{ClientDataJSON: cd, AttestationObject: att, ExpectedChallenge: chal}); err == nil {
			t.Fatalf("authData truncated to %d of %d bytes was accepted", n, len(full))
		}
	}
}

func TestG2WAuthnCeremony_AttestedCredentialBlockIsRequired(t *testing.T) {
	s := newSynth(t, AlgES256, false, false)
	chal := Challenge(Register, []byte("enrol"))
	r := s.reg(t, chal)
	r.Flags &^= FlagHasAttested
	if _, err := VerifyRegistration(synthConfig(), r.input()); err == nil {
		t.Error("a registration without the AT flag was accepted")
	}
}

func TestG2WAuthnCeremony_CredentialIDLengthBounds(t *testing.T) {
	s := newSynth(t, AlgES256, false, false)
	chal := Challenge(Register, []byte("enrol"))
	for _, tc := range []struct {
		n  int
		ok bool
	}{{0, false}, {1, true}, {16, true}, {1023, true}, {1024, false}, {2000, false}} {
		r := s.reg(t, chal)
		r.CredID = bytes.Repeat([]byte{7}, tc.n)
		cred, err := VerifyRegistration(synthConfig(), r.input())
		if (err == nil) != tc.ok {
			t.Errorf("credential id of %d bytes: err = %v, want ok=%v", tc.n, err, tc.ok)
		}
		if err == nil && len(cred.ID) != tc.n {
			t.Errorf("credential id length = %d, want %d", len(cred.ID), tc.n)
		}
	}
}

func TestG2WAuthnCeremony_UnknownAlgorithmIsRefused(t *testing.T) {
	s := newSynth(t, AlgES256, false, false)
	chal := Challenge(Register, []byte("enrol"))
	// the same EC2 key labelled ES384 (-35), ES256K (-47) and RS1 (-65535), and a key type that is unknown
	for _, alg := range []int64{-35, -47, -65535, 0, 7} {
		key := encMapHead(nil, 5)
		key = encInt(key, 1)
		key = encInt(key, 2)
		key = encInt(key, 3)
		key = encInt(key, alg)
		key = encInt(key, -1)
		key = encInt(key, 1)
		key = encInt(key, -2)
		key = encBytes(key, bytes.Repeat([]byte{1}, 32))
		key = encInt(key, -3)
		key = encBytes(key, bytes.Repeat([]byte{2}, 32))
		r := s.reg(t, chal)
		r.Key = key
		if _, err := VerifyRegistration(synthConfig(), r.input()); err == nil {
			t.Errorf("a COSE key with algorithm %d was accepted", alg)
		}
	}
	r := s.reg(t, chal)
	r.Key = []byte{0xa0} // an empty map
	if _, err := VerifyRegistration(synthConfig(), r.input()); err == nil {
		t.Error("an empty COSE key was accepted")
	}
	r = s.reg(t, chal)
	r.Key = []byte{0xff, 0xff}
	if _, err := VerifyRegistration(synthConfig(), r.input()); err == nil {
		t.Error("a COSE key that is not CBOR was accepted")
	}
}

func TestG2WAuthnCeremony_ExtensionsAfterTheKey(t *testing.T) {
	s := newSynth(t, AlgES256, false, false)
	chal := Challenge(Register, []byte("enrol"))
	ext := encMapHead(nil, 1)
	ext = encText(ext, "credProtect")
	ext = encInt(ext, 2)

	r := s.reg(t, chal)
	r.Flags |= FlagHasExtensions
	r.Ext = ext
	if _, err := VerifyRegistration(synthConfig(), r.input()); err != nil {
		t.Errorf("a valid extensions map with ED set: %v", err)
	}
	r.Ext = []byte{0xa1, 0x61} // a truncated map
	if _, err := VerifyRegistration(synthConfig(), r.input()); err == nil {
		t.Error("ED set with an extensions block that does not decode was accepted")
	}
	r.Ext = nil
	if _, err := VerifyRegistration(synthConfig(), r.input()); err == nil {
		t.Error("ED set with no extensions block was accepted")
	}
	r = s.reg(t, chal)
	r.Ext = ext // bytes after the key but ED not set
	if _, err := VerifyRegistration(synthConfig(), r.input()); err == nil {
		t.Error("bytes after the key with ED clear were accepted")
	}
	r = s.reg(t, chal)
	r.Flags |= FlagHasExtensions
	r.Ext = append(append([]byte{}, ext...), 0x00) // a decodable map followed by junk
	if _, err := VerifyRegistration(synthConfig(), r.input()); err == nil {
		t.Error("bytes after the extensions map were accepted")
	}
}

func TestG2WAuthnCeremony_RegistrationChallengeAndClientDataAreChecked(t *testing.T) {
	s := newSynth(t, AlgES256, false, false)
	chal := Challenge(Register, []byte("enrol"))
	in := s.reg(t, chal).input()
	in.ExpectedChallenge = Challenge(Register, []byte("other"))
	if _, err := VerifyRegistration(synthConfig(), in); err == nil {
		t.Error("a registration with the wrong challenge verified")
	}
	in = s.reg(t, chal).input()
	in.ClientDataJSON = []byte("{not json")
	if _, err := VerifyRegistration(synthConfig(), in); err == nil {
		t.Error("a registration with broken client data verified")
	}
}

// ------------------------------------------------------------------ assertion signature and sign count

func TestG2WAuthnCeremony_SignCountEqualOrLowerStillVerifies(t *testing.T) {
	s := newSynth(t, AlgES256, false, false)
	cred := registerOK(t, s, Challenge(Register, []byte("enrol")))
	cred.SignCount = 10
	for _, count := range []uint32{11, 10, 5, 0, 4294967295} {
		a := s.asrt(t, Challenge(EntrySign, []byte("e")))
		a.Count = count
		got, err := VerifyAssertion(synthConfig(), a.input(), cred)
		if err != nil {
			t.Errorf("sign count %d against stored 10: %v", count, err)
		}
		if got != count {
			t.Errorf("returned sign count = %d, want %d", got, count)
		}
	}
}

func TestG2WAuthnCeremony_BadSignaturesFail(t *testing.T) {
	for _, alg := range []int{AlgES256, AlgRS256, AlgEdDSA} {
		s := newSynth(t, alg, false, false)
		cred := registerOK(t, s, Challenge(Register, []byte("enrol")))
		chal := Challenge(EntrySign, []byte("e"))

		in := s.asrt(t, chal).input()
		in.Signature[len(in.Signature)-1] ^= 1
		if _, err := VerifyAssertion(synthConfig(), in, cred); err == nil {
			t.Errorf("alg %d: a flipped signature verified", alg)
		}
		in = s.asrt(t, chal).input()
		in.AuthenticatorData[36] ^= 1 // the sign count byte is signed
		if _, err := VerifyAssertion(synthConfig(), in, cred); err == nil {
			t.Errorf("alg %d: changed authenticator data verified", alg)
		}
		in = s.asrt(t, chal).input()
		in.ClientDataJSON = append(append([]byte{}, in.ClientDataJSON...), ' ')
		if _, err := VerifyAssertion(synthConfig(), in, cred); err == nil {
			t.Errorf("alg %d: changed client data verified", alg)
		}
		in = s.asrt(t, chal).input()
		in.Signature = nil
		if _, err := VerifyAssertion(synthConfig(), in, cred); err == nil {
			t.Errorf("alg %d: an empty signature verified", alg)
		}
		// another authenticator's key (a second RSA key would cost another keygen; the other two algorithms cover it)
		if alg != AlgRS256 {
			other := newSynth(t, alg, false, false)
			in = other.asrt(t, chal).input()
			if _, err := VerifyAssertion(synthConfig(), in, cred); err == nil {
				t.Errorf("alg %d: a signature by another key verified", alg)
			}
		}
	}
}

func TestG2WAuthnCeremony_AssertionWithATruncatedOrMissingPartFails(t *testing.T) {
	s := newSynth(t, AlgES256, false, false)
	cred := registerOK(t, s, Challenge(Register, []byte("enrol")))
	good := s.asrt(t, Challenge(EntrySign, []byte("e"))).input()
	for n := 0; n < len(good.AuthenticatorData); n++ {
		in := good
		in.AuthenticatorData = good.AuthenticatorData[:n]
		if _, err := VerifyAssertion(synthConfig(), in, cred); err == nil {
			t.Fatalf("authenticator data truncated to %d bytes verified", n)
		}
	}
	in := good
	in.ClientDataJSON = nil
	if _, err := VerifyAssertion(synthConfig(), in, cred); err == nil {
		t.Error("an assertion without client data verified")
	}
	var zero Credential
	if _, err := VerifyAssertion(synthConfig(), good, zero); err == nil {
		t.Error("an assertion verified against an empty credential")
	}
	if _, err := VerifyAssertion(Config{}, good, cred); err == nil {
		t.Error("an assertion verified under an empty configuration")
	}
}

// A signature made for one algorithm's key never verifies under a credential of another algorithm.
func TestG2WAuthnCeremony_CredentialAlgorithmDecidesTheCheck(t *testing.T) {
	es := newSynth(t, AlgES256, false, false)
	ed := newSynth(t, AlgEdDSA, false, false)
	credES := registerOK(t, es, Challenge(Register, []byte("a")))
	chal := Challenge(EntrySign, []byte("e"))
	in := ed.asrt(t, chal).input()
	if _, err := VerifyAssertion(synthConfig(), in, credES); err == nil {
		t.Error("an EdDSA assertion verified against an ES256 credential")
	}
}
