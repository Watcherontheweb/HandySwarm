package wauthn

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
)

// Synthetic test material only: example names, no real hosts, no real secrets.
var (
	testChallenge = []byte{
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
	}
	testChallengeB64 = base64.RawURLEncoding.EncodeToString(testChallenge)

	nodeOriginA = "https://node-a.example"
	nodeOriginB = "https://node-b.example:8443"
	guiOrigin   = "https://gui-a.example"

	testOrigins = []string{nodeOriginA, nodeOriginB}
)

// cdRaw builds a clientDataJSON document. tail, when not empty, is appended as
// an extra member before the closing brace.
func cdRaw(typeVal, challenge, origin, tail string) string {
	s := `{"type":"` + typeVal + `","challenge":"` + challenge + `","origin":"` + origin + `"}`
	if tail == "" {
		return s
	}
	return s[:len(s)-1] + "," + tail + "}"
}

func mustParse(t *testing.T, raw string) ClientData {
	t.Helper()
	cd, err := ParseClientData([]byte(raw))
	if err != nil {
		t.Fatalf("ParseClientData(%q) failed: %v", raw, err)
	}
	return cd
}

func TestG2WAuthnClientData_ParseSuccess(t *testing.T) {
	raw := cdRaw(TypeGet, testChallengeB64, nodeOriginA, `"unknownMember":{"a":1},"other":"x"`)
	cd := mustParse(t, raw)
	if cd.Type != TypeGet {
		t.Fatalf("Type = %q, want %q", cd.Type, TypeGet)
	}
	if cd.Challenge != testChallengeB64 {
		t.Fatalf("Challenge = %q, want %q", cd.Challenge, testChallengeB64)
	}
	if cd.Origin != nodeOriginA {
		t.Fatalf("Origin = %q, want %q", cd.Origin, nodeOriginA)
	}
	if cd.CrossOrigin != nil {
		t.Fatalf("CrossOrigin should be absent, got %v", *cd.CrossOrigin)
	}
	if cd.TopOrigin != nil {
		t.Fatalf("TopOrigin should be absent, got %q", *cd.TopOrigin)
	}
}

func TestG2WAuthnClientData_ParseDuplicateKeyRefused(t *testing.T) {
	raw := `{"type":"webauthn.get","challenge":"` + testChallengeB64 +
		`","origin":"` + nodeOriginA + `","origin":"` + nodeOriginB + `"}`
	if _, err := ParseClientData([]byte(raw)); err == nil {
		t.Fatal("duplicate origin key was accepted")
	}
}

func TestG2WAuthnClientData_ParseNotObjectRefused(t *testing.T) {
	for _, raw := range []string{`[1,2]`, `"webauthn.get"`, `3`, `null`} {
		if _, err := ParseClientData([]byte(raw)); err == nil {
			t.Fatalf("non-object document %q was accepted", raw)
		}
	}
}

func TestG2WAuthnClientData_ParseTrailingRefused(t *testing.T) {
	raw := cdRaw(TypeGet, testChallengeB64, nodeOriginA, "") + `{"type":"webauthn.create"}`
	if _, err := ParseClientData([]byte(raw)); err == nil {
		t.Fatal("trailing content after the object was accepted")
	}
}

func TestG2WAuthnClientData_ParseMissingFieldRefused(t *testing.T) {
	for _, raw := range []string{
		`{"challenge":"` + testChallengeB64 + `","origin":"` + nodeOriginA + `"}`,
		`{"type":"webauthn.get","origin":"` + nodeOriginA + `"}`,
		`{"type":"webauthn.get","challenge":"` + testChallengeB64 + `"}`,
	} {
		if _, err := ParseClientData([]byte(raw)); err == nil {
			t.Fatalf("document without a required member was accepted: %q", raw)
		}
	}
}

func TestG2WAuthnClientData_WrongTypeCreateGivenGet(t *testing.T) {
	cd := mustParse(t, cdRaw(TypeCreate, testChallengeB64, nodeOriginA, ""))
	err := VerifyClientData(cd, TypeGet, testOrigins, testChallenge)
	if err == nil {
		t.Fatal("webauthn.create accepted where webauthn.get was required")
	}
	if !strings.Contains(err.Error(), "type") {
		t.Fatalf("error does not mention the type: %v", err)
	}
}

func TestG2WAuthnClientData_WrongTypeGetGivenCreate(t *testing.T) {
	cd := mustParse(t, cdRaw(TypeGet, testChallengeB64, nodeOriginA, ""))
	err := VerifyClientData(cd, TypeCreate, testOrigins, testChallenge)
	if err == nil {
		t.Fatal("webauthn.get accepted where webauthn.create was required")
	}
}

func TestG2WAuthnClientData_OriginSchemeDiffers(t *testing.T) {
	cd := mustParse(t, cdRaw(TypeGet, testChallengeB64, "http://node-a.example", ""))
	if err := VerifyClientData(cd, TypeGet, testOrigins, testChallenge); err == nil {
		t.Fatal("origin with a different scheme was accepted")
	}
}

func TestG2WAuthnClientData_OriginPortDiffers(t *testing.T) {
	cd := mustParse(t, cdRaw(TypeGet, testChallengeB64, "https://node-b.example", ""))
	if err := VerifyClientData(cd, TypeGet, testOrigins, testChallenge); err == nil {
		t.Fatal("origin without the required port was accepted")
	}
}

func TestG2WAuthnClientData_OriginTrailingSlash(t *testing.T) {
	cd := mustParse(t, cdRaw(TypeGet, testChallengeB64, nodeOriginA+"/", ""))
	if err := VerifyClientData(cd, TypeGet, testOrigins, testChallenge); err == nil {
		t.Fatal("origin with a trailing slash was accepted")
	}
}

func TestG2WAuthnClientData_OriginCaseDiffers(t *testing.T) {
	cd := mustParse(t, cdRaw(TypeGet, testChallengeB64, "https://NODE-A.example", ""))
	if err := VerifyClientData(cd, TypeGet, testOrigins, testChallenge); err == nil {
		t.Fatal("origin differing only in case was accepted")
	}
}

func TestG2WAuthnClientData_OriginSubdomain(t *testing.T) {
	cd := mustParse(t, cdRaw(TypeGet, testChallengeB64, "https://sub.node-a.example", ""))
	if err := VerifyClientData(cd, TypeGet, testOrigins, testChallenge); err == nil {
		t.Fatal("subdomain of an allowed origin was accepted")
	}
}

func TestG2WAuthnClientData_OriginGUI(t *testing.T) {
	cd := mustParse(t, cdRaw(TypeGet, testChallengeB64, guiOrigin, ""))
	if err := VerifyClientData(cd, TypeGet, testOrigins, testChallenge); err == nil {
		t.Fatal("gui origin was accepted for a node ceremony")
	}
}

func TestG2WAuthnClientData_OriginIPLiteral(t *testing.T) {
	// 192.0.2.10 is the RFC 5737 TEST-NET-1 documentation range, not a real host.
	cd := mustParse(t, cdRaw(TypeGet, testChallengeB64, "https://192.0.2.10", ""))
	if err := VerifyClientData(cd, TypeGet, testOrigins, testChallenge); err == nil {
		t.Fatal("ip literal origin was accepted")
	}
}

func TestG2WAuthnClientData_CrossOriginTrue(t *testing.T) {
	cd := mustParse(t, cdRaw(TypeGet, testChallengeB64, nodeOriginA, `"crossOrigin":true`))
	if cd.CrossOrigin == nil || !*cd.CrossOrigin {
		t.Fatal("crossOrigin member was not parsed")
	}
	if err := VerifyClientData(cd, TypeGet, testOrigins, testChallenge); err == nil {
		t.Fatal("crossOrigin true was accepted")
	}
}

func TestG2WAuthnClientData_CrossOriginFalseAccepted(t *testing.T) {
	cd := mustParse(t, cdRaw(TypeGet, testChallengeB64, nodeOriginA, `"crossOrigin":false`))
	if err := VerifyClientData(cd, TypeGet, testOrigins, testChallenge); err != nil {
		t.Fatalf("crossOrigin false was refused: %v", err)
	}
}

func TestG2WAuthnClientData_TopOriginPresentEqual(t *testing.T) {
	cd := mustParse(t, cdRaw(TypeGet, testChallengeB64, nodeOriginA, `"topOrigin":"`+nodeOriginA+`"`))
	if cd.TopOrigin == nil || *cd.TopOrigin != nodeOriginA {
		t.Fatal("topOrigin member was not parsed")
	}
	if err := VerifyClientData(cd, TypeGet, testOrigins, testChallenge); err == nil {
		t.Fatal("topOrigin present was accepted even though it equals the origin")
	}
}

func TestG2WAuthnClientData_ChallengeMismatch(t *testing.T) {
	other := base64.RawURLEncoding.EncodeToString([]byte{
		0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
		0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
	})
	cd := mustParse(t, cdRaw(TypeGet, other, nodeOriginA, ""))
	err := VerifyClientData(cd, TypeGet, testOrigins, testChallenge)
	if err == nil {
		t.Fatal("mismatched challenge was accepted")
	}
	if !strings.Contains(err.Error(), "challenge") {
		t.Fatalf("error does not mention the challenge: %v", err)
	}
}

func TestG2WAuthnClientData_ChallengeBadBase64(t *testing.T) {
	bad := []string{
		testChallengeB64 + "=",                         // padded
		strings.Replace(testChallengeB64, "A", "+", 1), // standard alphabet
		"not base64!",                                  // invalid character
		"",                                             // empty
	}
	for _, s := range bad {
		cd := mustParse(t, cdRaw(TypeGet, s, nodeOriginA, ""))
		if err := VerifyClientData(cd, TypeGet, testOrigins, testChallenge); err == nil {
			t.Fatalf("bad challenge %q was accepted", s)
		}
	}
}

func TestG2WAuthnClientData_VerifySuccess(t *testing.T) {
	cd := mustParse(t, cdRaw(TypeGet, testChallengeB64, nodeOriginB, ""))
	if err := VerifyClientData(cd, TypeGet, testOrigins, testChallenge); err != nil {
		t.Fatalf("valid client data was refused: %v", err)
	}
}

func TestG2WAuthnAuthData_ParseShort(t *testing.T) {
	for _, n := range []int{0, 1, 36} {
		b := make([]byte, n)
		if _, err := ParseAuthData(b); err == nil {
			t.Fatalf("authData of %d bytes was accepted", n)
		}
	}
	if _, err := ParseAuthData(make([]byte, authDataLen)); err != nil {
		t.Fatalf("authData of exactly 37 bytes was refused: %v", err)
	}
}

func TestG2WAuthnAuthData_ParseSuccess(t *testing.T) {
	rest := []byte{0xaa, 0xbb, 0xcc}
	b := authDataBytes("node-a.example", FlagUserPresent|FlagUserVerified|FlagHasExtensions, 4000, rest...)
	ad, err := ParseAuthData(b)
	if err != nil {
		t.Fatalf("ParseAuthData failed: %v", err)
	}
	if ad.RPIDHash != RPIDHash("node-a.example") {
		t.Fatal("rpIdHash was not parsed")
	}
	if ad.SignCount != 4000 {
		t.Fatalf("SignCount = %d, want 4000", ad.SignCount)
	}
	if !bytes.Equal(ad.Rest, rest) {
		t.Fatalf("Rest = %v, want %v", ad.Rest, rest)
	}
	if !HasExtensions(ad) {
		t.Fatal("ED flag helper failed")
	}
	ad2, err := ParseAuthData(authDataBytes("node-a.example", FlagUserPresent|FlagUserVerified, 1))
	if err != nil {
		t.Fatalf("ParseAuthData failed: %v", err)
	}
	if ad2.Rest != nil {
		t.Fatalf("Rest should be nil for a 37 byte blob, got %v", ad2.Rest)
	}
}

func TestG2WAuthnAuthData_FlagHelpers(t *testing.T) {
	ad := AuthData{Flags: FlagUserPresent | FlagUserVerified | FlagBackupEligible |
		FlagBackedUp | FlagHasAttested | FlagHasExtensions}
	if !UserPresent(ad) || !UserVerified(ad) || !BackupEligible(ad) ||
		!BackedUp(ad) || !HasAttested(ad) || !HasExtensions(ad) {
		t.Fatal("flag helpers disagree with the flag byte")
	}
	empty := AuthData{}
	if UserPresent(empty) || UserVerified(empty) || BackupEligible(empty) ||
		BackedUp(empty) || HasAttested(empty) || HasExtensions(empty) {
		t.Fatal("flag helpers report set flags on a zero flag byte")
	}
}

func TestG2WAuthnAuthData_WrongRPIDHash(t *testing.T) {
	b := authDataBytes("node-b.example", FlagUserPresent|FlagUserVerified, 7)
	ad, err := ParseAuthData(b)
	if err != nil {
		t.Fatalf("ParseAuthData failed: %v", err)
	}
	err = CheckRP(ad, "node-a.example")
	if err == nil {
		t.Fatal("wrong rpIdHash was accepted")
	}
	if !strings.Contains(err.Error(), "rpIdHash") {
		t.Fatalf("error does not mention the rpIdHash: %v", err)
	}
}

func TestG2WAuthnAuthData_UserPresentMissing(t *testing.T) {
	b := authDataBytes("node-a.example", FlagUserVerified, 7)
	ad, err := ParseAuthData(b)
	if err != nil {
		t.Fatalf("ParseAuthData failed: %v", err)
	}
	err = CheckRP(ad, "node-a.example")
	if err == nil {
		t.Fatal("missing userPresent flag was accepted")
	}
	if !strings.Contains(err.Error(), "userPresent") {
		t.Fatalf("error does not mention userPresent: %v", err)
	}
}

func TestG2WAuthnAuthData_UserVerifiedMissing(t *testing.T) {
	b := authDataBytes("node-a.example", FlagUserPresent, 7)
	ad, err := ParseAuthData(b)
	if err != nil {
		t.Fatalf("ParseAuthData failed: %v", err)
	}
	err = CheckRP(ad, "node-a.example")
	if err == nil {
		t.Fatal("missing userVerified flag was accepted")
	}
	if !strings.Contains(err.Error(), "userVerified") {
		t.Fatalf("error does not mention userVerified: %v", err)
	}
}

func TestG2WAuthnAuthData_SignCountBackwardsNotError(t *testing.T) {
	high, err := ParseAuthData(authDataBytes("node-a.example", FlagUserPresent|FlagUserVerified, 100))
	if err != nil {
		t.Fatalf("ParseAuthData failed: %v", err)
	}
	low, err := ParseAuthData(authDataBytes("node-a.example", FlagUserPresent|FlagUserVerified, 3))
	if err != nil {
		t.Fatalf("ParseAuthData failed: %v", err)
	}
	if err := CheckRP(high, "node-a.example"); err != nil {
		t.Fatalf("first assertion refused: %v", err)
	}
	if err := CheckRP(low, "node-a.example"); err != nil {
		t.Fatalf("a decreasing signature counter was refused: %v", err)
	}
}

func TestG2WAuthnAuthData_BackupFlagsNotEnforced(t *testing.T) {
	b := authDataBytes("node-a.example",
		FlagUserPresent|FlagUserVerified|FlagBackupEligible|FlagBackedUp, 1)
	ad, err := ParseAuthData(b)
	if err != nil {
		t.Fatalf("ParseAuthData failed: %v", err)
	}
	if err := CheckRP(ad, "node-a.example"); err != nil {
		t.Fatalf("backup flags were enforced: %v", err)
	}
	if !BackupEligible(ad) || !BackedUp(ad) {
		t.Fatal("backup flag helpers disagree with the flag byte")
	}
}

func TestG2WAuthnAuthData_CheckRPSuccess(t *testing.T) {
	b := authDataBytes("node-a.example", FlagUserPresent|FlagUserVerified, 1)
	ad, err := ParseAuthData(b)
	if err != nil {
		t.Fatalf("ParseAuthData failed: %v", err)
	}
	if err := CheckRP(ad, "node-a.example"); err != nil {
		t.Fatalf("valid authData was refused: %v", err)
	}
	if ad.RPIDHash != sha256.Sum256([]byte("node-a.example")) {
		t.Fatal("rpIdHash is not SHA-256 of the relying party id")
	}
}

func authDataBytes(rpID string, flags byte, count uint32, rest ...byte) []byte {
	sum := sha256.Sum256([]byte(rpID))
	b := make([]byte, authDataLen+len(rest))
	copy(b[:32], sum[:])
	b[32] = flags
	binary.BigEndian.PutUint32(b[33:authDataLen], count)
	copy(b[authDataLen:], rest)
	return b
}
