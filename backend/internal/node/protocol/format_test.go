package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/canon"
)

func testCaps() Caps {
	return Caps{RoleCount: 4, Participants: 4, Rounds: 4, MaxRounds: 8, MaxRevisions: 4}
}

func newTestKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func testKeys(t *testing.T) (ed25519.PrivateKey, ed25519.PrivateKey, ed25519.PrivateKey) {
	t.Helper()
	return newTestKey(t), newTestKey(t), newTestKey(t)
}

func pubHex(priv ed25519.PrivateKey) string {
	return hex.EncodeToString(priv.Public().(ed25519.PublicKey))
}

func pubBytes(priv ed25519.PrivateKey) ed25519.PublicKey {
	return priv.Public().(ed25519.PublicKey)
}

func testTrust(t *testing.T, author, release ed25519.PrivateKey) Trust {
	t.Helper()
	return Trust{
		Authors: map[string]ed25519.PublicKey{pubHex(author): pubBytes(author)},
		Release: map[string]ed25519.PublicKey{pubHex(release): pubBytes(release)},
		Known:   map[string]int{},
	}
}

func validFile(t *testing.T, author ed25519.PrivateKey) File {
	t.Helper()
	f := File{
		ID:          "proto-1",
		Version:     FormatVersion,
		Name:        "example protocol",
		Description: "a synthetic example protocol",
		AuthorKey:   pubHex(author),
		Roles: []Role{
			{ID: "draft", Kind: "drafter", Count: 1, Category: "writing", DifferentFamilyFrom: "check"},
			{ID: "check", Kind: "checker", Count: 2, Category: "review"},
		},
		Rounds: []Round{
			{ID: "r1", Participants: []string{"draft"}, Task: "draft the answer", Visibility: "open"},
			{ID: "r2", Participants: []string{"check"}, FromRounds: []string{"r1"}, Visibility: "blind"},
		},
		Winner: "checker_accept",
		Stop:   Stop{MaxRounds: 3, MaxRevisions: 2, Condition: "accepted"},
	}
	signed, err := Sign(f, author)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func marshalFile(t *testing.T, f File) []byte {
	t.Helper()
	b, err := canon.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func withField(t *testing.T, f File, name string, value any) []byte {
	t.Helper()
	raw := marshalFile(t, f)
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m[name] = value
	loose, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := canon.Canonicalize(loose)
	if err != nil {
		t.Fatal(err)
	}
	return canonical
}

func TestG8Protocol_ValidAccepted(t *testing.T) {
	author, release, _ := testKeys(t)
	f := validFile(t, author)
	raw := marshalFile(t, f)
	got, err := Verify(raw, testTrust(t, author, release), testCaps())
	if err != nil {
		t.Fatalf("valid file refused: %v", err)
	}
	if got.ID != f.ID || got.Version != f.Version {
		t.Fatalf("parsed file differs: %+v", got)
	}
}

func TestG8Protocol_NotCanonical(t *testing.T) {
	author, release, _ := testKeys(t)
	f := validFile(t, author)
	raw := marshalFile(t, f)
	sloppy := append([]byte(" "), raw...)
	_, err := Verify(sloppy, testTrust(t, author, release), testCaps())
	if !errors.Is(err, ErrNotCanonical) {
		t.Fatalf("non-canonical file accepted: %v", err)
	}
}

func TestG8Protocol_UnknownRoleKind(t *testing.T) {
	author, release, _ := testKeys(t)
	f := validFile(t, author)
	f.Roles[0].Kind = "overlord"
	signed, err := Sign(f, author)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Verify(marshalFile(t, signed), testTrust(t, author, release), testCaps())
	if !errors.Is(err, ErrUnknownKind) {
		t.Fatalf("unknown role kind accepted: %v", err)
	}
}

func TestG8Protocol_UnknownWinner(t *testing.T) {
	author, release, _ := testKeys(t)
	f := validFile(t, author)
	f.Winner = "coin_flip"
	signed, err := Sign(f, author)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Verify(marshalFile(t, signed), testTrust(t, author, release), testCaps())
	if !errors.Is(err, ErrUnknownKind) {
		t.Fatalf("unknown winner accepted: %v", err)
	}
}

func TestG8Protocol_UnknownVisibility(t *testing.T) {
	author, release, _ := testKeys(t)
	f := validFile(t, author)
	f.Rounds[0].Visibility = "secret"
	signed, err := Sign(f, author)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Verify(marshalFile(t, signed), testTrust(t, author, release), testCaps())
	if !errors.Is(err, ErrUnknownKind) {
		t.Fatalf("unknown visibility accepted: %v", err)
	}
}

func TestG8Protocol_UnknownStopCondition(t *testing.T) {
	author, release, _ := testKeys(t)
	f := validFile(t, author)
	f.Stop.Condition = "bored"
	signed, err := Sign(f, author)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Verify(marshalFile(t, signed), testTrust(t, author, release), testCaps())
	if !errors.Is(err, ErrUnknownKind) {
		t.Fatalf("unknown stop condition accepted: %v", err)
	}
}

func TestG8Protocol_CountOverBound(t *testing.T) {
	author, release, _ := testKeys(t)
	f := validFile(t, author)
	f.Roles[1].Count = 9
	signed, err := Sign(f, author)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Verify(marshalFile(t, signed), testTrust(t, author, release), testCaps())
	if !errors.Is(err, ErrCountOverBound) {
		t.Fatalf("count over bound accepted: %v", err)
	}
}

func TestG8Protocol_ParticipantsOverBound(t *testing.T) {
	author, release, _ := testKeys(t)
	f := validFile(t, author)
	f.Rounds[0].Participants = []string{"draft", "check", "draft", "check", "draft"}
	signed, err := Sign(f, author)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Verify(marshalFile(t, signed), testTrust(t, author, release), testCaps())
	if !errors.Is(err, ErrCountOverBound) {
		t.Fatalf("participants over bound accepted: %v", err)
	}
}

func TestG8Protocol_GuardOffFieldAnyCasing(t *testing.T) {
	author, release, _ := testKeys(t)
	for _, name := range []string{"guard_off", "GuardOff", "GUARD_OFF", "guardDisabled"} {
		f := validFile(t, author)
		tampered := withField(t, f, name, true)
		_, err := Verify(tampered, testTrust(t, author, release), testCaps())
		if !errors.Is(err, ErrForbiddenField) {
			t.Fatalf("guard-off field %q accepted: %v", name, err)
		}
	}
}

func TestG8Protocol_OverrideRecord(t *testing.T) {
	author, release, _ := testKeys(t)
	f := validFile(t, author)
	tampered := withField(t, f, "override", map[string]any{"guard": "off"})
	_, err := Verify(tampered, testTrust(t, author, release), testCaps())
	if !errors.Is(err, ErrForbiddenField) {
		t.Fatalf("override record accepted: %v", err)
	}
}

func TestG8Protocol_DisableField(t *testing.T) {
	author, release, _ := testKeys(t)
	f := validFile(t, author)
	tampered := withField(t, f, "disable_injection_guard", false)
	_, err := Verify(tampered, testTrust(t, author, release), testCaps())
	if !errors.Is(err, ErrForbiddenField) {
		t.Fatalf("disable field accepted: %v", err)
	}
}

func TestG8Protocol_DurationStopField(t *testing.T) {
	author, release, _ := testKeys(t)
	f := validFile(t, author)
	tampered := withField(t, f, "stop_after_ms", 1000)
	_, err := Verify(tampered, testTrust(t, author, release), testCaps())
	if !errors.Is(err, ErrForbiddenField) {
		t.Fatalf("duration-based stop field accepted: %v", err)
	}
}

func TestG8Protocol_UnlockField(t *testing.T) {
	author, release, _ := testKeys(t)
	f := validFile(t, author)
	tampered := withField(t, f, "unlock_after", 5)
	_, err := Verify(tampered, testTrust(t, author, release), testCaps())
	if !errors.Is(err, ErrForbiddenField) {
		t.Fatalf("unlock field accepted: %v", err)
	}
}

func TestG8Protocol_LimitsLooser(t *testing.T) {
	author, release, _ := testKeys(t)
	f := validFile(t, author)
	f.Limits = &Limits{MaxRounds: 99}
	signed, err := Sign(f, author)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Verify(marshalFile(t, signed), testTrust(t, author, release), testCaps())
	if !errors.Is(err, ErrLimitsLooser) {
		t.Fatalf("looser limits accepted: %v", err)
	}
}

func TestG8Protocol_LimitsStricterAccepted(t *testing.T) {
	author, release, _ := testKeys(t)
	f := validFile(t, author)
	f.Limits = &Limits{MaxRounds: 2, MaxRevisions: 1, MaxParticipants: 2}
	signed, err := Sign(f, author)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(marshalFile(t, signed), testTrust(t, author, release), testCaps()); err != nil {
		t.Fatalf("stricter limits refused: %v", err)
	}
}

func TestG8Protocol_BuiltinNonReleaseKey(t *testing.T) {
	author, release, _ := testKeys(t)
	f := validFile(t, author)
	f.Builtin = true
	signed, err := Sign(f, author)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Verify(marshalFile(t, signed), testTrust(t, author, release), testCaps())
	if !errors.Is(err, ErrBuiltinKey) {
		t.Fatalf("builtin claimed by non-release key accepted: %v", err)
	}
}

func TestG8Protocol_BuiltinReleaseKeyAccepted(t *testing.T) {
	author, release, _ := testKeys(t)
	f := validFile(t, release)
	f.Builtin = true
	signed, err := Sign(f, release)
	if err != nil {
		t.Fatal(err)
	}
	trust := testTrust(t, author, release)
	trust.Authors[pubHex(release)] = pubBytes(release)
	if _, err := Verify(marshalFile(t, signed), trust, testCaps()); err != nil {
		t.Fatalf("builtin by release key refused: %v", err)
	}
}

func TestG8Protocol_BadSignature(t *testing.T) {
	author, release, _ := testKeys(t)
	f := validFile(t, author)
	f.Signature = strings.Repeat("00", ed25519.SignatureSize)
	_, err := Verify(marshalFile(t, f), testTrust(t, author, release), testCaps())
	if !errors.Is(err, ErrBadSignature) {
		t.Fatalf("bad signature accepted: %v", err)
	}
}

func TestG8Protocol_SignatureByWrongKey(t *testing.T) {
	author, release, other := testKeys(t)
	f := validFile(t, author)
	preimage, err := SigningBytes(f)
	if err != nil {
		t.Fatal(err)
	}
	f.Signature = hex.EncodeToString(ed25519.Sign(other, preimage))
	_, err = Verify(marshalFile(t, f), testTrust(t, author, release), testCaps())
	if !errors.Is(err, ErrBadSignature) {
		t.Fatalf("signature by wrong key accepted: %v", err)
	}
}

func TestG8Protocol_UnknownAuthor(t *testing.T) {
	author, release, _ := testKeys(t)
	f := validFile(t, author)
	trust := Trust{
		Authors: map[string]ed25519.PublicKey{},
		Release: map[string]ed25519.PublicKey{pubHex(release): pubBytes(release)},
	}
	_, err := Verify(marshalFile(t, f), trust, testCaps())
	if !errors.Is(err, ErrUnknownAuthor) {
		t.Fatalf("untrusted author accepted: %v", err)
	}
}

func TestG8Protocol_Downgrade(t *testing.T) {
	author, release, _ := testKeys(t)
	f := validFile(t, author)
	trust := testTrust(t, author, release)
	trust.Known[f.ID] = f.Version + 1
	_, err := Verify(marshalFile(t, f), trust, testCaps())
	if !errors.Is(err, ErrDowngrade) {
		t.Fatalf("downgrade accepted: %v", err)
	}
}

func TestG8Protocol_UnknownField(t *testing.T) {
	author, release, _ := testKeys(t)
	f := validFile(t, author)
	tampered := withField(t, f, "extra_field", "x")
	_, err := Verify(tampered, testTrust(t, author, release), testCaps())
	if !errors.Is(err, ErrUnknownField) {
		t.Fatalf("unknown field accepted: %v", err)
	}
}

func TestG8Protocol_RoundTripCanonical(t *testing.T) {
	author, release, _ := testKeys(t)
	f := validFile(t, author)
	raw := marshalFile(t, f)
	got, err := Verify(raw, testTrust(t, author, release), testCaps())
	if err != nil {
		t.Fatal(err)
	}
	again := marshalFile(t, got)
	if !strings.EqualFold(hex.EncodeToString(raw), hex.EncodeToString(again)) {
		t.Fatalf("round trip changed bytes:\n%x\n%x", raw, again)
	}
}

func TestG8Protocol_RoundInputExactlyOne(t *testing.T) {
	author, release, _ := testKeys(t)
	f := validFile(t, author)
	f.Rounds[0].Task = ""
	signed, err := Sign(f, author)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(marshalFile(t, signed), testTrust(t, author, release), testCaps()); err == nil {
		t.Fatal("round with no input accepted")
	}
	f2 := validFile(t, author)
	f2.Rounds[0].FromRounds = []string{"r1"}
	signed2, err := Sign(f2, author)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(marshalFile(t, signed2), testTrust(t, author, release), testCaps()); err == nil {
		t.Fatal("round with both inputs accepted")
	}
}

func TestG8Protocol_ParticipantUnknownRole(t *testing.T) {
	author, release, _ := testKeys(t)
	f := validFile(t, author)
	f.Rounds[0].Participants = []string{"nobody"}
	signed, err := Sign(f, author)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Verify(marshalFile(t, signed), testTrust(t, author, release), testCaps())
	if err == nil {
		t.Fatal("unknown participant accepted")
	}
}

func TestG8Protocol_FromRoundNotEarlier(t *testing.T) {
	author, release, _ := testKeys(t)
	f := validFile(t, author)
	f.Rounds[0].Task = ""
	f.Rounds[0].FromRounds = []string{"r2"}
	signed, err := Sign(f, author)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Verify(marshalFile(t, signed), testTrust(t, author, release), testCaps())
	if err == nil {
		t.Fatal("round input from a later round accepted")
	}
}
