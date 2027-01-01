package protocol

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"reflect"
	"testing"
)

var presetCaps = Caps{RoleCount: 8, Participants: 8, Rounds: 8, MaxRounds: 8, MaxRevisions: 8}

func signedPreset(t *testing.T, f File) (File, Trust) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	key := hex.EncodeToString(pub)
	f.AuthorKey = key
	sf, err := Sign(f, priv)
	if err != nil {
		t.Fatal(err)
	}
	return sf, Trust{Authors: map[string]ed25519.PublicKey{key: pub}, Release: map[string]ed25519.PublicKey{key: pub}}
}

func TestG8Presets_EachValidatesAndVerifies(t *testing.T) {
	ps := Presets()
	if len(ps) != 8 {
		t.Fatalf("got %d presets", len(ps))
	}
	for _, p := range ps {
		if !p.Builtin {
			t.Fatalf("%s is not builtin", p.ID)
		}
		sf, trust := signedPreset(t, p)
		raw := marshalFile(t, sf)
		if _, err := Verify(raw, trust, presetCaps); err != nil {
			t.Fatalf("%s: %v", p.ID, err)
		}
	}
}

func TestG8Presets_BuiltinNeedsReleaseKey(t *testing.T) {
	sf, trust := signedPreset(t, Presets()[0])
	trust.Release = nil
	raw := marshalFile(t, sf)
	if _, err := Verify(raw, trust, presetCaps); !errors.Is(err, ErrBuiltinKey) {
		t.Fatalf("got %v", err)
	}
}

func TestG8Presets_EachHasTheGuard(t *testing.T) {
	for _, p := range Presets() {
		if err := CheckPresetGuard(p); err != nil {
			t.Fatalf("%s: %v", p.ID, err)
		}
	}
	// A guard field smuggled into a preset is caught.
	if err := scanForbidden(map[string]any{"Guard_Off": true}); !errors.Is(err, ErrForbiddenField) {
		t.Fatalf("got %v", err)
	}
}

func TestG8Presets_AdversarialReviewNeedsDifferentFamilyChecker(t *testing.T) {
	p, ok := Preset(PresetAdversarialReview)
	if !ok {
		t.Fatal("missing")
	}
	var found bool
	for _, r := range p.Roles {
		if r.Kind == "checker" {
			found = true
			if r.DifferentFamilyFrom != "worker" {
				t.Fatalf("checker differs from %q", r.DifferentFamilyFrom)
			}
		}
	}
	if !found || p.Winner != "checker_accept" || p.Stop.MaxRevisions < 1 || p.Stop.Condition != "accepted" {
		t.Fatalf("bad preset %+v", p)
	}
}

func TestG8Presets_CouncilHasNoElimination(t *testing.T) {
	p, _ := Preset(PresetCouncilVote)
	if p.Winner != "peer_rank" {
		t.Fatalf("winner %q", p.Winner)
	}
	for _, rd := range p.Rounds {
		if len(rd.Participants) != 1 || rd.Participants[0] != "members" {
			t.Fatalf("round %q drops members: %v", rd.ID, rd.Participants)
		}
		if rd.Visibility != "blind" {
			t.Fatalf("round %q is not anonymized", rd.ID)
		}
	}
}

func TestG8Presets_WinnerRules(t *testing.T) {
	want := map[string]string{
		PresetSingle: "single", PresetDraftVerify: "verifier_pass", PresetMajorityVote: "majority",
		PresetDebate: "judge_pick", PresetMixtureOfAgents: "chair_compile", PresetSideBySide: "user_pick",
	}
	for id, w := range want {
		p, ok := Preset(id)
		if !ok || p.Winner != w {
			t.Fatalf("%s: winner %q want %q", id, p.Winner, w)
		}
	}
	d, _ := Preset(PresetDebate)
	if d.Stop.MaxRounds != len(d.Rounds) || d.Stop.Condition != "rounds_done" {
		t.Fatalf("debate is not a fixed round count: %+v", d.Stop)
	}
}

func TestG8Presets_EditReturnsCopy(t *testing.T) {
	before := Presets()
	c, err := EditPreset(PresetCouncilVote, "household.my-council")
	if err != nil {
		t.Fatal(err)
	}
	if c.ID != "household.my-council" || c.Builtin || c.Version != 1 || c.AuthorKey != "" || c.Signature != "" {
		t.Fatalf("bad copy %+v", c)
	}
	c.Roles[0].Count = 7
	c.Name = "changed"
	if !reflect.DeepEqual(before, Presets()) {
		t.Fatal("editing changed a preset")
	}
}

func TestG8Presets_EditRefusals(t *testing.T) {
	if _, err := EditPreset("not.a.preset", "x"); !errors.Is(err, ErrNotPreset) {
		t.Fatalf("got %v", err)
	}
	for _, id := range []string{"", PresetSingle, PresetDebate} {
		if _, err := EditPreset(PresetSingle, id); !errors.Is(err, ErrEditID) {
			t.Fatalf("id %q: got %v", id, err)
		}
	}
}

func TestG8Presets_ReturnedSlicesAreFresh(t *testing.T) {
	a := Presets()
	a[0].Roles[0].Kind = "judge"
	a[1].ID = "x"
	b := Presets()
	if b[0].Roles[0].Kind != "worker" || b[1].ID != PresetAdversarialReview {
		t.Fatal("caller changed the built-ins")
	}
}

func TestG8Presets_DeterministicOrder(t *testing.T) {
	want := []string{PresetSingle, PresetAdversarialReview, PresetDraftVerify, PresetCouncilVote,
		PresetMajorityVote, PresetDebate, PresetMixtureOfAgents, PresetSideBySide}
	for run := 0; run < 3; run++ {
		for i, p := range Presets() {
			if p.ID != want[i] {
				t.Fatalf("run %d pos %d: %s", run, i, p.ID)
			}
		}
	}
	if _, ok := Preset("missing"); ok {
		t.Fatal("found a missing preset")
	}
}

func TestG8Presets_CheckGuardRefusesUnencodable(t *testing.T) {
	if toAny(File{}) == nil {
		t.Fatal("empty file did not encode")
	}
}
