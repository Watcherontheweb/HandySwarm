package protocol

import (
	"errors"
	"strings"
	"testing"
)

// Plenty of room: every protocol fits.
var roomy = Availability{Models: 4, Machines: 4}

func mustResolve(t *testing.T, category string, avail Availability) Assignment {
	t.Helper()
	a, err := Resolve(category, avail)
	if err != nil {
		t.Fatalf("resolve %q: %v", category, err)
	}
	return a
}

func TestG8Protocol_DefaultCoding(t *testing.T) {
	a := mustResolve(t, CategoryCoding, roomy)
	if a.Protocol() != ProtocolAdversarialReview {
		t.Fatalf("coding: got %q, want %q", a.Protocol(), ProtocolAdversarialReview)
	}
	if a.Fallback() {
		t.Fatalf("coding: a direct assignment is not a fallback")
	}
}

func TestG8Protocol_DefaultCodeReview(t *testing.T) {
	a := mustResolve(t, CategoryCodeReview, roomy)
	if a.Protocol() != ProtocolAdversarialReview {
		t.Fatalf("code review: got %q", a.Protocol())
	}
}

func TestG8Protocol_DefaultConfiguration(t *testing.T) {
	a := mustResolve(t, CategoryConfiguration, roomy)
	if a.Protocol() != ProtocolAdversarialReview {
		t.Fatalf("configuration: got %q", a.Protocol())
	}
}

func TestG8Protocol_DefaultSystemChanges(t *testing.T) {
	a := mustResolve(t, CategorySystemChanges, roomy)
	if a.Protocol() != ProtocolAdversarialReview {
		t.Fatalf("system changes: got %q", a.Protocol())
	}
}

func TestG8Protocol_DefaultWriting(t *testing.T) {
	a := mustResolve(t, CategoryWriting, roomy)
	if a.Protocol() != ProtocolDraftAndVerify {
		t.Fatalf("writing: got %q", a.Protocol())
	}
}

func TestG8Protocol_DefaultExtraction(t *testing.T) {
	a := mustResolve(t, CategoryExtraction, roomy)
	if a.Protocol() != ProtocolDraftAndVerify {
		t.Fatalf("extraction: got %q", a.Protocol())
	}
}

func TestG8Protocol_DefaultStructuredOutput(t *testing.T) {
	a := mustResolve(t, CategoryStructuredOutput, roomy)
	if a.Protocol() != ProtocolDraftAndVerify {
		t.Fatalf("structured output: got %q", a.Protocol())
	}
}

func TestG8Protocol_DefaultResearch(t *testing.T) {
	a := mustResolve(t, CategoryResearch, roomy)
	if a.Protocol() != ProtocolCouncilVote {
		t.Fatalf("research: got %q", a.Protocol())
	}
}

func TestG8Protocol_DefaultComparison(t *testing.T) {
	a := mustResolve(t, CategoryComparison, roomy)
	if a.Protocol() != ProtocolCouncilVote {
		t.Fatalf("comparison: got %q", a.Protocol())
	}
}

func TestG8Protocol_DefaultReasoning(t *testing.T) {
	a := mustResolve(t, CategoryReasoning, roomy)
	if a.Protocol() != ProtocolMajorityVote {
		t.Fatalf("reasoning: got %q", a.Protocol())
	}
}

func TestG8Protocol_DefaultMath(t *testing.T) {
	a := mustResolve(t, CategoryMath, roomy)
	if a.Protocol() != ProtocolMajorityVote {
		t.Fatalf("math: got %q", a.Protocol())
	}
}

func TestG8Protocol_DefaultGeneralChat(t *testing.T) {
	a := mustResolve(t, CategoryGeneralChat, roomy)
	if a.Protocol() != ProtocolSingleModel {
		t.Fatalf("general chat: got %q", a.Protocol())
	}
}

func TestG8Protocol_DefaultClassification(t *testing.T) {
	a := mustResolve(t, CategoryClassification, roomy)
	if a.Protocol() != ProtocolSingleModel {
		t.Fatalf("classification: got %q", a.Protocol())
	}
}

func TestG8Protocol_DefaultSummarization(t *testing.T) {
	a := mustResolve(t, CategorySummarization, roomy)
	if a.Protocol() != ProtocolSingleModel {
		t.Fatalf("summarization: got %q", a.Protocol())
	}
}

func TestG8Protocol_UnknownCategoryChangesFiles(t *testing.T) {
	a, err := ResolveTask(Task{Category: "unheard-of", ChangesFiles: true}, roomy)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if a.Protocol() != ProtocolAdversarialReview {
		t.Fatalf("unknown category with file changes: got %q", a.Protocol())
	}
	if a.Fallback() {
		t.Fatalf("the unknown-category default is an assignment, not a fallback")
	}
}

func TestG8Protocol_UnknownCategoryChangesSettings(t *testing.T) {
	a, err := ResolveTask(Task{Category: "unheard-of", ChangesSettings: true}, roomy)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if a.Protocol() != ProtocolAdversarialReview {
		t.Fatalf("unknown category with setting changes: got %q", a.Protocol())
	}
}

func TestG8Protocol_UnknownCategoryPlain(t *testing.T) {
	a, err := ResolveTask(Task{Category: "unheard-of"}, roomy)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if a.Protocol() != ProtocolSingleModel {
		t.Fatalf("plain unknown category: got %q", a.Protocol())
	}
}

func TestG8Protocol_FallbackOrderCouncilToAdversarial(t *testing.T) {
	// Council vote needs three machines; adversarial review needs two.
	a := mustResolve(t, CategoryResearch, Availability{Models: 3, Machines: 2})
	if a.Protocol() != ProtocolAdversarialReview {
		t.Fatalf("council with two machines: got %q, want %q", a.Protocol(), ProtocolAdversarialReview)
	}
	if !a.Fallback() {
		t.Fatalf("expected a fallback")
	}
}

func TestG8Protocol_FallbackOrderAdversarialToSingle(t *testing.T) {
	// Adversarial review needs two machines; single model needs one.
	a := mustResolve(t, CategoryCoding, Availability{Models: 3, Machines: 1})
	if a.Protocol() != ProtocolSingleModel {
		t.Fatalf("coding with one machine: got %q, want %q", a.Protocol(), ProtocolSingleModel)
	}
	if !a.Fallback() {
		t.Fatalf("expected a fallback")
	}
}

func TestG8Protocol_FallbackExplanation(t *testing.T) {
	a := mustResolve(t, CategoryResearch, Availability{Models: 3, Machines: 2})
	why := a.Reason()
	if why == "" {
		t.Fatalf("a fallback must carry a plain explanation")
	}
	if !strings.Contains(why, "council vote") {
		t.Fatalf("the explanation must name the assigned protocol, got %q", why)
	}
	if !strings.Contains(why, "adversarial review mode") {
		t.Fatalf("the explanation must name the protocol that runs, got %q", why)
	}
	direct := mustResolve(t, CategoryCoding, roomy)
	if direct.Reason() == "" {
		t.Fatalf("a direct assignment must also carry an explanation")
	}
}

func TestG8Protocol_FallbackKeepsGuard(t *testing.T) {
	for _, avail := range []Availability{
		{Models: 4, Machines: 4},
		{Models: 3, Machines: 2},
		{Models: 3, Machines: 1},
		{Models: 1, Machines: 1},
	} {
		a := mustResolve(t, CategoryResearch, avail)
		if !a.Guard().Enabled() {
			t.Fatalf("fallback to %q dropped the guard", a.Protocol())
		}
		if !GuardRequired() {
			t.Fatalf("the guard must be required in every protocol")
		}
		req := a.Requirement()
		if avail.Models < req.Roles || avail.Machines < req.Machines {
			t.Fatalf("fallback %q needs more than is available", a.Protocol())
		}
	}
}

func TestG8Protocol_GuardOnForEveryProtocol(t *testing.T) {
	for _, id := range KnownProtocols() {
		m, err := NewMap(map[string]string{CategoryCoding: id})
		if err != nil {
			t.Fatalf("build map for %q: %v", id, err)
		}
		a, err := m.Resolve(CategoryCoding, roomy)
		if err != nil {
			t.Fatalf("resolve %q: %v", id, err)
		}
		if !a.Guard().Enabled() {
			t.Fatalf("protocol %q runs without the guard", id)
		}
	}
}

func TestG8Protocol_NothingFitsIsRefused(t *testing.T) {
	_, err := Resolve(CategoryGeneralChat, Availability{Models: 0, Machines: 0})
	if !errors.Is(err, ErrNoProtocol) {
		t.Fatalf("no models: got %v, want ErrNoProtocol", err)
	}
	_, err = Resolve(CategoryGeneralChat, Availability{Models: 1, Machines: 0})
	if !errors.Is(err, ErrNoProtocol) {
		t.Fatalf("no machines: got %v, want ErrNoProtocol", err)
	}
}

func TestG8Protocol_NegativeAvailabilityIsRefused(t *testing.T) {
	_, err := Resolve(CategoryGeneralChat, Availability{Models: -1, Machines: -1})
	if !errors.Is(err, ErrNoProtocol) {
		t.Fatalf("negative availability: got %v, want ErrNoProtocol", err)
	}
}

func TestG8Protocol_ChangeByNonAdminRefused(t *testing.T) {
	cur := DefaultMap()
	next := map[string]string{CategoryCoding: ProtocolSingleModel}
	_, err := ApplyChange(cur, ChangeRequest{
		Actor:         "member-1",
		ActorIsAdmin:  false,
		ActorLevel:    AdminLevelMember,
		RequiredLevel: AdminLevelAdmin,
		Signed:        true,
	}, next)
	if !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("non-admin change: got %v, want ErrNotAdmin", err)
	}
	if !cur.Equal(DefaultMap()) {
		t.Fatalf("a refused change must leave the current map untouched")
	}
}

func TestG8Protocol_ChangeUnsignedRefused(t *testing.T) {
	_, err := ApplyChange(DefaultMap(), ChangeRequest{
		Actor:         "owner-1",
		ActorIsAdmin:  true,
		ActorLevel:    AdminLevelOwner,
		RequiredLevel: AdminLevelAdmin,
		Signed:        false,
	}, map[string]string{CategoryCoding: ProtocolSingleModel})
	if !errors.Is(err, ErrUnsigned) {
		t.Fatalf("unsigned change: got %v, want ErrUnsigned", err)
	}
}

func TestG8Protocol_ChangeLowerLevelRefused(t *testing.T) {
	_, err := ApplyChange(DefaultMap(), ChangeRequest{
		Actor:         "admin-1",
		ActorIsAdmin:  true,
		ActorLevel:    AdminLevelAdmin,
		RequiredLevel: AdminLevelOwner,
		Signed:        true,
	}, map[string]string{CategoryCoding: ProtocolSingleModel})
	if !errors.Is(err, ErrLevelTooLow) {
		t.Fatalf("lower level change: got %v, want ErrLevelTooLow", err)
	}
}

func TestG8Protocol_ChangeEqualLevelAllowed(t *testing.T) {
	next := map[string]string{CategoryCoding: ProtocolSingleModel}
	got, err := ApplyChange(DefaultMap(), ChangeRequest{
		Actor:         "admin-1",
		ActorIsAdmin:  true,
		ActorLevel:    AdminLevelAdmin,
		RequiredLevel: AdminLevelAdmin,
		Signed:        true,
	}, next)
	if err != nil {
		t.Fatalf("equal-level change: %v", err)
	}
	if id, ok := got.Protocol(CategoryCoding); !ok || id != ProtocolSingleModel {
		t.Fatalf("the change did not land: %q %v", id, ok)
	}
}

func TestG8Protocol_ChangeHigherLevelAllowed(t *testing.T) {
	_, err := ApplyChange(DefaultMap(), ChangeRequest{
		Actor:         "owner-1",
		ActorIsAdmin:  true,
		ActorLevel:    AdminLevelOwner,
		RequiredLevel: AdminLevelAdmin,
		Signed:        true,
	}, map[string]string{CategoryCoding: ProtocolSingleModel})
	if err != nil {
		t.Fatalf("higher-level change: %v", err)
	}
}

func TestG8Protocol_SoloAdminActsDirectly(t *testing.T) {
	got, err := ApplyChange(DefaultMap(), ChangeRequest{
		Actor:         "owner-1",
		ActorIsAdmin:  true,
		ActorLevel:    AdminLevelOwner,
		RequiredLevel: AdminLevelAdmin,
		Signed:        false,
		Solo:          true,
	}, map[string]string{CategoryCoding: ProtocolSingleModel})
	if err != nil {
		t.Fatalf("solo admin change: %v", err)
	}
	if id, _ := got.Protocol(CategoryCoding); id != ProtocolSingleModel {
		t.Fatalf("the solo change did not land: %q", id)
	}
}

func TestG8Protocol_SoloNonAdminRefused(t *testing.T) {
	_, err := ApplyChange(DefaultMap(), ChangeRequest{
		Actor:         "member-1",
		ActorIsAdmin:  false,
		ActorLevel:    AdminLevelMember,
		RequiredLevel: AdminLevelAdmin,
		Signed:        false,
		Solo:          true,
	}, map[string]string{CategoryCoding: ProtocolSingleModel})
	if !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("solo non-admin change: got %v, want ErrNotAdmin", err)
	}
}

func TestG8Protocol_ChangeUnknownProtocolRefused(t *testing.T) {
	_, err := ApplyChange(DefaultMap(), ChangeRequest{
		Actor:         "owner-1",
		ActorIsAdmin:  true,
		ActorLevel:    AdminLevelOwner,
		RequiredLevel: AdminLevelAdmin,
		Signed:        true,
	}, map[string]string{CategoryCoding: "solo_and_unwatched"})
	if !errors.Is(err, ErrUnknownProtocol) {
		t.Fatalf("unknown protocol: got %v, want ErrUnknownProtocol", err)
	}
}

func TestG8Protocol_ChangeEmptyMapRefused(t *testing.T) {
	_, err := ApplyChange(DefaultMap(), ChangeRequest{
		Actor:         "owner-1",
		ActorIsAdmin:  true,
		ActorLevel:    AdminLevelOwner,
		RequiredLevel: AdminLevelAdmin,
		Signed:        true,
	}, map[string]string{})
	if !errors.Is(err, ErrEmptyMap) {
		t.Fatalf("empty map: got %v, want ErrEmptyMap", err)
	}
}

func TestG8Protocol_ChangeBlankCategoryRefused(t *testing.T) {
	_, err := ApplyChange(DefaultMap(), ChangeRequest{
		Actor:         "owner-1",
		ActorIsAdmin:  true,
		ActorLevel:    AdminLevelOwner,
		RequiredLevel: AdminLevelAdmin,
		Signed:        true,
	}, map[string]string{"   ": ProtocolSingleModel})
	if !errors.Is(err, ErrEmptyCategory) {
		t.Fatalf("blank category: got %v, want ErrEmptyCategory", err)
	}
}

func TestG8Protocol_ResolveMatchesTheMap(t *testing.T) {
	m := DefaultMap()
	for _, cat := range KnownCategories() {
		want, ok := m.Protocol(cat)
		if !ok {
			t.Fatalf("the default map does not name %q", cat)
		}
		got := mustResolve(t, cat, roomy)
		if got.Protocol() != want {
			t.Fatalf("%q: resolved %q, map says %q", cat, got.Protocol(), want)
		}
	}
}

func TestG8Protocol_CategoryIsCaseAndSpaceInsensitive(t *testing.T) {
	a := mustResolve(t, "  CODING ", roomy)
	if a.Protocol() != ProtocolAdversarialReview {
		t.Fatalf("padded category: got %q", a.Protocol())
	}
}
