package suite

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// Synthetic example data only: no real names, hosts or addresses.
const suiteContent = "synthetic benchmark suite content, example data only"

func digestOf(t *testing.T, content string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

func baseManifest(t *testing.T) SuiteManifest {
	t.Helper()
	m := SuiteManifest{}
	m.V = Version
	m.SuiteVersion = "suite-1"
	m.CategoryListVersion = "cats-1"
	m.Categories = []string{"cat-a", "cat-b"}
	m.Subtypes = map[string][]string{
		"cat-a": {"sub-a1", "sub-a2"},
		"cat-b": {"sub-b1"},
	}
	m.SHA256 = digestOf(t, suiteContent)
	m.RetiredItems = []string{"cat-b:sub-old"}
	return m
}

func rawOf(t *testing.T, m SuiteManifest) []byte {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	return raw
}

func wantRefusal(t *testing.T, m SuiteManifest, target error) {
	t.Helper()
	raw := rawOf(t, m)
	got, err := Parse(raw)
	if err == nil {
		t.Fatalf("Parse accepted a manifest that must be refused")
	}
	if !errors.Is(err, target) {
		t.Fatalf("Parse refused with %v, want %v", err, target)
	}
	if !reflect.DeepEqual(got, SuiteManifest{}) {
		t.Fatalf("Parse returned a manifest alongside the refusal")
	}
	if vErr := Validate(m); !errors.Is(vErr, target) {
		t.Fatalf("Validate refused with %v, want %v", vErr, target)
	}
}

func TestG8Suite_ParseValid(t *testing.T) {
	want := baseManifest(t)
	raw := rawOf(t, want)
	got, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse refused a valid manifest: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Parse changed the manifest:\n got %#v\nwant %#v", got, want)
	}
	if err := Validate(got); err != nil {
		t.Fatalf("Validate refused a parsed manifest: %v", err)
	}
	if got.V != 1 {
		t.Fatalf("version is %d, want 1", got.V)
	}
	if got.Categories[0] != "cat-a" || got.Categories[1] != "cat-b" {
		t.Fatalf("category order was not kept: %#v", got.Categories)
	}
}

func TestG8Suite_ValidateAcceptsBase(t *testing.T) {
	if err := Validate(baseManifest(t)); err != nil {
		t.Fatalf("Validate refused the base manifest: %v", err)
	}
}

func TestG8Suite_RefuseVersion(t *testing.T) {
	for _, v := range []int{0, 2, -1} {
		m := baseManifest(t)
		m.V = v
		wantRefusal(t, m, ErrVersion)
	}
}

func TestG8Suite_RefuseEmptySuiteVersion(t *testing.T) {
	m := baseManifest(t)
	m.SuiteVersion = ""
	wantRefusal(t, m, ErrEmptyVersion)
}

func TestG8Suite_RefuseEmptyCategoryListVersion(t *testing.T) {
	m := baseManifest(t)
	m.CategoryListVersion = ""
	wantRefusal(t, m, ErrEmptyVersion)
}

func TestG8Suite_RefuseEmptyCategories(t *testing.T) {
	m := baseManifest(t)
	m.Categories = nil
	m.Subtypes = nil
	wantRefusal(t, m, ErrEmptyCategories)

	empty := baseManifest(t)
	empty.Categories = []string{}
	wantRefusal(t, empty, ErrEmptyCategories)
}

func TestG8Suite_RefuseDuplicateCategories(t *testing.T) {
	m := baseManifest(t)
	m.Categories = []string{"cat-a", "cat-a", "cat-b"}
	wantRefusal(t, m, ErrDuplicateCategory)
}

func TestG8Suite_RefuseSubtypeUnderUnknownCategory(t *testing.T) {
	m := baseManifest(t)
	m.Subtypes["cat-z"] = []string{"sub-z1"}
	wantRefusal(t, m, ErrUnknownCategory)
}

func TestG8Suite_RefuseDuplicateSubtypes(t *testing.T) {
	m := baseManifest(t)
	m.Subtypes["cat-a"] = []string{"sub-a1", "sub-a1"}
	wantRefusal(t, m, ErrDuplicateSubtype)

	other := baseManifest(t)
	other.Subtypes["cat-b"] = []string{"sub-b1", "sub-b1", "sub-b2"}
	wantRefusal(t, other, ErrDuplicateSubtype)
}

func TestG8Suite_RefuseMalformedSHA256(t *testing.T) {
	good := digestOf(t, suiteContent)
	bad := []string{
		"",
		"abc",
		strings.Repeat("0", digestLen-1),
		strings.Repeat("0", digestLen+1),
		good[:digestLen-1] + "g",
		strings.ToUpper(good),
		"z" + good[1:],
	}
	for _, value := range bad {
		m := baseManifest(t)
		m.SHA256 = value
		wantRefusal(t, m, ErrBadSHA256)
	}
}

func TestG8Suite_VerifyContentAcceptsMatchingContent(t *testing.T) {
	m := baseManifest(t)
	if err := VerifyContent(m, []byte(suiteContent)); err != nil {
		t.Fatalf("VerifyContent refused matching content: %v", err)
	}
}

func TestG8Suite_RefuseContentMismatch(t *testing.T) {
	m := baseManifest(t)
	err := VerifyContent(m, []byte(suiteContent+" changed"))
	if !errors.Is(err, ErrContentMismatch) {
		t.Fatalf("VerifyContent refused with %v, want %v", err, ErrContentMismatch)
	}
	if err := VerifyContent(m, nil); !errors.Is(err, ErrContentMismatch) {
		t.Fatalf("VerifyContent refused empty content with %v, want %v", err, ErrContentMismatch)
	}
}

func TestG8Suite_VerifyContentRefusesMalformedDigest(t *testing.T) {
	m := baseManifest(t)
	m.SHA256 = "not-a-digest"
	err := VerifyContent(m, []byte(suiteContent))
	if !errors.Is(err, ErrBadSHA256) {
		t.Fatalf("VerifyContent refused with %v, want %v", err, ErrBadSHA256)
	}
}

func TestG8Suite_CanonicalEncodingStable(t *testing.T) {
	m := baseManifest(t)
	first, err := Canonical(m)
	if err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	third, err := Canonical(m)
	if err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	if !bytes.Equal(first, third) {
		t.Fatalf("canonical encoding is not stable across calls")
	}

	other := SuiteManifest{}
	other.V = m.V
	other.SuiteVersion = m.SuiteVersion
	other.CategoryListVersion = m.CategoryListVersion
	other.Categories = []string{"cat-a", "cat-b"}
	subs := map[string][]string{}
	subs["cat-b"] = []string{"sub-b1"}
	subs["cat-a"] = []string{"sub-a1", "sub-a2"}
	other.Subtypes = subs
	other.SHA256 = m.SHA256
	other.RetiredItems = []string{"cat-b:sub-old"}
	second, err := Canonical(other)
	if err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatalf("canonical encoding depends on map build order:\n %s\n %s", first, second)
	}
}

func TestG8Suite_CanonicalEncodingKeepsCategoryOrder(t *testing.T) {
	m := baseManifest(t)
	swapped := SuiteManifest{}
	swapped.V = m.V
	swapped.SuiteVersion = m.SuiteVersion
	swapped.CategoryListVersion = m.CategoryListVersion
	swapped.Categories = []string{"cat-b", "cat-a"}
	swapped.Subtypes = map[string][]string{
		"cat-a": {"sub-a1", "sub-a2"},
		"cat-b": {"sub-b1"},
	}
	swapped.SHA256 = m.SHA256
	swapped.RetiredItems = []string{"cat-b:sub-old"}

	a, err := Canonical(m)
	if err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	b, err := Canonical(swapped)
	if err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	if bytes.Equal(a, b) {
		t.Fatalf("canonical encoding ignored the category order")
	}
	if err := Validate(swapped); err != nil {
		t.Fatalf("Validate refused a reordered category list: %v", err)
	}
}

func TestG8Suite_CanonicalRoundTrips(t *testing.T) {
	m := baseManifest(t)
	raw, err := Canonical(m)
	if err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	got, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse refused the canonical encoding: %v", err)
	}
	if !reflect.DeepEqual(got, m) {
		t.Fatalf("canonical round trip changed the manifest:\n got %#v\nwant %#v", got, m)
	}
}

func TestG8Suite_SameSubtypeUnderTwoCategoriesAllowed(t *testing.T) {
	m := baseManifest(t)
	m.Subtypes["cat-b"] = []string{"sub-b1", "shared-sub"}
	m.Subtypes["cat-a"] = []string{"sub-a1", "sub-a2", "shared-sub"}
	if err := Validate(m); err != nil {
		t.Fatalf("Validate refused a subtype shared by two categories: %v", err)
	}
}

func TestG8Suite_RetiredItemsRecordedOnly(t *testing.T) {
	m := baseManifest(t)
	m.RetiredItems = []string{"cat-z:sub-gone", "cat-z:sub-gone", "cat-a:sub-a1"}
	if err := Validate(m); err != nil {
		t.Fatalf("Validate refused rotation metadata it must only record: %v", err)
	}
	raw := rawOf(t, m)
	got, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse refused rotation metadata it must only record: %v", err)
	}
	if len(got.RetiredItems) != 3 {
		t.Fatalf("retired items were changed in transit: %#v", got.RetiredItems)
	}
}

func TestG8Suite_ParseRefusesBadJSON(t *testing.T) {
	if _, err := Parse([]byte("")); err == nil {
		t.Fatalf("Parse accepted empty input")
	}
	if _, err := Parse([]byte("{")); err == nil {
		t.Fatalf("Parse accepted truncated input")
	}
	if _, err := Parse([]byte("not json")); err == nil {
		t.Fatalf("Parse accepted non-JSON input")
	}
	if _, err := Parse([]byte(`{"v":"one"}`)); err == nil {
		t.Fatalf("Parse accepted a manifest with a wrong field type")
	}
}

func TestG8Suite_ParseReturnsOwnCopy(t *testing.T) {
	src := baseManifest(t)
	raw := rawOf(t, src)
	m, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	src.Categories[0] = "cat-z"
	src.Subtypes["cat-a"][0] = "sub-z"
	src.RetiredItems[0] = "cat-z:sub-z"
	if m.Categories[0] == "cat-z" {
		t.Fatalf("parsed manifest aliases the source categories")
	}
	if m.Subtypes["cat-a"][0] == "sub-z" {
		t.Fatalf("parsed manifest aliases the source subtypes")
	}
	if m.RetiredItems[0] == "cat-z:sub-z" {
		t.Fatalf("parsed manifest aliases the source retired items")
	}
}
