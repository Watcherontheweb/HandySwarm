package recfile

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

const testSHA = "abababababababababababababababababababababababababababababababab"

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return priv
}

func pubOf(t *testing.T) ed25519.PublicKey {
	t.Helper()
	return newKey(t).Public().(ed25519.PublicKey)
}

func sampleFile() File {
	return File{
		FormatVersion:       FormatVersion,
		SuiteVersion:        "suite-1",
		CategoryListVersion: "cats-1",
		Issue:               7,
		Items: []Item{
			{
				Kind:     KindModel,
				Category: "chat",
				Subtype:  "fast",
				Title:    "A small chat model",
				Body:     "Fits on node-a.",
				Model: &ModelRef{
					Name:    "example-model",
					Size:    4 << 30,
					Source:  "https://example.org/models/example-model",
					Licence: "apache-2.0",
					SHA256:  testSHA,
				},
			},
			{
				Kind:     KindSetting,
				Category: "chat",
				Title:    "Lower the reply length",
				Body:     "Keeps answers short.",
			},
			{
				Kind:     KindBuy,
				Category: "memory",
				Title:    "More memory for node-b",
				Body:     "Two more slots.",
			},
		},
	}
}

func rawOf(t *testing.T, f File) []byte {
	t.Helper()
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return raw
}

func sign(t *testing.T, priv ed25519.PrivateKey, keyID string, raw []byte) Signature {
	t.Helper()
	return Signature{KeyID: keyID, Sig: ed25519.Sign(priv, SigningBytes(raw))}
}

func wantErr(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}
}

func wantOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestG3Recfile_ParseRoundTrip(t *testing.T) {
	want := sampleFile()
	got, err := Parse(rawOf(t, want))
	wantOK(t, err)
	if got.FormatVersion != FormatVersion || got.SuiteVersion != "suite-1" || got.Issue != 7 {
		t.Fatalf("header mismatch: %+v", got)
	}
	if len(got.Items) != 3 {
		t.Fatalf("items = %d, want 3", len(got.Items))
	}
	if got.Items[0].Model == nil || got.Items[0].Model.SHA256 != testSHA {
		t.Fatalf("model ref lost: %+v", got.Items[0])
	}
}

func TestG3Recfile_ParseIgnoresUnknownFields(t *testing.T) {
	raw := []byte(`{"format_version":"1","suite_version":"suite-1","category_list_version":"cats-1","issue":7,` +
		`"future_field":{"a":1},"items":[{"kind":"setting","category":"chat","title":"t","body":"b","also_future":"x"}]}`)
	got, err := Parse(raw)
	wantOK(t, err)
	if len(got.Items) != 1 || got.Items[0].Kind != KindSetting {
		t.Fatalf("items = %+v", got.Items)
	}
	if Render(got) == "" {
		t.Fatal("render is empty")
	}
}

func TestG3Recfile_ParseRefusesBadJSON(t *testing.T) {
	_, err := Parse([]byte(`{"format_version":`))
	wantErr(t, err, ErrBadJSON)
}

func TestG3Recfile_ParseRefusesEmptyFile(t *testing.T) {
	_, err := Parse(nil)
	wantErr(t, err, ErrEmptyFile)
}

func TestG3Recfile_ParseRefusesTrailingData(t *testing.T) {
	raw := append(rawOf(t, sampleFile()), []byte(`{"extra":1}`)...)
	_, err := Parse(raw)
	wantErr(t, err, ErrTrailingData)
}

func TestG3Recfile_ParseRefusesOversize(t *testing.T) {
	raw := bytes.Repeat([]byte("a"), MaxBytes+1)
	_, err := Parse(raw)
	wantErr(t, err, ErrTooLarge)
}

func TestG3Recfile_ParseRefusesBadFormatVersion(t *testing.T) {
	f := sampleFile()
	f.FormatVersion = "2"
	_, err := Parse(rawOf(t, f))
	wantErr(t, err, ErrBadFormatVersion)
}

func TestG3Recfile_ParseRefusesEmptySuiteVersion(t *testing.T) {
	f := sampleFile()
	f.SuiteVersion = "  "
	_, err := Parse(rawOf(t, f))
	wantErr(t, err, ErrEmptySuiteVersion)
}

func TestG3Recfile_ParseRefusesEmptyCategoryListVersion(t *testing.T) {
	f := sampleFile()
	f.CategoryListVersion = ""
	_, err := Parse(rawOf(t, f))
	wantErr(t, err, ErrEmptyCategoryList)
}

func TestG3Recfile_ParseRefusesZeroIssue(t *testing.T) {
	f := sampleFile()
	f.Issue = 0
	_, err := Parse(rawOf(t, f))
	wantErr(t, err, ErrBadIssue)
}

func TestG3Recfile_ParseRefusesUnknownKind(t *testing.T) {
	f := sampleFile()
	f.Items[1].Kind = "recipe"
	_, err := Parse(rawOf(t, f))
	wantErr(t, err, ErrUnknownKind)
}

func TestG3Recfile_ParseRefusesEmptyCategory(t *testing.T) {
	f := sampleFile()
	f.Items[1].Category = ""
	_, err := Parse(rawOf(t, f))
	wantErr(t, err, ErrEmptyCategory)
}

func TestG3Recfile_ParseRefusesEmptyTitle(t *testing.T) {
	f := sampleFile()
	f.Items[1].Title = " "
	_, err := Parse(rawOf(t, f))
	wantErr(t, err, ErrEmptyTitle)
}

func TestG3Recfile_ParseRefusesMissingModel(t *testing.T) {
	f := sampleFile()
	f.Items[0].Model = nil
	_, err := Parse(rawOf(t, f))
	wantErr(t, err, ErrMissingModel)
}

func TestG3Recfile_ParseRefusesUnexpectedModel(t *testing.T) {
	f := sampleFile()
	f.Items[1].Model = &ModelRef{Name: "example-model", Size: 1, Source: "https://example.org/m", Licence: "mit", SHA256: testSHA}
	_, err := Parse(rawOf(t, f))
	wantErr(t, err, ErrUnexpectedModel)
}

func TestG3Recfile_ParseRefusesEmptyModelName(t *testing.T) {
	f := sampleFile()
	f.Items[0].Model.Name = ""
	_, err := Parse(rawOf(t, f))
	wantErr(t, err, ErrEmptyModelName)
}

func TestG3Recfile_ParseRefusesNegativeSize(t *testing.T) {
	f := sampleFile()
	f.Items[0].Model.Size = -1
	_, err := Parse(rawOf(t, f))
	wantErr(t, err, ErrBadSize)
}

func TestG3Recfile_ParseRefusesEmptyLicence(t *testing.T) {
	f := sampleFile()
	f.Items[0].Model.Licence = ""
	_, err := Parse(rawOf(t, f))
	wantErr(t, err, ErrEmptyLicence)
}

func TestG3Recfile_ParseRefusesBadSHA256(t *testing.T) {
	f := sampleFile()
	f.Items[0].Model.SHA256 = strings.ToUpper(testSHA)
	_, err := Parse(rawOf(t, f))
	wantErr(t, err, ErrBadSHA256)

	f = sampleFile()
	f.Items[0].Model.SHA256 = testSHA[:63]
	_, err = Parse(rawOf(t, f))
	wantErr(t, err, ErrBadSHA256)
}

func TestG3Recfile_ParseRefusesBadSourceURL(t *testing.T) {
	for _, src := range []string{"", "http://example.org/m", "example.org/m", "https://", "https://user" + string(rune(64)) + "models.example/m"} {
		f := sampleFile()
		f.Items[0].Model.Source = src
		_, err := Parse(rawOf(t, f))
		wantErr(t, err, ErrBadSourceURL)
	}
}

func TestG3Recfile_KindsAreKnown(t *testing.T) {
	for _, k := range Kinds() {
		if !KnownKind(k) {
			t.Fatalf("kind %q is not known", k)
		}
	}
	if KnownKind("recipe") {
		t.Fatal("recipe must not be a known kind")
	}
}

func TestG3Recfile_VerifyAcceptsThreshold(t *testing.T) {
	a, b := newKey(t), newKey(t)
	keys := map[string]ed25519.PublicKey{
		"rec-1": a.Public().(ed25519.PublicKey),
		"rec-2": b.Public().(ed25519.PublicKey),
	}
	raw := rawOf(t, sampleFile())
	sigs := []Signature{sign(t, a, "rec-1", raw), sign(t, b, "rec-2", raw)}
	f, err := Verify(raw, sigs, keys, DefaultThreshold)
	wantOK(t, err)
	if f.Issue != 7 {
		t.Fatalf("issue = %d", f.Issue)
	}
}

func TestG3Recfile_VerifyRefusesBadSignature(t *testing.T) {
	a, b := newKey(t), newKey(t)
	keys := map[string]ed25519.PublicKey{
		"rec-1": a.Public().(ed25519.PublicKey),
		"rec-2": b.Public().(ed25519.PublicKey),
	}
	raw := rawOf(t, sampleFile())
	bad := sign(t, b, "rec-2", raw)
	bad.Sig[0] ^= 0xff
	_, err := Verify(raw, []Signature{sign(t, a, "rec-1", raw), bad}, keys, DefaultThreshold)
	wantErr(t, err, ErrBadSignature)
}

func TestG3Recfile_VerifyRefusesTamperedFile(t *testing.T) {
	a, b := newKey(t), newKey(t)
	keys := map[string]ed25519.PublicKey{
		"rec-1": a.Public().(ed25519.PublicKey),
		"rec-2": b.Public().(ed25519.PublicKey),
	}
	f := sampleFile()
	f.Items[1].Title = "A different title"
	raw := rawOf(t, f)
	sigs := []Signature{sign(t, a, "rec-1", rawOf(t, sampleFile())), sign(t, b, "rec-2", rawOf(t, sampleFile()))}
	_, err := Verify(raw, sigs, keys, DefaultThreshold)
	wantErr(t, err, ErrBadSignature)
}

func TestG3Recfile_VerifyRefusesReleaseKeySet(t *testing.T) {
	a := newKey(t)
	release := newKey(t)
	recKeys := map[string]ed25519.PublicKey{
		"rec-1": a.Public().(ed25519.PublicKey),
		"rec-2": pubOf(t),
	}
	raw := rawOf(t, sampleFile())
	sigs := []Signature{sign(t, release, "release-1", raw)}
	_, err := Verify(raw, sigs, recKeys, DefaultThreshold)
	wantErr(t, err, ErrUnknownKey)
}

func TestG3Recfile_VerifyRefusesReleaseDomainPreimage(t *testing.T) {
	shared := newKey(t)
	recKeys := map[string]ed25519.PublicKey{
		"rec-1": shared.Public().(ed25519.PublicKey),
		"rec-2": pubOf(t),
	}
	raw := rawOf(t, sampleFile())
	other := make([]byte, 0, len("handyswarm-release-v1")+1+len(raw))
	other = append(other, "handyswarm-release-v1"...)
	other = append(other, 0x00)
	other = append(other, raw...)
	sigs := []Signature{{KeyID: "rec-1", Sig: ed25519.Sign(shared, other)}}
	_, err := Verify(raw, sigs, recKeys, DefaultThreshold)
	wantErr(t, err, ErrBadSignature)
}

func TestG3Recfile_VerifyRefusesTooFewSignatures(t *testing.T) {
	a, b := newKey(t), newKey(t)
	keys := map[string]ed25519.PublicKey{
		"rec-1": a.Public().(ed25519.PublicKey),
		"rec-2": b.Public().(ed25519.PublicKey),
		"rec-3": pubOf(t),
	}
	raw := rawOf(t, sampleFile())
	sigs := []Signature{sign(t, a, "rec-1", raw)}
	_, err := Verify(raw, sigs, keys, DefaultThreshold)
	wantErr(t, err, ErrTooFewSignatures)
}

func TestG3Recfile_VerifyCountsDuplicateKeysOnce(t *testing.T) {
	a := newKey(t)
	keys := map[string]ed25519.PublicKey{
		"rec-1": a.Public().(ed25519.PublicKey),
		"rec-2": pubOf(t),
	}
	raw := rawOf(t, sampleFile())
	s := sign(t, a, "rec-1", raw)
	_, err := Verify(raw, []Signature{s, s}, keys, DefaultThreshold)
	wantErr(t, err, ErrTooFewSignatures)
}

func TestG3Recfile_VerifyRefusesWeakThreshold(t *testing.T) {
	a := newKey(t)
	keys := map[string]ed25519.PublicKey{"rec-1": a.Public().(ed25519.PublicKey)}
	raw := rawOf(t, sampleFile())
	sigs := []Signature{sign(t, a, "rec-1", raw)}
	_, err := Verify(raw, sigs, keys, 1)
	wantErr(t, err, ErrWeakThreshold)
}

func TestG3Recfile_VerifyRefusesThresholdAboveKeyCount(t *testing.T) {
	a := newKey(t)
	keys := map[string]ed25519.PublicKey{"rec-1": a.Public().(ed25519.PublicKey)}
	raw := rawOf(t, sampleFile())
	sigs := []Signature{sign(t, a, "rec-1", raw)}
	_, err := Verify(raw, sigs, keys, 3)
	wantErr(t, err, ErrBadThreshold)
}

func TestG3Recfile_VerifyRefusesNoSignatures(t *testing.T) {
	keys := map[string]ed25519.PublicKey{
		"rec-1": pubOf(t),
		"rec-2": pubOf(t),
	}
	_, err := Verify(rawOf(t, sampleFile()), nil, keys, DefaultThreshold)
	wantErr(t, err, ErrNoSignatures)
}

func TestG3Recfile_VerifyRefusesNoKeys(t *testing.T) {
	raw := rawOf(t, sampleFile())
	_, err := Verify(raw, nil, map[string]ed25519.PublicKey{}, MinThreshold)
	wantErr(t, err, ErrNoKeys)
}

func TestG3Recfile_VerifyRefusesBadKeyLength(t *testing.T) {
	a := newKey(t)
	keys := map[string]ed25519.PublicKey{
		"rec-1": []byte("short"),
		"rec-2": pubOf(t),
	}
	raw := rawOf(t, sampleFile())
	sigs := []Signature{sign(t, a, "rec-1", raw)}
	_, err := Verify(raw, sigs, keys, DefaultThreshold)
	wantErr(t, err, ErrBadKeyLength)
}

func TestG3Recfile_VerifyRefusesEmptySignature(t *testing.T) {
	a := newKey(t)
	keys := map[string]ed25519.PublicKey{
		"rec-1": a.Public().(ed25519.PublicKey),
		"rec-2": pubOf(t),
	}
	raw := rawOf(t, sampleFile())
	_, err := Verify(raw, []Signature{{KeyID: "rec-1", Sig: nil}}, keys, DefaultThreshold)
	wantErr(t, err, ErrBadSignature)
}

func TestG3Recfile_VerifyRefusesUnparsableFile(t *testing.T) {
	a := newKey(t)
	keys := map[string]ed25519.PublicKey{
		"rec-1": a.Public().(ed25519.PublicKey),
		"rec-2": pubOf(t),
	}
	raw := []byte(`{"format_version":"9"}`)
	_, err := Verify(raw, []Signature{sign(t, a, "rec-1", raw)}, keys, DefaultThreshold)
	wantErr(t, err, ErrBadFormatVersion)
}

func TestG3Recfile_ComparableMatchesVersions(t *testing.T) {
	a := sampleFile()
	b := sampleFile()
	b.Issue = 8
	if !Comparable(a, b) {
		t.Fatal("files with the same versions must be comparable")
	}
}

func TestG3Recfile_ComparableRefusesSuiteMismatch(t *testing.T) {
	a := sampleFile()
	b := sampleFile()
	b.SuiteVersion = "suite-2"
	if Comparable(a, b) {
		t.Fatal("a different suite version is not comparable")
	}
}

func TestG3Recfile_ComparableRefusesCategoryListMismatch(t *testing.T) {
	a := sampleFile()
	b := sampleFile()
	b.CategoryListVersion = "cats-2"
	if Comparable(a, b) {
		t.Fatal("a different category list is not comparable")
	}
}

func TestG3Recfile_ComparableRefusesEmptyVersions(t *testing.T) {
	a := sampleFile()
	b := sampleFile()
	b.SuiteVersion = ""
	if Comparable(a, b) {
		t.Fatal("an empty suite version is not comparable")
	}
	b = sampleFile()
	b.CategoryListVersion = ""
	if Comparable(a, b) {
		t.Fatal("an empty category list version is not comparable")
	}
}

func TestG3Recfile_RenderDeterministic(t *testing.T) {
	f := sampleFile()
	first := Render(f)
	second := Render(f)
	if first != second {
		t.Fatal("the same file rendered twice differently")
	}
	if !strings.Contains(first, "issue: 7") || !strings.Contains(first, "items: 3") {
		t.Fatalf("render is missing the header:\n%s", first)
	}
	if !strings.Contains(first, "model sha256: "+testSHA) {
		t.Fatalf("render is missing the model digest:\n%s", first)
	}
}

func TestG3Recfile_RenderOrderIndependent(t *testing.T) {
	a := sampleFile()
	b := sampleFile()
	b.Items = []Item{a.Items[2], a.Items[0], a.Items[1]}
	if Render(a) != Render(b) {
		t.Fatal("the same items in a different order rendered differently")
	}
}

func TestG3Recfile_RenderEscapesNewlines(t *testing.T) {
	f := sampleFile()
	f.Items[1].Body = "one\ntwo\rthree"
	out := Render(f)
	if !strings.Contains(out, `one\ntwo\rthree`) {
		t.Fatalf("newlines are not escaped:\n%s", out)
	}
	plain := sampleFile()
	plain.Items[1].Body = "one\ntwo\rthree"
	if Render(f) != Render(plain) {
		t.Fatal("render is not stable for the same input")
	}
}

func TestG3Recfile_RenderEmptyItems(t *testing.T) {
	f := sampleFile()
	f.Items = nil
	out := Render(f)
	if !strings.Contains(out, "items: 0") {
		t.Fatalf("render is missing the item count:\n%s", out)
	}
	if strings.Contains(out, "-- item ") {
		t.Fatalf("render carries an item block:\n%s", out)
	}
}
