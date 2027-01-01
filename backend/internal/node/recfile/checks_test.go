package recfile

import (
	"encoding/json"
	"errors"
	"testing"
)

const testModelHash = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"

func testModelRef() ModelRef {
	return ModelRef{
		Name:    "model-1",
		Size:    1 << 20,
		Source:  "https://models.example/model-1",
		Licence: "apache-2.0",
		SHA256:  testModelHash,
	}
}

func testFile(issue uint64, ref *ModelRef) File {
	return File{
		FormatVersion:       FormatVersion,
		SuiteVersion:        "3",
		CategoryListVersion: "2",
		Issue:               issue,
		Items:               []Item{{Kind: KindModel, Category: "chat", Title: "A model", Body: "Example.", Model: ref}},
	}
}

func testLocalVersions() LocalVersions {
	return LocalVersions{
		Format:              FormatVersion,
		SuiteVersion:        "3",
		CategoryListVersion: "2",
	}
}

func TestG10RecFile_CheckOk(t *testing.T) {
	ref := testModelRef()
	f := testFile(5, &ref)
	if err := Check(f, testLocalVersions(), 4); err != nil {
		t.Fatalf("Check refused a valid file: %v", err)
	}
}

func TestG10RecFile_UnknownFormatRefused(t *testing.T) {
	ref := testModelRef()
	f := testFile(5, &ref)
	f.FormatVersion = "2"
	err := Check(f, testLocalVersions(), 4)
	if !errors.Is(err, ErrUnknownFormat) {
		t.Fatalf("Check err = %v, want ErrUnknownFormat", err)
	}
}

func TestG10RecFile_StaleIssueRefused(t *testing.T) {
	ref := testModelRef()
	f := testFile(3, &ref)
	err := Check(f, testLocalVersions(), 4)
	if !errors.Is(err, ErrStaleIssue) {
		t.Fatalf("Check err = %v, want ErrStaleIssue", err)
	}
}

func TestG10RecFile_ReplayedIssueRefused(t *testing.T) {
	ref := testModelRef()
	f := testFile(4, &ref)
	err := Check(f, testLocalVersions(), 4)
	if !errors.Is(err, ErrStaleIssue) {
		t.Fatalf("Check err = %v, want ErrStaleIssue", err)
	}
}

func TestG10RecFile_BadModelHashRefused(t *testing.T) {
	ref := testModelRef()
	ref.SHA256 = "not-a-hash"
	f := testFile(5, &ref)
	err := Check(f, testLocalVersions(), 4)
	if !errors.Is(err, ErrBadModelRef) {
		t.Fatalf("Check err = %v, want ErrBadModelRef", err)
	}
}

func TestG10RecFile_ShortModelHashRefused(t *testing.T) {
	ref := testModelRef()
	ref.SHA256 = testModelHash[:63]
	f := testFile(5, &ref)
	err := Check(f, testLocalVersions(), 4)
	if !errors.Is(err, ErrBadModelRef) {
		t.Fatalf("Check err = %v, want ErrBadModelRef", err)
	}
}

func TestG10RecFile_NonHTTPSSourceRefused(t *testing.T) {
	ref := testModelRef()
	ref.Source = "http://models.example/model-1"
	f := testFile(5, &ref)
	err := Check(f, testLocalVersions(), 4)
	if !errors.Is(err, ErrBadModelRef) {
		t.Fatalf("Check err = %v, want ErrBadModelRef", err)
	}
}

func TestG10RecFile_SourceWithoutHostRefused(t *testing.T) {
	ref := testModelRef()
	ref.Source = "https:///model-1"
	f := testFile(5, &ref)
	err := Check(f, testLocalVersions(), 4)
	if !errors.Is(err, ErrBadModelRef) {
		t.Fatalf("Check err = %v, want ErrBadModelRef", err)
	}
}

func TestG10RecFile_VersionMismatchNotRefused(t *testing.T) {
	// A suite or category-list version mismatch is not a refusal: the items
	// are shown as not comparable instead, so the file still checks ok.
	ref := testModelRef()
	f := testFile(5, &ref)
	local := LocalVersions{
		Format:              FormatVersion,
		SuiteVersion:        "9",
		CategoryListVersion: "7",
	}
	if err := Check(f, local, 4); err != nil {
		t.Fatalf("Check refused a version-mismatched file: %v", err)
	}
}

func TestG10RecFile_ExtraFieldsCheckOk(t *testing.T) {
	// Unknown fields are ignored by Parse, so a file carrying fields this node
	// does not know still checks ok. The document is built from the file's own
	// encoding so only the extra field is new.
	ref := testModelRef()
	base := testFile(5, &ref)
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	doc["future_field"] = map[string]any{"anything": true}
	doc["items_extra"] = "ignored"
	next, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	f, err := Parse(next)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if f.Issue != base.Issue {
		t.Fatalf("Parse lost the issue: got %d, want %d", f.Issue, base.Issue)
	}
	if err := Check(f, testLocalVersions(), 4); err != nil {
		t.Fatalf("Check refused a file with extra fields: %v", err)
	}
}
