package recfile

import (
	"encoding/json"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/modeldl"
	"skeinworks/shim/internal/node/recassist"
)

func inboxModel(name string) Item {
	return Item{Kind: KindModel, Category: "chat", Subtype: "chat:small", Title: "Try a smaller model for chat", Body: "example",
		Model: &ModelRef{Name: name, Size: 4 << 30, Source: "https://models.example/" + name, Licence: "example-licence-1", SHA256: strings.Repeat("a", 64)}}
}

func inboxTip(title string) Item {
	return Item{Kind: KindSetting, Category: "chat", Subtype: "chat:small", Title: title, Body: "example"}
}

func inboxFile(items ...Item) File {
	return File{FormatVersion: FormatVersion, SuiteVersion: "suite-1", CategoryListVersion: "cats-1", Issue: 7, Items: items}
}

func TestG10InboxModelItemIsAnUnapprovedRequest(t *testing.T) {
	got := ToInbox(inboxFile(inboxModel("test-model-a")), nil)
	if len(got) != 1 {
		t.Fatalf("want one item, got %d", len(got))
	}
	it := got[0]
	if it.Kind != recassist.KindModel || it.Request == nil {
		t.Fatalf("model item: %+v", it)
	}
	r := it.Request
	if r.Model != "test-model-a" || r.SizeBytes != 4<<30 || r.SourceURL != "https://models.example/test-model-a" || r.Licence != "example-licence-1" || r.SHA256 != strings.Repeat("a", 64) {
		t.Fatalf("request does not carry the file's model fields: %+v", r)
	}
	if r.Requester != modeldl.RequesterCommunity || r.IsUser() {
		t.Fatalf("requester %q", r.Requester)
	}
	if !strings.Contains(it.Evidence, NoteNeedsApproval) || it.Verified {
		t.Fatalf("not marked as needing a passkey approval: %q", it.Evidence)
	}
	if err := modeldl.Allowed(*r, nil, true); err == nil {
		t.Fatal("a community model request is allowed with no passkey approval")
	}
}

func TestG10InboxModelItemWithLocalResultPointsToLocalImport(t *testing.T) {
	got := ToInbox(inboxFile(inboxModel("test-model-a")), map[string]float64{"test-model-a": 0.9})
	if len(got) != 1 || !strings.Contains(got[0].Evidence, NoteLocalImport) {
		t.Fatalf("not pointed at a local import: %+v", got)
	}
}

func TestG10InboxMalformedModelItemDropped(t *testing.T) {
	bad := inboxModel("test-model-b")
	bad.Model.Source = "http://models.example/b"
	noRef := inboxModel("test-model-c")
	noRef.Model = nil
	if got := ToInbox(inboxFile(bad, noRef), nil); len(got) != 0 {
		t.Fatalf("malformed model items reached the inbox: %+v", got)
	}
}

func TestG10InboxTipCarriesLocalResult(t *testing.T) {
	tip := inboxTip("Lower the context window")
	got := ToInbox(inboxFile(tip), map[string]float64{LocalKey(tip): 1.25})
	if len(got) != 1 || got[0].Kind != recassist.KindTweak || !got[0].Verified {
		t.Fatalf("tip: %+v", got)
	}
	if v, ok := LocalResult(got[0]); !ok || v != 1.25 {
		t.Fatalf("local result %v %v, want 1.25", v, ok)
	}
}

func TestG10InboxTipWithoutLocalResultIsUntested(t *testing.T) {
	got := ToInbox(inboxFile(inboxTip("Lower the context window")), map[string]float64{"chat/chat:small/other": 2})
	if len(got) != 1 || got[0].Verified || !strings.HasSuffix(got[0].Evidence, NoteUntested) {
		t.Fatalf("tip not marked untested: %+v", got)
	}
	if _, ok := LocalResult(got[0]); ok {
		t.Fatal("an untested tip reads back a local result")
	}
}

func TestG10InboxSourceAndVersions(t *testing.T) {
	got := ToInbox(inboxFile(inboxModel("test-model-a"), inboxTip("Lower the context window"), Item{Kind: KindBuy, Title: "More memory", Body: "example"}), nil)
	if len(got) != 3 {
		t.Fatalf("want three items, got %d", len(got))
	}
	for _, it := range got {
		if it.Source != SourceCommunity || !strings.Contains(it.Versions, "suite-1") || !strings.Contains(it.Versions, "issue 7") {
			t.Fatalf("item %+v", it)
		}
		if err := recassist.Validate(it); err != nil {
			t.Fatalf("%q: %v", it.Title, err)
		}
	}
}

func TestG10InboxEvidenceAndSampleSizeComeFromTheFile(t *testing.T) {
	f := inboxFile(inboxModel("test-model-a"), inboxTip("Lower the context window"))
	raw, _ := json.Marshal(f)
	var doc map[string]any
	_ = json.Unmarshal(raw, &doc)
	items := doc["items"].([]any)
	items[0].(map[string]any)["evidence"] = "measured on 40 example nodes"
	items[0].(map[string]any)["sample_size"] = 40
	items[0].(map[string]any)["confidence"] = 0.8
	items[1].(map[string]any)["confidence"] = 7.0
	raw, _ = json.Marshal(doc)
	got, err := ToInboxRaw(raw, nil)
	if err != nil || len(got) != 2 {
		t.Fatalf("raw inbox: %v %+v", err, got)
	}
	if got[0].SampleSize != 40 || got[0].Confidence != 0.8 || !strings.HasPrefix(got[0].Evidence, "measured on 40 example nodes") {
		t.Fatalf("evidence not from the file: %+v", got[0])
	}
	if got[1].Confidence != 0 || got[1].SampleSize != 0 {
		t.Fatalf("an out-of-range confidence was kept: %+v", got[1])
	}
	if _, err := ToInboxRaw([]byte("{"), nil); err == nil {
		t.Fatal("a malformed file was mapped")
	}
}

func TestG10InboxNothingDownloads(t *testing.T) {
	// ToInbox has no network, fetcher or clock dependency: it is a pure
	// mapping. The only route to bytes is a modeldl request an approval or a
	// local import must clear, which the item carries but does not act on.
	got := ToInbox(inboxFile(inboxModel("test-model-a")), nil)
	if len(got) != 1 || got[0].Request == nil {
		t.Fatal("no request")
	}
	if err := modeldl.Allowed(*got[0].Request, &modeldl.Approval{}, true); err == nil {
		t.Fatal("an empty approval allows the download")
	}
}
