package modelbrowser

import (
	"context"
	"errors"
	"testing"

	"skeinworks/shim/internal/node/inventory"
	"skeinworks/shim/internal/node/modeldl"
	"skeinworks/shim/internal/node/modelsrc"
)

// fakeSource is a synthetic modelsrc.Source used by the tests.
type fakeSource struct {
	id      string
	results []modelsrc.Result
	details modelsrc.Details
	plan    modelsrc.Plan
	err     error
}

func (f fakeSource) ID() string { return f.id }

func (f fakeSource) Search(_ context.Context, _ modelsrc.Query) ([]modelsrc.Result, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.results, nil
}

func (f fakeSource) Details(_ context.Context, _ string) (modelsrc.Details, error) {
	if f.err != nil {
		return modelsrc.Details{}, f.err
	}
	return f.details, nil
}

func (f fakeSource) Plan(_ context.Context, _, _ string) (modelsrc.Plan, error) {
	if f.err != nil {
		return modelsrc.Plan{}, f.err
	}
	return f.plan, nil
}

func newBrowser(src modelsrc.Source, machines ...inventory.Record) *Browser {
	reg := modelsrc.NewRegistry()
	if src != nil {
		_ = reg.Register(src)
	}
	return &Browser{
		Registry: reg,
		Machines: func() []inventory.Record { return machines },
	}
}

func TestG3ModelBrowser_NoticeText(t *testing.T) {
	want := "HandySwarm provides no models. You choose the source and the file."
	if got := Notice(); got != want {
		t.Fatalf("Notice() = %q, want %q", got, want)
	}
}

func TestG3ModelBrowser_SearchPassesSanitized(t *testing.T) {
	src := fakeSource{
		id: "example",
		results: []modelsrc.Result{
			{ModelID: "model-a"},
			{ModelID: "model-b"},
		},
	}
	b := newBrowser(src)

	got, err := b.Search(context.Background(), "example", "demo")
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("Search returned %d results, want 2", len(got))
	}
	if got[0].ModelID != "model-a" || got[1].ModelID != "model-b" {
		t.Fatalf("Search results not passed through: %+v", got)
	}
}

func TestG3ModelBrowser_UnknownSourceRefused(t *testing.T) {
	b := newBrowser(fakeSource{id: "example"})
	ctx := context.Background()

	if _, err := b.Search(ctx, "missing", "q"); !errors.Is(err, ErrUnknownSource) {
		t.Fatalf("Search unknown source err = %v, want ErrUnknownSource", err)
	}
	if _, err := b.Details(ctx, "missing", "model-a"); !errors.Is(err, ErrUnknownSource) {
		t.Fatalf("Details unknown source err = %v, want ErrUnknownSource", err)
	}
	if _, err := b.RequestDownload(ctx, "missing", "model-a", "file.bin", modeldl.RequesterUser); !errors.Is(err, ErrUnknownSource) {
		t.Fatalf("RequestDownload unknown source err = %v, want ErrUnknownSource", err)
	}
}

func TestG3ModelBrowser_DetailsCarryFitAndLicence(t *testing.T) {
	src := fakeSource{
		id: "example",
		details: modelsrc.Details{
			ModelID: "model-a",
			Licence: "other",
			Files: []modelsrc.File{
				{Name: "weights.bin"},
			},
		},
	}
	machine := inventory.Record{Node: "model-host-1"}
	b := newBrowser(src, machine)

	d, err := b.Details(context.Background(), "example", "model-a")
	if err != nil {
		t.Fatalf("Details: %v", err)
	}
	if d.ModelID != "model-a" {
		t.Fatalf("Details ModelID = %q, want model-a", d.ModelID)
	}
	if len(d.Fits) == 0 {
		t.Fatalf("Details carried no fit hints")
	}
	if len(d.Warnings) == 0 {
		t.Fatalf("Details carried no licence warning")
	}
}

func TestG8ModelBrowser_RequestDownloadIsUnapprovedAndComplete(t *testing.T) {
	sha := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	src := fakeSource{
		id:      "example",
		details: modelsrc.Details{ModelID: "org-a/model-a", Licence: "apache-2.0"},
		plan:    modelsrc.Plan{URL: "https://models.example/org-a/model-a/w.gguf", SizeBytes: 4096, ExpectedSHA256: sha},
	}
	b := newBrowser(src)
	req, err := b.RequestDownload(context.Background(), "example", "org-a/model-a", "w.gguf", "user-1")
	if err != nil {
		t.Fatalf("RequestDownload: %v", err)
	}
	if req.Name != "org-a/model-a/w.gguf" || req.SizeBytes != 4096 || req.SHA256 != sha || req.Licence != "apache-2.0" || req.Unverified || req.Requester != "user-1" {
		t.Fatalf("request = %+v", req)
	}
	if err := modeldl.Approve(req, nil); err == nil {
		t.Fatal("a request approved without a passkey approval")
	}
}

func TestG8ModelBrowser_RequestDownloadUnverifiedAndUnknownLicence(t *testing.T) {
	src := fakeSource{
		id:      "example",
		details: modelsrc.Details{ModelID: "m"},
		plan:    modelsrc.Plan{URL: "https://models.example/m/w.bin", SizeBytes: 10},
	}
	req, err := newBrowser(src).RequestDownload(context.Background(), "example", "m", "w.bin", "user-1")
	if err != nil {
		t.Fatalf("RequestDownload: %v", err)
	}
	if !req.Unverified || req.Licence != "unknown" {
		t.Fatalf("request = %+v", req)
	}
}

func TestG8ModelBrowser_RequestDownloadRefusals(t *testing.T) {
	b := newBrowser(fakeSource{id: "example", err: errors.New("boom")})
	if _, err := b.RequestDownload(context.Background(), "example", "m", "f", "u"); err == nil {
		t.Fatal("source error swallowed")
	}
	if _, err := b.RequestDownload(context.Background(), "missing", "m", "f", "u"); !errors.Is(err, ErrUnknownSource) {
		t.Fatalf("unknown source err = %v", err)
	}
	bad := fakeSource{id: "example", details: modelsrc.Details{Licence: "mit"}, plan: modelsrc.Plan{URL: "http://models.example/x", SizeBytes: 1}}
	if _, err := newBrowser(bad).RequestDownload(context.Background(), "example", "m", "f", "u"); err == nil {
		t.Fatal("plain http source URL accepted")
	}
	if _, err := (&Browser{}).Search(context.Background(), "example", "q"); !errors.Is(err, ErrUnknownSource) {
		t.Fatalf("nil registry err = %v", err)
	}
}

func TestG8ModelBrowser_FitsAreKeyedByFile(t *testing.T) {
	src := fakeSource{id: "example", details: modelsrc.Details{ModelID: "m", Licence: "mit", Files: []modelsrc.File{{Name: "a.gguf", SizeBytes: 1 << 20}, {Name: "b.gguf", SizeBytes: 1 << 40}}}}
	d, err := newBrowser(src, inventory.Record{Label: "model-host-1", VRAMBytes: 8 << 30, RAMBytes: 16 << 30}).Details(context.Background(), "example", "m")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Fits) != 2 || len(d.Fits["a.gguf"]) != 1 || len(d.Fits["b.gguf"]) != 1 {
		t.Fatalf("fits = %+v", d.Fits)
	}
	if d.Fits["a.gguf"][0].Verdict == d.Fits["b.gguf"][0].Verdict {
		t.Fatalf("a small and a huge file got the same verdict: %+v", d.Fits)
	}
	if len(d.Warnings) != 0 {
		t.Fatalf("open licence warned: %v", d.Warnings)
	}
}
