package modelsrc

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type hfFake struct {
	body   map[string]string
	err    error
	urls   []string
	header []map[string]string
}

func (f *hfFake) Get(_ context.Context, u string, h map[string]string) ([]byte, error) {
	f.urls = append(f.urls, u)
	f.header = append(f.header, h)
	if f.err != nil {
		return nil, f.err
	}
	for prefix, b := range f.body {
		if strings.HasPrefix(u, prefix) {
			return []byte(b), nil
		}
	}
	return nil, errors.New("not found")
}

const hfSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

const hfModelJSON = `{"id":"org-a/chat-model","cardData":{"license":"apache-2.0"},"siblings":[
{"rfilename":"config.json","size":120},
{"rfilename":"model.safetensors","size":1,"lfs":{"sha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","size":4096}},
{"rfilename":"../escape.bin","size":5},
{"rfilename":"bad.bin","size":7,"lfs":{"sha256":"not-a-hash","size":7}}]}`

func hfNew(token string) (*HFSource, *hfFake) {
	f := &hfFake{body: map[string]string{
		hfBase + "/api/models?": `[{"id":"org-a/chat-model"},{"id":"../bad"},{"id":"<b>x</b>"}]`,
		hfBase + "/api/models/": hfModelJSON,
	}}
	return NewHFSource(f, token), f
}

func TestG8HF_SearchBuildsEscapedURLAndFiltersIDs(t *testing.T) {
	src, f := hfNew("")
	rs, err := src.Search(context.Background(), Query{Text: "chat model&x=1"})
	if err != nil {
		t.Fatal(err)
	}
	want := hfBase + "/api/models?search=chat+model%26x%3D1&limit=50"
	if f.urls[0] != want {
		t.Fatalf("url = %q, want %q", f.urls[0], want)
	}
	if len(rs) != 1 || rs[0].ModelID != "org-a/chat-model" {
		t.Fatalf("results = %+v", rs)
	}
	if src.ID() != "huggingface" {
		t.Fatal("id")
	}
}

func TestG8HF_DetailsMapsSiblings(t *testing.T) {
	src, f := hfNew("")
	d, err := src.Details(context.Background(), "org-a/chat-model")
	if err != nil {
		t.Fatal(err)
	}
	if f.urls[0] != hfBase+"/api/models/org-a/chat-model?blobs=true" {
		t.Fatalf("url %q", f.urls[0])
	}
	if d.Licence != "apache-2.0" || len(d.Files) != 3 {
		t.Fatalf("details = %+v", d)
	}
	if d.Files[0].Name != "config.json" || d.Files[0].SizeBytes != 120 || d.Files[0].SHA256 != "" {
		t.Fatalf("file 0 = %+v", d.Files[0])
	}
	if d.Files[1].SHA256 != hfSHA || d.Files[1].SizeBytes != 4096 {
		t.Fatalf("file 1 = %+v", d.Files[1])
	}
	if d.Files[2].SHA256 != "" {
		t.Fatalf("malformed hash kept: %+v", d.Files[2])
	}
}

func TestG8HF_LicenceUnknownWhenMissing(t *testing.T) {
	f := &hfFake{body: map[string]string{hfBase: `{"id":"m","siblings":[]}`}}
	d, err := NewHFSource(f, "").Details(context.Background(), "m")
	if err != nil || d.Licence != "unknown" {
		t.Fatalf("d=%+v err=%v", d, err)
	}
}

func TestG8HF_PlanWithAndWithoutHash(t *testing.T) {
	src, _ := hfNew("")
	p, err := src.Plan(context.Background(), "org-a/chat-model", "model.safetensors")
	if err != nil {
		t.Fatal(err)
	}
	if p.URL != hfBase+"/org-a/chat-model/resolve/main/model.safetensors" || p.ExpectedSHA256 != hfSHA || p.Unverified || p.SizeBytes != 4096 {
		t.Fatalf("plan = %+v", p)
	}
	p, err = src.Plan(context.Background(), "org-a/chat-model", "config.json")
	if err != nil || !p.Unverified || p.ExpectedSHA256 != "" {
		t.Fatalf("plan = %+v err=%v", p, err)
	}
	if _, err := src.Plan(context.Background(), "org-a/chat-model", "missing.bin"); !errors.Is(err, ErrHFNoFile) {
		t.Fatalf("missing file err = %v", err)
	}
}

func TestG8HF_RefusesBadIDsAndFileNames(t *testing.T) {
	src, f := hfNew("")
	for _, id := range []string{"", "../x", "a/b/c", "a b", "/abs", "a/..", "-x"} {
		if _, err := src.Details(context.Background(), id); !errors.Is(err, ErrHFModelID) {
			t.Errorf("Details(%q) err = %v", id, err)
		}
		if _, err := src.Plan(context.Background(), id, "f"); !errors.Is(err, ErrHFModelID) {
			t.Errorf("Plan(%q) err = %v", id, err)
		}
	}
	for _, name := range []string{"", "/etc/x", "a/../b", "..", "a\\b", "a\x00b"} {
		if _, err := src.Plan(context.Background(), "org-a/chat-model", name); !errors.Is(err, ErrHFFileName) {
			t.Errorf("Plan file %q err = %v", name, err)
		}
	}
	if len(f.urls) != 0 {
		t.Fatalf("refused requests still fetched: %v", f.urls)
	}
}

func TestG8HF_TokenOnlyInHeader(t *testing.T) {
	const tok = "hf-test-token-123"
	src, f := hfNew(tok)
	p, err := src.Plan(context.Background(), "org-a/chat-model", "model.safetensors")
	if err != nil {
		t.Fatal(err)
	}
	if f.header[0]["Authorization"] != "Bearer "+tok {
		t.Fatalf("header = %v", f.header[0])
	}
	if strings.Contains(p.URL, tok) || strings.Contains(f.urls[0], tok) {
		t.Fatal("token leaked into a URL or plan")
	}
	f.err = errors.New("dial failed for Bearer " + tok)
	_, err = src.Details(context.Background(), "org-a/chat-model")
	if !errors.Is(err, ErrHFFetch) || strings.Contains(err.Error(), tok) {
		t.Fatalf("fetch error leaks or is unwrapped: %v", err)
	}
	src2, f2 := hfNew("")
	if _, err := src2.Details(context.Background(), "org-a/chat-model"); err != nil {
		t.Fatal(err)
	}
	if _, ok := f2.header[0]["Authorization"]; ok {
		t.Fatal("no token configured but an Authorization header was sent")
	}
}

func TestG8HF_BadRepliesAndNoFetcher(t *testing.T) {
	f := &hfFake{body: map[string]string{hfBase: "{not json"}}
	src := NewHFSource(f, "")
	if _, err := src.Search(context.Background(), Query{Text: "x"}); !errors.Is(err, ErrHFReply) {
		t.Fatalf("search err = %v", err)
	}
	if _, err := src.Details(context.Background(), "m"); !errors.Is(err, ErrHFReply) {
		t.Fatalf("details err = %v", err)
	}
	if _, err := src.Plan(context.Background(), "m", "f"); !errors.Is(err, ErrHFReply) {
		t.Fatalf("plan err = %v", err)
	}
	f.err = errors.New("down")
	if _, err := src.Search(context.Background(), Query{Text: "x"}); !errors.Is(err, ErrHFFetch) {
		t.Fatalf("search fetch err = %v", err)
	}
	if _, err := NewHFSource(nil, "").Search(context.Background(), Query{}); !errors.Is(err, ErrHFNoFetcher) {
		t.Fatalf("nil fetcher err = %v", err)
	}
}

func TestG8HF_PlanEscapesPathSegments(t *testing.T) {
	f := &hfFake{body: map[string]string{hfBase: `{"id":"m","siblings":[{"rfilename":"sub dir/my file.gguf","size":3}]}`}}
	p, err := NewHFSource(f, "").Plan(context.Background(), "m", "sub dir/my file.gguf")
	if err != nil {
		t.Fatal(err)
	}
	if p.URL != hfBase+"/m/resolve/main/sub%20dir/my%20file.gguf" {
		t.Fatalf("url %q", p.URL)
	}
}

func TestG8HF_RegistersAsSource(t *testing.T) {
	var _ Source = NewHFSource(nil, "")
	r := NewRegistry()
	if err := r.Register(NewHFSource(nil, "")); err != nil {
		t.Fatal(err)
	}
}
