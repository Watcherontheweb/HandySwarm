package engines

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestExpandedCatalog(t *testing.T) {
	want := map[string]string{
		"llama.cpp":  "http://127.0.0.1:8080",
		"magnitude":  "http://127.0.0.1:10100",
		"ollama":     "http://127.0.0.1:11434",
		"lmstudio":   "http://127.0.0.1:1234",
		"mlx":        "http://127.0.0.1:8080",
		"vllm":       "http://127.0.0.1:8000",
		"sglang":     "http://127.0.0.1:30000",
		"koboldcpp":  "http://127.0.0.1:5001",
		"jan":        "http://127.0.0.1:1337",
		"tabbyapi":   "http://127.0.0.1:5000",
		"openvino":   "http://127.0.0.1:8000",
		"gufo":       "http://127.0.0.1:8080",
		"tensorfold": "http://127.0.0.1:8080",
		"openrouter": "https://openrouter.ai/api/v1",
		"custom":     "",
	}
	cat := Catalog()
	if len(cat) != len(want) {
		t.Fatalf("catalog has %d entries, want %d", len(cat), len(want))
	}
	if cat[0].ID != IDLlamaCpp {
		t.Fatalf("first engine = %s", cat[0].ID)
	}
	for _, e := range cat {
		w, ok := want[e.ID]
		if !ok {
			t.Errorf("unexpected engine %s", e.ID)
		}
		if e.DefaultEndpoint != w {
			t.Errorf("%s default = %q want %q", e.ID, e.DefaultEndpoint, w)
		}
		if e.Bundled || e.APIPathPrefix != "/v1" || e.Description == "" {
			t.Errorf("bad metadata for %s: %+v", e.ID, e)
		}
	}
	if DefaultConfig().Selected != IDLlamaCpp {
		t.Fatal("llama.cpp must stay the default selection")
	}
	aliases := map[string]string{
		"lm-studio": "lmstudio", "lm_studio": "lmstudio", "LM Studio": "lmstudio",
		"mlx-lm": "mlx", "mlx_lm": "mlx", "exllama": "tabbyapi", "tabby": "tabbyapi",
		"kobold": "koboldcpp", "openvino-ms": "openvino", "openai-compatible": "custom",
		"Gufo": "gufo", "gufo-runtime": "gufo", "TensorFold": "tensorfold", "tensor-fold": "tensorfold",
	}
	for in, out := range aliases {
		if got := NormalizeID(in); got != out {
			t.Errorf("NormalizeID(%q) = %q want %q", in, got, out)
		}
	}
}

func TestSelectEveryPresetPersists(t *testing.T) {
	dir := t.TempDir()
	for _, e := range Catalog() {
		s, err := OpenStore(dir)
		if err != nil {
			t.Fatal(err)
		}
		id := e.ID
		if _, err := s.Update(Patch{Selected: &id}); err != nil {
			t.Fatalf("select %s: %v", id, err)
		}
		s2, _ := OpenStore(dir)
		if s2.Selected() != id {
			t.Fatalf("%s not persisted, got %s", id, s2.Selected())
		}
	}
}

func TestCustomEnginesAddEditRemoveDropin(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := s.PutCustom(CustomEngine{Name: "My Bridge", Endpoint: "http://localhost:9099/", Notes: "home bridge"})
	if err != nil {
		t.Fatal(err)
	}
	if saved.ID != "my-bridge" || saved.APIPathPrefix != "/v1" || saved.Endpoint != "http://localhost:9099" {
		t.Fatalf("saved = %+v", saved)
	}
	// edit
	if _, err := s.PutCustom(CustomEngine{ID: "my-bridge", Name: "My Bridge 2", Endpoint: "http://127.0.0.1:9098", APIPathPrefix: "/openai/v1"}); err != nil {
		t.Fatal(err)
	}
	sel := "my-bridge"
	if _, err := s.Update(Patch{Selected: &sel}); err != nil {
		t.Fatal(err)
	}

	// drop-in files
	dd := filepath.Join(dir, "custom")
	if err := os.MkdirAll(dd, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dd, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("lemonade.json", `{"id":"lemonade","name":"AMD Lemonade","endpoint":"http://127.0.0.1:8001"}`)
	write("evil.json", `{"id":"evil","name":"Evil","endpoint":"http://192.0.2.7:8001"}`)
	write("shell.json", `{"id":"shell","name":"Shell","endpoint":"http://127.0.0.1:8001;id"}`)
	write("builtin.json", `{"id":"ollama","name":"Fake","endpoint":"http://127.0.0.1:8001"}`)

	s2, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s2.Selected() != "my-bridge" {
		t.Fatalf("custom selection not persisted: %s", s2.Selected())
	}
	if e, ok := s2.Find("my-bridge"); !ok || e.Name != "My Bridge 2" || e.APIPathPrefix != "/openai/v1" || e.Source != "config" {
		t.Fatalf("edited custom = %+v %v", e, ok)
	}
	if e, ok := s2.Find("lemonade"); !ok || e.Source != "dropin" {
		t.Fatalf("drop-in missing: %+v %v", e, ok)
	}
	if _, ok := s2.Find("evil"); ok {
		t.Fatal("non-loopback drop-in accepted")
	}
	if _, ok := s2.Find("shell"); ok {
		t.Fatal("drop-in with shell characters accepted")
	}
	if len(s2.DropinProblems()) != 3 {
		t.Fatalf("dropin problems = %v", s2.DropinProblems())
	}
	if n := len(s2.Engines()); n != len(Catalog())+2 {
		t.Fatalf("engines = %d", n)
	}

	bad := []CustomEngine{
		{ID: "x1", Name: "x", Endpoint: "http://user:pw@127.0.0.1:1"},
		{ID: "x2", Name: "x", Endpoint: "https://127.0.0.1:1"},
		{ID: "ollama", Name: "x", Endpoint: "http://127.0.0.1:1"},
		{ID: "x4", Name: "x", Endpoint: "http://127.0.0.1:1", APIPathPrefix: "/../etc"},
		{ID: "x5", Name: "x", Endpoint: ""},
	}
	for _, b := range bad {
		if _, err := s2.PutCustom(b); err == nil {
			t.Errorf("accepted bad custom engine %+v", b)
		}
	}

	if err := s2.RemoveCustom("my-bridge"); err != nil {
		t.Fatal(err)
	}
	s3, _ := OpenStore(dir)
	if _, ok := s3.Find("my-bridge"); ok || s3.Selected() != IDLlamaCpp {
		t.Fatalf("remove failed: selected=%s", s3.Selected())
	}
	if err := s3.RemoveCustom("lemonade"); err == nil {
		t.Fatal("drop-in removed through app API")
	}
}

func TestProbeAllSharedPortAndUnset(t *testing.T) {
	var hits int
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/models", func(w http.ResponseWriter, r *http.Request) {
		hits++
		_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{{"id": "shared-model"}}})
	})
	mux.HandleFunc("/openai/v1/models", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{{"id": "prefixed"}}})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	start := time.Now()
	res := ProbeAll(context.Background(), []ProbeTarget{
		{ID: "llama.cpp", Endpoint: srv.URL},
		{ID: "mlx", Endpoint: srv.URL},
		{ID: "custom", Endpoint: ""},
		{ID: "bridge", Endpoint: srv.URL, Prefix: "/openai/v1"},
	})
	if time.Since(start) > 3*time.Second {
		t.Fatal("ProbeAll too slow")
	}
	if hits != 1 {
		t.Fatalf("shared address probed %d times, want 1", hits)
	}
	if !res[0].Reachable || len(res[0].SharedWith) != 1 || res[0].SharedWith[0] != "mlx" {
		t.Fatalf("llama probe = %+v", res[0])
	}
	if !res[1].Reachable || len(res[1].SharedWith) != 1 || res[1].SharedWith[0] != "llama.cpp" {
		t.Fatalf("mlx probe = %+v", res[1])
	}
	if res[2].Reachable || res[2].Error != "no address set" {
		t.Fatalf("unset custom = %+v", res[2])
	}
	if !res[3].Reachable || len(res[3].Models) != 1 || res[3].Models[0] != "prefixed" {
		t.Fatalf("prefixed probe = %+v", res[3])
	}
}
