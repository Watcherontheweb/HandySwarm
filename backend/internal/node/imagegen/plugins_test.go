package imagegen

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var pngBytes = []byte("\x89PNG\r\n\x1a\nfake-image")

func b64png() string { return base64.StdEncoding.EncodeToString(pngBytes) }

func TestSDCppPluginAgainstRecordedResponses(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sdcpp/v1/capabilities":
			_, _ = w.Write([]byte(`{"version":"master"}`))
		case "/sdapi/v1/sd-models":
			_, _ = w.Write([]byte(`[{"title":"sd15-q4_0","model_name":"sd15-q4_0"}]`))
		case "/sdapi/v1/txt2img":
			_ = json.NewDecoder(r.Body).Decode(&got)
			_, _ = w.Write([]byte(`{"images":["` + b64png() + `"],"parameters":{},"info":""}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	b, err := NewBackend(Config{Plugin: "stable-diffusion.cpp", URL: srv.URL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	h, err := b.Health(context.Background())
	if err != nil || !h.OK {
		t.Fatalf("health: %+v %v", h, err)
	}
	models, err := b.Models(context.Background())
	if err != nil || len(models) != 1 || models[0].ID != "sd15-q4_0" {
		t.Fatalf("models: %+v %v", models, err)
	}
	seed := int64(42)
	img, err := b.Generate(context.Background(), Request{Prompt: "a red cube", NegativePrompt: "blur", Width: 512, Height: 512, Steps: 8, Seed: &seed})
	if err != nil {
		t.Fatal(err)
	}
	if string(img.Data) != string(pngBytes) || img.ContentType != "image/png" {
		t.Fatalf("image mismatch: %q %s", img.Data, img.ContentType)
	}
	if got["negative_prompt"] != "blur" || got["seed"].(float64) != 42 || got["steps"].(float64) != 8 {
		t.Fatalf("request not forwarded: %+v", got)
	}
}

func TestA1111PluginAuthAndModels(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "user" || p != "pw" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/sdapi/v1/options":
			_, _ = w.Write([]byte(`{"sd_model_checkpoint":"v1-5-pruned.ckpt"}`))
		case "/sdapi/v1/sd-models":
			_, _ = w.Write([]byte(`[{"title":"v1-5-pruned.ckpt [abc]","model_name":"v1-5-pruned"}]`))
		case "/sdapi/v1/txt2img":
			var in map[string]any
			_ = json.NewDecoder(r.Body).Decode(&in)
			ov, _ := in["override_settings"].(map[string]any)
			if ov == nil || ov["sd_model_checkpoint"] != "v1-5-pruned.ckpt [abc]" {
				t.Errorf("model override missing: %+v", in)
			}
			_, _ = w.Write([]byte(`{"images":["` + b64png() + `"],"info":"{\"seed\": 7}"}`))
		}
	}))
	defer srv.Close()
	bad, _ := NewBackend(Config{Plugin: "forge", URL: srv.URL}, nil)
	if h, err := bad.Health(context.Background()); err == nil || h.OK || !strings.Contains(err.Error(), "API key") {
		t.Fatalf("expected auth failure, got %+v %v", h, err)
	}
	b, _ := NewBackend(Config{Plugin: "a1111", URL: srv.URL, Username: "user", Password: "pw"}, nil)
	if h, err := b.Health(context.Background()); err != nil || !h.OK {
		t.Fatalf("health %+v %v", h, err)
	}
	if m, err := b.Models(context.Background()); err != nil || len(m) != 1 {
		t.Fatalf("models %+v %v", m, err)
	}
	img, err := b.Generate(context.Background(), Request{Prompt: "cat", Model: "v1-5-pruned.ckpt [abc]"})
	if err != nil || img.Seed != 7 {
		t.Fatalf("generate %+v %v", img.Seed, err)
	}
}

func TestComfyUIPluginWorkflowHistoryView(t *testing.T) {
	var submitted map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/system_stats":
			_, _ = w.Write([]byte(`{"system":{"comfyui_version":"0.3.0"}}`))
		case r.URL.Path == "/models/checkpoints":
			_, _ = w.Write([]byte(`["sd_xl_base_1.0.safetensors"]`))
		case r.URL.Path == "/prompt":
			_ = json.NewDecoder(r.Body).Decode(&submitted)
			_, _ = w.Write([]byte(`{"prompt_id":"p1","number":1}`))
		case r.URL.Path == "/history/p1":
			_, _ = w.Write([]byte(`{"p1":{"outputs":{"9":{"images":[{"filename":"HandySwarm_00001_.png","subfolder":"","type":"output"}]}},"status":{"status_str":"success","completed":true}}}`))
		case r.URL.Path == "/view":
			if r.URL.Query().Get("filename") != "HandySwarm_00001_.png" {
				t.Errorf("bad view query %s", r.URL.RawQuery)
			}
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(pngBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	b, _ := NewBackend(Config{Plugin: "comfyui", URL: srv.URL}, nil)
	if h, err := b.Health(context.Background()); err != nil || h.Version != "0.3.0" {
		t.Fatalf("health %+v %v", h, err)
	}
	img, err := b.Generate(context.Background(), Request{Prompt: `a "quoted" fox`, Width: 768, Height: 512})
	if err != nil {
		t.Fatal(err)
	}
	if string(img.Data) != string(pngBytes) {
		t.Fatal("image mismatch")
	}
	wf := submitted["prompt"].(map[string]any)
	n6 := wf["6"].(map[string]any)["inputs"].(map[string]any)
	if n6["text"] != `a "quoted" fox` {
		t.Fatalf("prompt not escaped into workflow: %+v", n6)
	}
	n4 := wf["4"].(map[string]any)["inputs"].(map[string]any)
	if n4["ckpt_name"] != "sd_xl_base_1.0.safetensors" {
		t.Fatalf("checkpoint not chosen: %+v", n4)
	}
}

func TestInvokeAIPluginQueueAndImage(t *testing.T) {
	polls := 0
	var batch map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/app/version":
			_, _ = w.Write([]byte(`{"version":"6.0.0"}`))
		case r.URL.Path == "/api/v2/models/":
			_, _ = w.Write([]byte(`{"models":[{"key":"k1","hash":"blake3:abc","name":"sd15","base":"sd-1","type":"main"},{"key":"k2","hash":"h","name":"vae","base":"sd-1","type":"vae"}]}`))
		case r.URL.Path == "/api/v1/queue/default/enqueue_batch":
			_ = json.NewDecoder(r.Body).Decode(&batch)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"queue_id":"default","enqueued":1,"requested":1,"item_ids":[5]}`))
		case r.URL.Path == "/api/v1/queue/default/i/5":
			polls++
			if polls < 2 {
				_, _ = w.Write([]byte(`{"item_id":5,"status":"in_progress"}`))
				return
			}
			_, _ = w.Write([]byte(`{"item_id":5,"status":"completed","session":{"results":{"l2i":{"type":"image_output","image":{"image_name":"abc.png"}}}}}`))
		case r.URL.Path == "/api/v1/images/i/abc.png/full":
			_, _ = w.Write(pngBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	b, _ := NewBackend(Config{Plugin: "invokeai", URL: srv.URL}, nil)
	if h, err := b.Health(context.Background()); err != nil || h.Version != "6.0.0" {
		t.Fatalf("health %+v %v", h, err)
	}
	if m, _ := b.Models(context.Background()); len(m) != 1 || m[0].ID != "k1" {
		t.Fatalf("models %+v", m)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	img, err := b.Generate(ctx, Request{Prompt: "dog", NegativePrompt: "blurry"})
	if err != nil || string(img.Data) != string(pngBytes) {
		t.Fatalf("generate %v", err)
	}
	g := batch["batch"].(map[string]any)["graph"].(map[string]any)
	nodes := g["nodes"].(map[string]any)
	if nodes["model"].(map[string]any)["type"] != "main_model_loader" || nodes["pos"].(map[string]any)["prompt"] != "dog" {
		t.Fatalf("graph wrong: %+v", nodes)
	}
}

func TestPickFastAndBest(t *testing.T) {
	ws := []Worker{
		{ID: "quick", SecondsPerImage: 3, QualityTier: 1},
		{ID: "quality", SecondsPerImage: 40, QualityTier: 3},
	}
	if w, _ := Pick(QualityFast, ws, map[string]bool{}, map[string]int{}); w.ID != "quick" {
		t.Fatalf("fast picked %s", w.ID)
	}
	if w, _ := Pick(QualityBest, ws, map[string]bool{}, map[string]int{}); w.ID != "quality" {
		t.Fatalf("best picked %s", w.ID)
	}
	// fast skips a busy quick worker when the other finishes sooner overall
	if w, _ := Pick(QualityFast, ws, map[string]bool{"quick": true}, map[string]int{"quick": 20}); w.ID != "quality" {
		t.Fatalf("fast with long queue picked %s", w.ID)
	}
	if w, ok := Pick(QualityFast, ws[:1], nil, nil); !ok || w.ID != "quick" {
		t.Fatal("single worker")
	}
	if _, ok := Pick(QualityFast, nil, nil, nil); ok {
		t.Fatal("no workers")
	}
}

func TestNoModelMessageAndDefaultQuality(t *testing.T) {
	m := NewManager(t.TempDir())
	if m.Quality() != QualityAsk {
		t.Fatal("default should be fast")
	}
	_, err := m.Generate(context.Background(), Request{Prompt: "x"}, nil)
	if err == nil || !strings.HasPrefix(err.Error(), "No image model set up yet") {
		t.Fatalf("got %v", err)
	}
	if err := m.SetQuality("best"); err != nil || m.Quality() != "best" {
		t.Fatal("set best")
	}
	if err := m.SetQuality("slow"); err == nil {
		t.Fatal("bad quality accepted")
	}
}

func TestBestWaitsForBusyWorker(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sdcpp/v1/capabilities":
			_, _ = w.Write([]byte(`{}`))
		case "/sdapi/v1/txt2img":
			started <- struct{}{}
			<-release
			_, _ = w.Write([]byte(`{"images":["` + b64png() + `"]}`))
		}
	}))
	defer srv.Close()
	m := NewManager(t.TempDir())
	_ = m.SetQuality(QualityBest)
	if _, err := m.Put(Worker{ID: "best", Plugin: "sdcpp", URL: srv.URL, QualityTier: 3, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	done := make(chan Result, 1)
	go func() {
		r, err := m.Generate(context.Background(), Request{Prompt: "one"}, nil)
		if err != nil {
			t.Error(err)
		}
		done <- r
	}()
	<-started
	queued := make(chan Status, 1)
	go func() {
		r, err := m.Generate(context.Background(), Request{Prompt: "two"}, func(s Status) {
			if s.Phase == "queued" {
				queued <- s
			}
		})
		if err != nil {
			t.Error(err)
		}
		done <- r
	}()
	select {
	case s := <-queued:
		if s.Ahead != 1 {
			t.Fatalf("ahead %d", s.Ahead)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second request did not report waiting")
	}
	close(release)
	r1, r2 := <-done, <-done
	if !r1.Waited && !r2.Waited {
		t.Fatal("expected one request to have waited")
	}
	if r1.Path == "" {
		t.Fatal("image not saved")
	}
}

func TestValidateURLRejectsPublicHosts(t *testing.T) {
	for _, u := range []string{"http://8.8.8.8:8188", "https://example.com"} {
		if ValidateURL(u) == nil {
			t.Errorf("%s accepted", u)
		}
	}
	for _, u := range []string{"http://127.0.0.1:8368", "http://images.lan:8188", "http://localhost:7860"} {
		if ValidateURL(u) != nil {
			t.Errorf("%s rejected", u)
		}
	}
}
