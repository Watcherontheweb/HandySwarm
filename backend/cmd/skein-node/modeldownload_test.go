package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"skeinworks/shim/internal/node/modelsrc"
)

func testGGUF() []byte {
	b := make([]byte, 4096)
	copy(b, "GGUF")
	binary.LittleEndian.PutUint32(b[4:8], 3)
	return b
}

func testDownloadFlow(t *testing.T) *modelFlow {
	t.Helper()
	m, err := openModelWiring(modelConfig{Dir: t.TempDir() + "/models"})
	if err != nil {
		t.Fatal(err)
	}
	m.fetchPolicy = modelsrc.FetchPolicy{DirectSigned: true}
	f := m.flow()
	t.Cleanup(f.close)
	return f
}

func waitModelDownload(t *testing.T, f *modelFlow, id string) modelDownload {
	t.Helper()
	f.mu.Lock()
	a := f.active[id]
	f.mu.Unlock()
	if a != nil {
		select {
		case <-a.done:
		case <-time.After(10 * time.Second):
			t.Fatal("download did not finish")
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return *f.jobs[id]
}

func newTestDownload(f *modelFlow, url string, body []byte) *modelDownload {
	sum := sha256.Sum256(body)
	j := &modelDownload{ID: modelRandomID(), ModelID: "test", Source: "huggingface", File: "test.gguf",
		URL: url, Size: int64(len(body)), SHA256: hex.EncodeToString(sum[:]), License: "mit", Status: "paused"}
	f.mu.Lock()
	f.jobs[j.ID] = j
	f.mu.Unlock()
	return j
}

func launchTestDownload(t *testing.T, f *modelFlow, j *modelDownload) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.launchLocked(j); err != nil {
		t.Fatal(err)
	}
}

func TestModelDownloadPauseRestartResume(t *testing.T) {
	body := testGGUF()
	var requests atomic.Int32
	ranges := make(chan string, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			w.Header().Set("Content-Length", fmt.Sprint(len(body)))
			_, _ = w.Write(body[:1024])
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		ranges <- r.Header.Get("Range")
		w.Header().Set("Content-Range", fmt.Sprintf("bytes 1024-%d/%d", len(body)-1, len(body)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(body[1024:])
	}))
	defer srv.Close()
	f := testDownloadFlow(t)
	f.client = func(string) (*http.Client, error) { return &http.Client{Transport: &http.Transport{}}, nil }
	j := newTestDownload(f, srv.URL, body)
	launchTestDownload(t, f, j)
	deadline := time.Now().Add(5 * time.Second)
	for {
		f.mu.Lock()
		n := j.Received
		f.mu.Unlock()
		if n == 1024 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no download progress")
		}
		time.Sleep(10 * time.Millisecond)
	}
	rec := httptest.NewRecorder()
	f.handleDownloadAction(rec, j.ID, "pause")
	if got := waitModelDownload(t, f, j.ID); got.Status != "paused" {
		t.Fatalf("after pause: %+v", got)
	}

	// Reopen persisted state as if the process had stopped mid-download.
	j.Status = "downloading"
	f.mu.Lock()
	if err := f.saveLocked(); err != nil {
		t.Fatal(err)
	}
	f.mu.Unlock()
	m2 := &modelWiring{dir: f.m.dir, quarantineDir: f.m.quarantineDir, fetchPolicy: modelsrc.FetchPolicy{DirectSigned: true}}
	f2 := m2.flow()
	defer func() {
		if !f2.closed {
			f2.close()
		}
	}()
	f2.client = f.client
	if got := f2.jobs[j.ID]; got.Status != "paused" || got.Received != 1024 {
		t.Fatalf("after restart: %+v", got)
	}
	if requests.Load() != 1 {
		t.Fatal("restart started a download without a request")
	}
	j2 := f2.jobs[j.ID]
	launchTestDownload(t, f2, j2)
	got := waitModelDownload(t, f2, j.ID)
	if got.Status != "verified" {
		t.Fatalf("after resume: %+v", got)
	}
	if rg := <-ranges; rg != "bytes=1024-" {
		t.Fatalf("resume range = %q", rg)
	}
	if err := modelScanGGUF(context.Background(), f2.final(j2), j2.SHA256); err != nil {
		t.Fatal(err)
	}
}

func TestModelDownloadChecksumMismatchAndCancel(t *testing.T) {
	body := testGGUF()
	bad := append([]byte(nil), body...)
	bad[100] = 1
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bad)
	}))
	defer srv.Close()
	f := testDownloadFlow(t)
	f.client = func(string) (*http.Client, error) { return &http.Client{}, nil }
	j := newTestDownload(f, srv.URL, body)
	launchTestDownload(t, f, j)
	got := waitModelDownload(t, f, j.ID)
	if got.Status != "quarantined" || !strings.Contains(got.Error, "checksum") {
		t.Fatalf("mismatch: %+v", got)
	}
	if _, err := os.Stat(f.final(j)); !os.IsNotExist(err) {
		t.Fatal("mismatched file became available")
	}
	k := newTestDownload(f, srv.URL, body)
	rec := httptest.NewRecorder()
	f.handleDownloadAction(rec, k.ID, "cancel")
	var out modelDownload
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Status != "cancelled" {
		t.Fatalf("cancel: %s", rec.Body.String())
	}
	rec = httptest.NewRecorder()
	f.handleDownloadAction(rec, k.ID, "resume")
	if rec.Code != http.StatusConflict {
		t.Fatalf("resume cancelled = %d", rec.Code)
	}
}

type testModelMetadata struct{ license string }

func (m testModelMetadata) Fetch(_ context.Context, raw string) ([]byte, error) {
	if !strings.Contains(raw, "-GGUF?") {
		return []byte("{\"sha\":\"1111111111111111111111111111111111111111\",\"cardData\":{\"license\":\"apache-2.0\"},\"siblings\":[]}"), nil
	}
	body := testGGUF()
	sum := sha256.Sum256(body)
	return json.Marshal(map[string]any{
		"sha": strings.Repeat("2", 40), "cardData": map[string]string{"license": m.license},
		"siblings": []any{map[string]any{"rfilename": "test-q4_k_m.gguf", "size": len(body),
			"lfs": map[string]any{"sha256": hex.EncodeToString(sum[:]), "size": len(body)}}},
	})
}

func TestModelDownloadPreviewAndTorFailure(t *testing.T) {
	f := testDownloadFlow(t)
	f.metadata = testModelMetadata{license: "apache-2.0"}
	p, err := f.buildPreview(context.Background(), "qwen2.5-coder-1.5b-instruct-q4_k_m", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Problems) != 0 || len(p.Files) != 1 || !strings.Contains(p.Files[0].URL, strings.Repeat("2", 40)) {
		t.Fatalf("preview: %+v", p)
	}
	if len(f.list()) != 0 {
		t.Fatal("preview started a download")
	}
	f.metadata = testModelMetadata{license: ""}
	p, err = f.buildPreview(context.Background(), "qwen2.5-coder-1.5b-instruct-q4_k_m", "", "")
	if err != nil || len(p.Problems) == 0 {
		t.Fatalf("missing license accepted: %+v %v", p, err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("Tor failure sent a direct request")
	}))
	defer srv.Close()
	f.metadata = nil
	f.m.fetchPolicy = modelsrc.DefaultFetchPolicy()
	closed := httptest.NewServer(http.NotFoundHandler())
	addr := strings.TrimPrefix(closed.URL, "http://")
	closed.Close()
	t.Setenv("HANDYSWARM_TOR_SOCKS", addr)
	f.client = func(route string) (*http.Client, error) {
		if route != "tor" {
			t.Error("selected a route other than Tor")
		}
		return modelHTTPClient(route)
	}
	_, err = f.buildPreview(context.Background(), "qwen2.5-coder-1.5b-instruct-q4_k_m", "", "")
	if err == nil || !strings.Contains(err.Error(), "Tor") {
		t.Fatalf("Tor failure: %v", err)
	}
}
