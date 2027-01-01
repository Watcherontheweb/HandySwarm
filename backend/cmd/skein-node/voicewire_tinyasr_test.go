package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/voice"
)

// TestVoiceWire_TinyASREngine posts WAV clips to /v1/voice/transcribe with the
// TinyASR engine selected, through the same handler the chat microphone uses.
// Runs only when TINYASR_TEST_DIR and TINYASR_TEST_WAVS are set.
func TestVoiceWire_TinyASREngine(t *testing.T) {
	dir := os.Getenv("TINYASR_TEST_DIR")
	wavs := os.Getenv("TINYASR_TEST_WAVS")
	if dir == "" || wavs == "" {
		t.Skip("TINYASR_TEST_DIR / TINYASR_TEST_WAVS not set")
	}
	vw := newVoiceTestHandler(t)
	vw.tiny = voice.NewTinyASR(dir)
	tiny := "tinyasr"
	if _, err := vw.store.Update(voice.ConfigPatch{STTEngine: &tiny}); err != nil {
		t.Fatal(err)
	}
	if got := vw.store.Get().STTEngine; got != "tinyasr" {
		t.Fatalf("config engine = %q", got)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/voice/tinyasr", nil)
	addVoicePoPHeaders(req, "s-owner", "good")
	vw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "\"installed\":true") {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}

	for _, w := range strings.Split(wavs, ",") {
		b, err := os.ReadFile(w)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/voice/transcribe", bytes.NewReader(b))
		req.Header.Set("Content-Type", "audio/wav")
		addVoicePoPHeaders(req, "s-owner", "good")
		vw.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d: %s", filepath.Base(w), rec.Code, rec.Body.String())
		}
		var res voice.TranscribeResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		t.Logf("RESULT\t%s\t%d\t%s", filepath.Base(w), res.DurationMs, res.Text)
		if res.Model != voice.TinyASRModelName || strings.TrimSpace(res.Text) == "" {
			t.Errorf("%s: unexpected result %+v", w, res)
		}
	}

	// WebM from a browser is refused clearly when it was not converted to WAV.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/voice/transcribe", bytes.NewReader([]byte{0x1a, 0x45, 0xdf, 0xa3, 0, 0, 0, 0, 0, 0, 0, 0}))
	req.Header.Set("Content-Type", "audio/webm")
	addVoicePoPHeaders(req, "s-owner", "good")
	vw.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("webm status %d: %s", rec.Code, rec.Body.String())
	}
}
