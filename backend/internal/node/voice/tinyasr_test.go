package voice

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestTinyASRTranscribesSamples runs only when TINYASR_TEST_DIR points at a
// directory holding en-ru-uk.tzf and silero_vad.onnx, and TINYASR_TEST_WAVS
// lists WAV files (comma-separated).
func TestTinyASRTranscribesSamples(t *testing.T) {
	dir := os.Getenv("TINYASR_TEST_DIR")
	wavs := os.Getenv("TINYASR_TEST_WAVS")
	if dir == "" || wavs == "" {
		t.Skip("TINYASR_TEST_DIR / TINYASR_TEST_WAVS not set")
	}
	eng := NewTinyASR(dir)
	if !eng.Installed() {
		t.Fatalf("models not installed in %s", dir)
	}
	for _, w := range strings.Split(wavs, ",") {
		b, err := os.ReadFile(w)
		if err != nil {
			t.Fatal(err)
		}
		res, err := eng.TranscribeAudio(context.Background(), b, "en")
		if err != nil {
			t.Fatalf("%s: %v", filepath.Base(w), err)
		}
		t.Logf("%s: %d ms lang=%s model=%s text=%q", filepath.Base(w), res.DurationMs, res.Language, res.Model, res.Text)
		if strings.TrimSpace(res.Text) == "" {
			t.Errorf("%s: empty transcript", w)
		}
	}
}

func TestDecodeWAVRejectsNonWAV(t *testing.T) {
	if _, err := DecodeWAVTo16kMono([]byte("not a wav file at all")); err == nil {
		t.Fatal("expected error for non-WAV input")
	}
}

func TestSTTEngineConfig(t *testing.T) {
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if got := st.Get().STTEngine; got != STTEngineWhisper {
		t.Fatalf("default engine = %q, want whisper", got)
	}
	tiny := "tinyasr"
	cfg, err := st.Update(ConfigPatch{STTEngine: &tiny})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.STTEngine != "tinyasr" {
		t.Fatalf("engine = %q", cfg.STTEngine)
	}
	bad := "other"
	if _, err := st.Update(ConfigPatch{STTEngine: &bad}); err == nil {
		t.Fatal("expected invalid engine to be rejected")
	}
	reopened, err := OpenStore(st.Dir())
	if err != nil {
		t.Fatal(err)
	}
	if reopened.Get().STTEngine != "tinyasr" {
		t.Fatalf("engine not persisted: %q", reopened.Get().STTEngine)
	}
}

func TestTinyASRNotInstalled(t *testing.T) {
	eng := NewTinyASR(t.TempDir())
	if eng.Installed() {
		t.Fatal("empty dir reported installed")
	}
	_, _, err := eng.TranscribePCM(context.Background(), make([]float32, 1600), "en")
	if err != ErrTinyASRNotInstalled {
		t.Fatalf("err = %v", err)
	}
}
