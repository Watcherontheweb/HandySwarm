package voice

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTinyASRWarmTiming(t *testing.T) {
	dir := os.Getenv("TINYASR_TEST_DIR")
	wavs := os.Getenv("TINYASR_TEST_WAVS")
	if dir == "" || wavs == "" {
		t.Skip("not set")
	}
	eng := NewTinyASR(dir)
	list := strings.Split(wavs, ",")
	b, _ := os.ReadFile(list[0])
	t0 := time.Now()
	_, err := eng.TranscribeAudio(context.Background(), b, "en")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("first call (includes model load): %v", time.Since(t0).Round(time.Millisecond))
	var total float64
	for _, w := range list {
		b, _ := os.ReadFile(w)
		res, err := eng.TranscribeAudio(context.Background(), b, "en")
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("warm %s: %d ms", filepath.Base(w), res.DurationMs)
		total += float64(res.DurationMs)
	}
	t.Logf("warm total ms %.0f", total)
}
