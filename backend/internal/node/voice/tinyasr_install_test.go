package voice

import (
	"context"
	"os"
	"testing"
)

func TestTinyASRInstallDownload(t *testing.T) {
	dir := os.Getenv("TINYASR_INSTALL_DIR")
	if dir == "" {
		t.Skip("TINYASR_INSTALL_DIR not set")
	}
	eng := NewTinyASR(dir)
	if err := eng.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	st := eng.Status()
	t.Logf("installed=%v bytes=%d", st.Installed, st.ModelBytes)
	if !st.Installed {
		t.Fatal("not installed after download")
	}
	sample := os.Getenv("TINYASR_SAMPLE_WAV")
	if sample == "" {
		t.Skip("TINYASR_SAMPLE_WAV not set")
	}
	b, err := os.ReadFile(sample)
	if err != nil {
		t.Fatal(err)
	}
	res, err := eng.TranscribeAudio(context.Background(), b, "en")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("text=%q", res.Text)
}
