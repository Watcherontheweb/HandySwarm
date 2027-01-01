package voice

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLocalVoiceFilesAreRemembered(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(t.TempDir(), "pirate.onnx")
	if err := os.WriteFile(src, []byte("model"), 0o600); err != nil {
		t.Fatal(err)
	}
	lv, err := AddLocalVoicePath(dir, src)
	if err != nil || lv.Name != "pirate.onnx" || lv.Path != src {
		t.Fatalf("path not recorded: %+v %v", lv, err)
	}
	if _, err := AddLocalVoicePath(dir, src); err != nil {
		t.Fatal(err)
	}
	up, err := SaveLocalVoiceCopy(dir, "../hero voice.wav", []byte("RIFF"))
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(up.Path) != filepath.Join(dir, "local-voices") {
		t.Fatalf("upload escaped voice folder: %s", up.Path)
	}
	list := LoadLocalVoices(dir)
	if len(list) != 2 {
		t.Fatalf("want 2 saved voices, got %+v", list)
	}
	if _, err := SaveLocalVoiceCopy(dir, "notes.txt", []byte("x")); err == nil {
		t.Fatal("text file accepted as a voice")
	}
	if _, err := AddLocalVoicePath(dir, "relative.wav"); err == nil {
		t.Fatal("relative path accepted")
	}
}

func TestParseVoiceListShapes(t *testing.T) {
	for _, body := range []string{
		"[\"af_heart\",\"am_michael\"]",
		"{\"voices\":[{\"id\":\"af_heart\"},{\"voice_id\":\"am_michael\"}]}",
		"{\"data\":[{\"name\":\"af_heart\"},{\"name\":\"am_michael\"}]}",
	} {
		got := parseVoiceList([]byte(body))
		if len(got) != 2 || got[0].Source != "server" {
			t.Fatalf("%s -> %+v", body, got)
		}
	}
}
