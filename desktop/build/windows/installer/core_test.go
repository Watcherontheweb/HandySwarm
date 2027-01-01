package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestInstallPayloadExtractsAndPreservesConfig(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "settings.json")

	buf := bytes.Buffer{}
	w := zip.NewWriter(&buf)
	f, err := w.Create("engine")
	if err != nil {
		t.Fatal()
	}
	if _, err := f.Write([]byte("binary")); err != nil {
		t.Fatal()
	}
	f2, err := w.Create("dist/index.html")
	if err != nil {
		t.Fatal()
	}
	if _, err := f2.Write([]byte("html")); err != nil {
		t.Fatal()
	}
	w.Close()
	payload := buf.Bytes()

	existing := `{"node":{"binary":"/old/engine","dist":"/old/dist"},"device_tier":"personal","background_mode":true,"quit_policy":"allowed","start_hidden":true}`
	if err := os.WriteFile(configPath, []byte(existing), 0o644); err != nil {
		t.Fatal()
	}

	if err := installPayload(payload, dir, configPath); err != nil {
		t.Fatal()
	}

	if _, err := os.Stat(filepath.Join(dir, "engine")); err != nil {
		t.Fatal()
	}
	if _, err := os.Stat(filepath.Join(dir, "dist", "index.html")); err != nil {
		t.Fatal()
	}

	got, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal()
	}
	if string(got) != existing {
		t.Fatal("existing config was overwritten")
	}

	fresh := filepath.Join(dir, "fresh", "desktop.json")
	if err := installPayload(payload, dir, fresh); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(fresh)
	if err != nil {
		t.Fatal(err)
	}
	var settings Settings
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatal(err)
	}
	if settings.Node.Binary != filepath.Join(dir, "handyswarm-engine.exe") || settings.BackgroundMode || settings.StartHidden {
		t.Fatalf("unexpected settings: %s", data)
	}
	for _, bad := range []string{"../outside", "/absolute", "C:/outside", "..\\outside"} {
		if validZipPath(bad) {
			t.Errorf("accepted unsafe path %q", bad)
		}
	}
}

func TestInstallerPreservesExistingVisibleStart(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "desktop.json")
	existing := []byte(`{"node":{},"background_mode":false,"start_hidden":false}`)
	if err := os.WriteFile(configPath, existing, 0o600); err != nil {
		t.Fatal(err)
	}
	buf := bytes.Buffer{}
	w := zip.NewWriter(&buf)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := installPayload(buf.Bytes(), dir, configPath); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(configPath)
	if err != nil || !bytes.Equal(got, existing) {
		t.Fatalf("upgrade changed existing settings: %s, %v", got, err)
	}
}

func TestInstallersHaveNoStartupChoice(t *testing.T) {
	for file, forbidden := range map[string][]string{
		"../handyswarm.nsi":      {"Run Headless", "SecHeadless", "/HEADLESS"},
		"../../linux/install.sh": {"--headless"},
	} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, word := range forbidden {
			if bytes.Contains(b, []byte(word)) {
				t.Errorf("%s still contains installer option %q", file, word)
			}
		}
	}
}
