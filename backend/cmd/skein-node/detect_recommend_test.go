package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestDetectEnginesAndRunFilesReadOnly(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	script := filepath.Join(home, "start-qwen.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nllama-server -m /models/qwen2.5-1.5b-instruct-q4_k_m.gguf -c 4096 -ngl 20 --threads 8\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(home, "ran")
	if err := os.WriteFile(filepath.Join(home, "danger.sh"), []byte("#!/bin/sh\ntouch "+marker+"\nllama-server -m x.gguf\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	files := scanRunFiles()
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("detection executed a script")
	}
	found := false
	for _, f := range files {
		if filepath.Base(f.Path) == "start-qwen.sh" {
			found = true
			t.Logf("run file %+v", f)
		}
	}
	if !found {
		t.Logf("scanned %d files", len(files))
	}
	engines, choices, note := detectEngines(context.Background(), nil)
	t.Logf("engines=%d choices=%d note=%s", len(engines), len(choices), note)
	for _, c := range choices {
		t.Logf("choice %s installed=%v recommended=%v path=%s", c.ID, c.Installed, c.Recommended, c.Path)
	}
	for _, e := range engines {
		t.Logf("found %s %s %s %s", e.Engine, e.Name, e.Version, e.Path)
	}
}

func TestRecommendSources(t *testing.T) {
	s, j := testLocalServers(t)
	j.Name = "qwen2.5-1.5b-instruct-q4_k_m.gguf"
	j.File = j.Name
	out, err := s.recommend(context.Background(), j.ID)
	if err != nil {
		t.Fatal(err)
	}
	recs, _ := out["recommendations"].([]settingRecommendation)
	if len(recs) == 0 {
		t.Fatal("no recommendations")
	}
	for _, r := range recs {
		t.Logf("%s | %s | %s | ctx=%d", r.Source, r.SourceLabel, r.Detail, r.Settings.Context)
	}
	t.Logf("note: %v", out["network_note"])
}
