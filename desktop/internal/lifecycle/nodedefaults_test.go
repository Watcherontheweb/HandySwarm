package lifecycle

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestFillNodeDefaultsFreshInstall(t *testing.T) {
	base := t.TempDir()
	n := NodeConfig{Binary: "/x/handyswarm-engine", Dist: "/x/dist"}
	if !FillNodeDefaults(&n, base) {
		t.Fatal("expected defaults to be filled")
	}
	if n.State != filepath.Join(base, "node-state") || n.Socket != filepath.Join(base, "node-state", "run", "node.sock") || n.SigningHost != "localhost" {
		t.Fatalf("unexpected defaults: %+v", n)
	}
	if !n.ShouldStart() {
		t.Fatal("node should start after defaults")
	}
}

func TestFillNodeDefaultsKeepsExistingValues(t *testing.T) {
	base := t.TempDir()
	n := NodeConfig{State: "/custom/state", SigningHost: "sign.example"}
	FillNodeDefaults(&n, base)
	if n.State != "/custom/state" || n.SigningHost != "sign.example" || n.Socket != filepath.Join("/custom/state", "run", "node.sock") {
		t.Fatalf("existing values changed: %+v", n)
	}
	attach := NodeConfig{URL: "http://127.0.0.1:8787"}
	if FillNodeDefaults(&attach, base) || attach.State != "" {
		t.Fatalf("attach config changed: %+v", attach)
	}
}

func TestSaveNodeDefaultsPreservesOtherSettings(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "desktop.json")
	orig := `{"node":{"binary":"/x/engine","dist":"/x/dist","signing_host":"keep.example"},"device_tier":"personal","background_mode":true,"quit_policy":"allowed","start_hidden":false}`
	if err := os.WriteFile(path, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	FillNodeDefaults(&cfg.Node, base)
	if err := SaveNodeDefaults(path, cfg.Node); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	b, _ := os.ReadFile(path)
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	node := doc["node"].(map[string]any)
	if node["signing_host"] != "keep.example" || node["binary"] != "/x/engine" || node["state"] != filepath.Join(base, "node-state") {
		t.Fatalf("saved node = %v", node)
	}
	if doc["background_mode"] != true || doc["device_tier"] != "personal" {
		t.Fatalf("other settings lost: %v", doc)
	}
	if _, err := LoadConfig(path); err != nil {
		t.Fatalf("saved file no longer loads: %v", err)
	}
}
