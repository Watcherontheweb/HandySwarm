package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/frontman"
)

func TestCloudSetupEncryptedStorage(t *testing.T) {
	dir := t.TempDir()
	m := &modelWiring{dir: filepath.Join(dir, "models")}
	fs, err := openFrontmanStore(m.dir)
	if err != nil {
		t.Fatal(err)
	}
	m.frontmanStore = fs
	secret := "test-secret-cloud-key-123"
	cfg := &cloudConfig{Provider: "openai", Endpoint: "https://api.openai.com/v1", Model: "test-model", Key: secret, Owner: "owner"}
	if err := m.saveCloudConfig(cfg); err != nil {
		t.Fatal(err)
	}
	got, err := m.loadCloudConfig()
	if err != nil || got == nil || got.Key != secret {
		t.Fatalf("load failed: %v", err)
	}
	for _, name := range []string{"cloud-setup.enc", "cloud-setup.key"} {
		p := filepath.Join(dir, name)
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), secret) {
			t.Fatalf("%s contains plaintext key", name)
		}
		st, _ := os.Stat(p)
		if st.Mode().Perm() != 0600 && os.PathSeparator == '/' {
			t.Fatalf("%s permissions: %v", name, st.Mode())
		}
	}
	if _, ok := m.retainedCloudModel(); ok {
		t.Fatal("cloud model joined the swarm before the user chose to keep it")
	}
	cfg.Member = true
	if err := m.saveCloudConfig(cfg); err != nil {
		t.Fatal(err)
	}
	cloud, ok := m.retainedCloudModel()
	if !ok {
		t.Fatal("retained cloud model is missing")
	}
	local := swarmChatModel{ID: "local", Model: "test-model"}
	fm := frontman.DefaultConfig()
	fm.Frontman.Model = "test-model"
	if got, ok := pickSwarmChatModel(fm, []swarmChatModel{cloud, local}, &swarmWiring{}); !ok || got.ID != "local" {
		t.Fatal("local lead must not route to the cloud model")
	}
	fm.Frontman.EngineID = cloudSetupEngine
	if got, ok := pickSwarmChatModel(fm, []swarmChatModel{local, cloud}, &swarmWiring{}); !ok || got.ID != cloudSetupChatID {
		t.Fatal("cloud lead was not selected")
	}
	p := filepath.Join(dir, "cloud-setup.enc")
	b, _ := os.ReadFile(p)
	b[len(b)-1] ^= 1
	if err := os.WriteFile(p, b, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := m.loadCloudConfig(); err == nil {
		t.Fatal("tampered state was accepted")
	}
	if err := m.saveCloudConfig(nil); err != nil {
		t.Fatal(err)
	}
	if got, err := m.loadCloudConfig(); got != nil || err != nil {
		t.Fatal("connection was not removed")
	}
}

func TestCloudSetupEndpointsAndRedaction(t *testing.T) {
	for _, raw := range []string{"http://example.com/v1", "https://user:pass@example.com/v1", "file:///tmp/x", "https://example.com/v1?key=x"} {
		if _, err := cloudEndpoint("custom", raw); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	for _, raw := range []string{"https://example.com/v1", "http://127.0.0.1:1234/v1"} {
		if _, err := cloudEndpoint("custom", raw); err != nil {
			t.Errorf("rejected %s: %v", raw, err)
		}
	}
	secret := "private-test-key"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secret {
			t.Error("missing authorization")
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		b, _ := json.Marshal(body)
		if strings.Contains(string(b), secret) {
			t.Error("key leaked into request body")
		}
		if r.URL.Path == "/fail" {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(secret))
			return
		}
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/chat/completions", http.StatusTemporaryRedirect)
			return
		}
		_, _ = w.Write([]byte(`{"content":"private-test-key"}`))
	}))
	defer srv.Close()
	cfg := &cloudConfig{Endpoint: srv.URL, Key: secret}
	for _, route := range []string{"/chat/completions", "/fail", "/redirect"} {
		var out map[string]any
		err := cloudRequest(context.Background(), cfg, http.MethodPost, route, map[string]string{"text": secret}, &out)
		if route == "/chat/completions" {
			if err != nil || out["content"] != "[redacted]" {
				t.Fatalf("response redaction: %v %v", out, err)
			}
		} else if err == nil || strings.Contains(err.Error(), secret) {
			t.Fatalf("%s: unexpected error %v", route, err)
		}
	}
}

func TestCloudSetupMutationsRequireApproval(t *testing.T) {
	for _, name := range []string{"install_engine", "add_existing_model", "download_model", "run_model", "pair_computer", "set_lead_model"} {
		tool, ok := findCloudTool(name)
		if !ok || !tool.mutation {
			t.Errorf("%s does not require approval", name)
		}
	}
	tool, _ := findCloudTool("install_engine")
	if _, err := cloudParseArgs(tool, `{"engine":"llama.cpp","approve":"true"}`); err == nil {
		t.Error("model supplied an approval argument")
	}
	if got := cloudSafeError("cannot open /" + "home" + "/user/private/model.gguf"); strings.Contains(got, "/"+"home"+"/user") {
		t.Errorf("path not removed: %s", got)
	}
}
