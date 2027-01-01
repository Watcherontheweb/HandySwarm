package dock

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestCustomAgentStore_RegisterUpdateRemoveAndPersist(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "dock", "custom-agents.json")

	store, err := NewCustomAgentStore(CustomAgentStoreConfig{
		StatePath: statePath,
		ModelEndpointProvider: func() string {
			return "http://127.0.0.1:18788/v1"
		},
	})
	if err != nil {
		t.Fatalf("NewCustomAgentStore: %v", err)
	}

	got, err := store.Register(CustomAgentConfig{
		Name:         "My Research Bot",
		Mode:         CustomAgentModeHTTP,
		Endpoint:     "http://127.0.0.1:9100",
		Notes:        "Local Python loop",
		Instructions: "Cite local notes only.",
	})
	if err != nil {
		t.Fatalf("Register HTTP agent: %v", err)
	}
	if got.ID != "my-research-bot" {
		t.Fatalf("want slug id my-research-bot, got %q", got.ID)
	}
	if got.HealthPath != "/health" {
		t.Fatalf("want default health path /health, got %q", got.HealthPath)
	}
	if !got.PolicyEnforced || len(got.EnforcedHooks) == 0 {
		t.Fatalf("expected immutable enforced hooks bound to custom agent")
	}
	if got.ModelEndpointURL != "http://127.0.0.1:18788/v1" {
		t.Fatalf("want model endpoint url, got %q", got.ModelEndpointURL)
	}
	hs, ok := store.Harness(got.ID)
	if !ok || hs == nil {
		t.Fatalf("expected HarnessSetup registered for %q", got.ID)
	}
	if hs.ProfileHash() != got.HarnessProfileHash {
		t.Fatalf("harness hash mismatch: %q vs %q", hs.ProfileHash(), got.HarnessProfileHash)
	}

	// Update preserves CreatedAt and immutable hooks.
	updated, err := store.Update(got.ID, CustomAgentConfig{
		Name:          "My Research Bot v2",
		Mode:          CustomAgentModeHTTP,
		Endpoint:      "http://localhost:9101",
		HealthPath:    "/readyz",
		APIPathPrefix: "/v1",
		Notes:         "Updated port",
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if updated.CreatedAt != got.CreatedAt {
		t.Fatalf("CreatedAt changed on update")
	}
	if updated.HealthPath != "/readyz" || updated.APIPathPrefix != "/v1" {
		t.Fatalf("unexpected updated fields: %+v", updated)
	}

	// Reload from disk verifies private file permissions + persistence.
	reloaded, err := NewCustomAgentStore(CustomAgentStoreConfig{
		StatePath: statePath,
		ModelEndpointProvider: func() string {
			return "http://127.0.0.1:18788/v1"
		},
	})
	if err != nil {
		t.Fatalf("reload store: %v", err)
	}
	list := reloaded.List()
	if len(list) != 1 || list[0].ID != "my-research-bot" || list[0].Name != "My Research Bot v2" {
		t.Fatalf("unexpected reloaded list: %+v", list)
	}
	if _, ok := reloaded.Harness("my-research-bot"); !ok {
		t.Fatalf("expected reloaded harness binding")
	}

	if err := reloaded.Remove("my-research-bot"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if len(reloaded.List()) != 0 {
		t.Fatalf("expected empty list after remove")
	}
}

func TestCustomAgentStore_ValidationFailClosed(t *testing.T) {
	store, err := NewCustomAgentStore(CustomAgentStoreConfig{})
	if err != nil {
		t.Fatalf("NewCustomAgentStore: %v", err)
	}

	cases := []struct {
		name string
		cfg  CustomAgentConfig
	}{
		{
			name: "reserved builtin id hermes",
			cfg:  CustomAgentConfig{ID: "hermes", Name: "Hermes", Mode: CustomAgentModeHTTP, Endpoint: "http://127.0.0.1:9100"},
		},
		{
			name: "reserved builtin id openclaw",
			cfg:  CustomAgentConfig{ID: "openclaw", Name: "OpenClaw", Mode: CustomAgentModeHTTP, Endpoint: "http://127.0.0.1:9100"},
		},
		{
			name: "non-loopback IP rejected",
			cfg:  CustomAgentConfig{Name: "Remote", Mode: CustomAgentModeHTTP, Endpoint: "http://198.51.100.50:9100"},
		},
		{
			name: "non-loopback hostname rejected",
			cfg:  CustomAgentConfig{Name: "RemoteHost", Mode: CustomAgentModeHTTP, Endpoint: "http://example.invalid:9100"},
		},
		{
			name: "non-http scheme rejected",
			cfg:  CustomAgentConfig{Name: "BadScheme", Mode: CustomAgentModeHTTP, Endpoint: "ftp://127.0.0.1:9100"},
		},
		{
			name: "health path traversal rejected",
			cfg:  CustomAgentConfig{Name: "BadPath", Mode: CustomAgentModeHTTP, Endpoint: "http://127.0.0.1:9100", HealthPath: "/../secret"},
		},
		{
			name: "cli shell interpreter sh rejected",
			cfg:  CustomAgentConfig{Name: "ShellSh", Mode: CustomAgentModeCLI, Command: "/bin/sh", Args: []string{"-c", "echo hi"}},
		},
		{
			name: "cli shell interpreter bash rejected",
			cfg:  CustomAgentConfig{Name: "ShellBash", Mode: CustomAgentModeCLI, Command: "bash", Args: []string{"-c", "id"}},
		},
		{
			name: "cli command with shell metacharacters rejected",
			cfg:  CustomAgentConfig{Name: "ShellMeta", Mode: CustomAgentModeCLI, Command: "python3;rm"},
		},
		{
			name: "cli command with spaces rejected",
			cfg:  CustomAgentConfig{Name: "CmdSpaces", Mode: CustomAgentModeCLI, Command: "python3 agent.py"},
		},
		{
			name: "unknown mode rejected",
			cfg:  CustomAgentConfig{Name: "BadMode", Mode: "grpc"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := store.Register(tc.cfg)
			if !errors.Is(err, ErrBadCustomAgent) {
				t.Fatalf("expected ErrBadCustomAgent for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestCustomAgentStore_HealthCheckHTTPAndCLI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	workDir := t.TempDir()
	fakeBin := filepath.Join(workDir, "my-agent")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatalf("write fake bin: %v", err)
	}

	store, err := NewCustomAgentStore(CustomAgentStoreConfig{
		LookPath: func(cmd string) (string, error) {
			if cmd == fakeBin {
				return fakeBin, nil
			}
			return "", errors.New("not found")
		},
	})
	if err != nil {
		t.Fatalf("NewCustomAgentStore: %v", err)
	}

	httpAgent, err := store.Register(CustomAgentConfig{
		Name:       "Loopback Agent",
		Mode:       CustomAgentModeHTTP,
		Endpoint:   srv.URL,
		HealthPath: "/healthz",
	})
	if err != nil {
		t.Fatalf("Register HTTP: %v", err)
	}
	h, err := store.HealthCheck(context.Background(), httpAgent.ID)
	if err != nil {
		t.Fatalf("HealthCheck HTTP: %v", err)
	}
	if !h.Healthy || h.Status != "ok" || h.StatusCode != 200 {
		t.Fatalf("unexpected HTTP health: %+v", h)
	}

	cliAgent, err := store.Register(CustomAgentConfig{
		Name:    "Script Agent",
		Mode:    CustomAgentModeCLI,
		Command: fakeBin,
		Args:    []string{"--serve"},
		WorkDir: workDir,
	})
	if err != nil {
		t.Fatalf("Register CLI: %v", err)
	}
	ch, err := store.HealthCheck(context.Background(), cliAgent.ID)
	if err != nil {
		t.Fatalf("HealthCheck CLI: %v", err)
	}
	if !ch.Healthy || ch.Status != "ready_dry_run" || ch.ResolvedBinary != fakeBin {
		t.Fatalf("unexpected CLI health: %+v", ch)
	}
}

func TestCustomAgentStore_RejectsInsecurePermissionsOnUnix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix mode bits check")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "custom-agents.json")
	if err := os.WriteFile(path, []byte("{\"agents\":[]}"), 0o644); err != nil {
		t.Fatalf("write file: %v", err)
	}
	_, err := NewCustomAgentStore(CustomAgentStoreConfig{StatePath: path})
	if !errors.Is(err, ErrInsecureStoreFile) {
		t.Fatalf("expected ErrInsecureStoreFile for 0644 file, got %v", err)
	}
}
