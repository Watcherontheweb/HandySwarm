package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"skeinworks/shim/internal/node/swarmdecomp"
)

type testModelSandbox struct {
	helper  string
	base    modelSandbox
	blocked bool
}

func (s testModelSandbox) Name() string { return s.base.Name() }
func (s testModelSandbox) Check() error {
	if s.blocked {
		return errors.New(modelSandboxUnavailable)
	}
	return s.base.Check()
}
func (s testModelSandbox) Build(in modelSandboxInput) ([]string, error) {
	argv, err := s.base.Build(in)
	if err != nil {
		return nil, err
	}
	for i := 0; i+1 < len(argv); i++ {
		if argv[i+1] == "/model-engine/model-bridge" && argv[i-1] == "--ro-bind" {
			argv[i] = s.helper
		}
	}
	return argv, nil
}

func testLocalServers(t *testing.T) (*localModelServers, *modelDownload) {
	t.Helper()
	f := testDownloadFlow(t)
	j := newTestDownload(f, "", testGGUF())
	j.Status = "verified"
	j.Name = "Test model"
	if err := os.MkdirAll(filepath.Dir(f.final(j)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.final(j), testGGUF(), 0o600); err != nil {
		t.Fatal(err)
	}
	s := f.servers()
	s.manager = swarmdecomp.NewModelLifecycleManager(swarmdecomp.LifecycleConfig{})
	t.Cleanup(func() { _ = s.manager.Close() })
	return s, j
}

func TestLocalModelServerValidation(t *testing.T) {
	s, j := testLocalServers(t)
	s.find = func() string { return "" }
	req := localModelSetup{DownloadID: j.ID, Name: "Test model", Engine: "llama.cpp", Settings: defaultLocalModelSettings()}

	bad := req
	bad.Engine = "/bin/sh"
	if _, err := s.save(bad); err == nil {
		t.Fatal("accepted an arbitrary engine")
	}
	bad = req
	bad.Name = "model; touch bad"
	if _, err := s.save(bad); err == nil {
		t.Fatal("accepted shell text in the name")
	}
	bad = req
	bad.Settings.Context = -1
	if _, err := s.save(bad); err == nil {
		t.Fatal("accepted an invalid context size")
	}
	rec := httptest.NewRecorder()
	rec = httptest.NewRecorder()
	var decoded localModelSetup
	if decodeModelFlow(rec, []byte("{\"download_id\":\"x\",\"args\":[\"sh\"]}"), &decoded) {
		t.Fatal("accepted arbitrary arguments")
	}
	j.Status = "paused"
	if _, err := s.save(req); err == nil {
		t.Fatal("accepted an unverified model")
	}
	j.Status = "verified"
	p, err := s.save(req)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.launch(context.Background(), p); err == nil || !strings.Contains(err.Error(), "No supported engine") {
		t.Fatalf("missing engine: %v", err)
	}
	self, _ := os.Executable()
	s.find = func() string { return self }
	s.sandbox = testModelSandbox{base: runnerModelSandbox{m: s.f.m}, blocked: true}
	if err := s.launch(context.Background(), p); err == nil || !strings.Contains(err.Error(), "cannot run the model in a sandbox") {
		t.Fatalf("sandbox refusal: %v", err)
	}
	lp, ok := s.manager.Profile(p.ID)
	if !ok || lp.WrapLaunch == nil {
		t.Fatal("sandboxed profile was not registered")
	}
	lp.WrapLaunch = nil
	if err := s.manager.RegisterProfile(lp); err == nil {
		t.Fatal("allowed a registered profile to lose its sandbox")
	}
	if err := s.manager.UnregisterProfile(p.ID); err == nil {
		t.Fatal("allowed a sandboxed profile to be removed")
	}
	s.sandbox = runnerModelSandbox{m: s.f.m}
	if runtime.GOOS == "linux" && s.sandbox.Check() == nil {
		if err := os.WriteFile(s.f.final(j), append([]byte("GGUF"), testGGUF()[4:4095]...), 0o600); err != nil {
			t.Fatal(err)
		}
		data := testGGUF()
		data[100] = 1
		if err := os.WriteFile(s.f.final(j), data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := s.launch(context.Background(), p); err == nil || !strings.Contains(err.Error(), "checksum") {
			t.Fatalf("changed file: %v", err)
		}
	}
	reopened := &localModelServers{path: s.path, profiles: map[string]*localModelProfile{}}
	reopened.load()
	if reopened.loadErr != nil || reopened.profiles[p.ID] == nil {
		t.Fatalf("profile was not persisted: %v", reopened.loadErr)
	}
}

// TestLocalModelServerRealSandbox is an optional integration test with a real engine.
func TestLocalModelServerRealSandbox(t *testing.T) {
	engine, model, helper := os.Getenv("HS_TEST_LLAMA_SERVER"), os.Getenv("HS_TEST_MODEL"), os.Getenv("HS_TEST_BRIDGE")
	if engine == "" || model == "" || helper == "" {
		t.Skip("set HS_TEST_LLAMA_SERVER, HS_TEST_MODEL and HS_TEST_BRIDGE to run the real sandbox test")
	}
	s, j := testLocalServers(t)
	st, err := os.Stat(model)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(s.f.final(j))
	if err := os.Rename(s.f.final(j), filepath.Join(dir, "unused.gguf")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(model, s.f.final(j)); err != nil {
		t.Fatal(err)
	}
	j.Size = st.Size()
	j.SHA256 = os.Getenv("HS_TEST_MODEL_SHA256")
	s.find = func() string { return engine }
	s.sandbox = testModelSandbox{base: runnerModelSandbox{m: s.f.m}, helper: helper}
	p, err := s.save(localModelSetup{DownloadID: j.ID, Name: "Test model", Engine: "llama.cpp", Port: 43844, Settings: defaultLocalModelSettings()})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err := s.launch(ctx, p); err != nil {
		t.Fatal(err)
	}
	if !localModelHealth(p) {
		t.Fatal("model is not healthy")
	}
	resp, err := http.Get(p.endpoint() + "/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, _ := resp.Body.Read(buf)
	resp.Body.Close()
	if !strings.Contains(string(buf[:n]), p.ID) {
		t.Fatalf("unexpected model list: %s", buf[:n])
	}
	status := s.manager.Status()
	if len(status.RunningModels) != 1 {
		t.Fatalf("running models: %+v", status.RunningModels)
	}
	pid := strconv.Itoa(status.RunningModels[0].PID)
	hostNS, _ := os.Readlink("/proc/self/ns/net")
	children, _ := filepath.Glob("/proc/" + pid + "/task/" + pid + "/children")
	isolated := false
	if len(children) > 0 {
		raw, _ := os.ReadFile(children[0])
		for _, child := range strings.Fields(string(raw)) {
			sandboxNS, _ := os.Readlink("/proc/" + child + "/ns/net")
			if sandboxNS != "" && sandboxNS != hostNS {
				isolated = true
			}
		}
	}
	if !isolated {
		t.Fatal("model server does not have an isolated network namespace")
	}
	resp, err = http.Post(p.endpoint()+"/models/load", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("administrative endpoint status: %d", resp.StatusCode)
	}
	if err := s.stop(p.ID); err != nil {
		t.Fatal(err)
	}
	if s.active(p.ID) {
		t.Fatal("model still running")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:43844")
	if err != nil {
		t.Fatal("model port was not released:", err)
	}
	ln.Close()
}
