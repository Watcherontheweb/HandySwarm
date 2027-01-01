package dock

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type recordingRouter struct {
	mu       sync.Mutex
	requests []CompletionRequest
	models   []ModelInfo
	blockCh  chan struct{}
	onRoute  func(req CompletionRequest) error
}

func (r *recordingRouter) Route(ctx context.Context, req CompletionRequest) (CompletionResponse, error) {
	if r.blockCh != nil {
		select {
		case <-r.blockCh:
		case <-ctx.Done():
			return CompletionResponse{}, ctx.Err()
		}
	}
	if r.onRoute != nil {
		if err := r.onRoute(req); err != nil {
			return CompletionResponse{}, err
		}
	}
	r.mu.Lock()
	r.requests = append(r.requests, req)
	r.mu.Unlock()
	return CompletionResponse{
		ID:     "cmp-" + req.Agent,
		Object: ObjectChatCompletion,
		Model:  req.Model,
		Choices: []Choice{{
			Index:        0,
			Message:      ChatMessage{Role: "assistant", Content: "ok:" + req.Model},
			FinishReason: "stop",
		}},
	}, nil
}

func (r *recordingRouter) Models(_ context.Context, _ string) ([]ModelInfo, error) {
	return append([]ModelInfo(nil), r.models...), nil
}

type fakeInstanceProc struct {
	pid     int
	stopped bool
	mu      sync.Mutex
}

func (p *fakeInstanceProc) PID() int { return p.pid }
func (p *fakeInstanceProc) Stop() error {
	p.mu.Lock()
	p.stopped = true
	p.mu.Unlock()
	return nil
}
func (p *fakeInstanceProc) Wait() error { return nil }

type fakeInstanceLauncher struct {
	mu    sync.Mutex
	specs []ProcSpec
	procs []*fakeInstanceProc
}

func (l *fakeInstanceLauncher) Start(spec ProcSpec) (Proc, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.specs = append(l.specs, spec)
	p := &fakeInstanceProc{pid: 1000 + len(l.procs)}
	l.procs = append(l.procs, p)
	return p, nil
}

func TestInstanceManager_SingleDynamicAndMultiPinnedModes(t *testing.T) {
	root := t.TempDir()
	sandboxRoot := filepath.Join(root, "sandboxes")
	statePath := filepath.Join(root, "dock-state.json")

	tokens := NewTokenStore()
	arbiter := NewSlotArbiter(map[string]int{
		"model-alpha": 2,
		"model-beta":  1,
	})
	launcher := &fakeInstanceLauncher{}
	core, err := New(Config{Launcher: launcher, SandboxRoot: sandboxRoot})
	if err != nil {
		t.Fatalf("dock.New: %v", err)
	}

	mgr, err := NewInstanceManager(InstanceManagerConfig{
		Core:               core,
		Tokens:             tokens,
		Arbiter:            arbiter,
		SandboxRoot:        sandboxRoot,
		DefaultEgressProxy: "http://127.0.0.1:18080",
		StatePath:          statePath,
		Now:                func() time.Time { return time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("NewInstanceManager: %v", err)
	}

	if mgr.Mode() != ModeSingleDynamic {
		t.Fatalf("default mode = %q, want %q", mgr.Mode(), ModeSingleDynamic)
	}

	// Default single-agent dynamic-brain mode allows one running instance without a pin.
	first, err := mgr.Spawn(SpawnRequest{
		AdapterType: "hermes",
		DisplayName: "Primary Hermes",
		Argv:        []string{"hermes-bin", "--headless"},
		Metadata:    map[string]string{"role": "general"},
	})
	if err != nil {
		t.Fatalf("Spawn first: %v", err)
	}
	if first.InstanceID != "hermes-1" || first.State != InstanceRunning || first.EffectiveRouting != "dynamic_pool" {
		t.Fatalf("unexpected first instance: %+v", first)
	}
	if !first.PolicyEnforced {
		t.Fatal("PolicyEnforced must be true")
	}

	// Spawning a second concurrent running instance in single_dynamic mode must fail.
	if _, err := mgr.Spawn(SpawnRequest{AdapterType: "hermes"}); !errors.Is(err, ErrMultiAgentModeRequired) {
		t.Fatalf("second running spawn in single_dynamic = %v, want ErrMultiAgentModeRequired", err)
	}

	// Switch to multi_pinned mode.
	if err := mgr.SetMode(ModeMultiPinned); err != nil {
		t.Fatalf("SetMode(multi_pinned): %v", err)
	}
	if _, err := mgr.PinModel("hermes-1", "model-alpha"); err != nil {
		t.Fatalf("PinModel(hermes-1): %v", err)
	}

	// Missing pinned model in multi_pinned mode is refused.
	if _, err := mgr.Spawn(SpawnRequest{AdapterType: "hermes"}); !errors.Is(err, ErrModelPinRequired) {
		t.Fatalf("spawn without pin in multi_pinned = %v, want ErrModelPinRequired", err)
	}
	// Unknown model is refused by arbiter.
	if _, err := mgr.Spawn(SpawnRequest{AdapterType: "hermes", PinnedModel: "model-unknown"}); !errors.Is(err, ErrModelUnavailable) {
		t.Fatalf("spawn unknown model = %v, want ErrModelUnavailable", err)
	}

	// Spawn a second independent instance of the SAME adapter ("hermes-2") pinned to model-beta.
	second, err := mgr.Spawn(SpawnRequest{
		AdapterType: "hermes",
		PinnedModel: "model-beta",
		Argv:        []string{"hermes-bin", "--headless"},
		Metadata:    map[string]string{"role": "reviewer"},
	})
	if err != nil {
		t.Fatalf("Spawn second hermes: %v", err)
	}
	if second.InstanceID != "hermes-2" || second.PinnedModel != "model-beta" || second.EffectiveRouting != "pinned" {
		t.Fatalf("unexpected second instance: %+v", second)
	}
	if second.SandboxDir == first.SandboxDir || second.ProfileDir == first.ProfileDir {
		t.Fatal("instances must have isolated sandbox and profile directories")
	}

	// Verify distinct bearer tokens were issued and are never written to state file.
	tok1, ok1 := mgr.TokenFor("hermes-1")
	tok2, ok2 := mgr.TokenFor("hermes-2")
	if !ok1 || !ok2 || tok1 == tok2 {
		t.Fatalf("expected distinct tokens, ok1=%v ok2=%v same=%v", ok1, ok2, tok1 == tok2)
	}
	stateRaw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read state file: %v", err)
	}
	if strings.Contains(string(stateRaw), tok1) || strings.Contains(string(stateRaw), tok2) {
		t.Fatal("bearer tokens must never be persisted to disk")
	}

	// Verify supervised launcher received distinct SKEIN_AGENT_ID and SKEIN_PINNED_MODEL env vars.
	if len(launcher.specs) != 2 {
		t.Fatalf("launcher started %d specs, want 2", len(launcher.specs))
	}
	if launcher.specs[1].Agent != "hermes-2" || launcher.specs[1].ProviderEnv["SKEIN_PINNED_MODEL"] != "model-beta" {
		t.Fatalf("unexpected second proc spec: agent=%q env=%v", launcher.specs[1].Agent, launcher.specs[1].ProviderEnv)
	}

	// Switching back to single_dynamic stops extra running instances beyond the first.
	if err := mgr.SetMode(ModeSingleDynamic); err != nil {
		t.Fatalf("SetMode(single_dynamic): %v", err)
	}
	got1, _ := mgr.Get("hermes-1")
	got2, _ := mgr.Get("hermes-2")
	if got1.State != InstanceRunning || got2.State != InstanceStopped {
		t.Fatalf("after switching to single_dynamic: hermes-1=%s hermes-2=%s, want running/stopped", got1.State, got2.State)
	}

	// Reload from persisted state file: mode and instances restored, all stopped.
	reloaded, err := NewInstanceManager(InstanceManagerConfig{StatePath: statePath})
	if err != nil {
		t.Fatalf("reload InstanceManager: %v", err)
	}
	if reloaded.Mode() != ModeSingleDynamic {
		t.Fatalf("reloaded mode = %q, want %q", reloaded.Mode(), ModeSingleDynamic)
	}
	list := reloaded.List()
	if len(list) != 2 || list[0].State != InstanceStopped || list[1].State != InstanceStopped {
		t.Fatalf("unexpected reloaded instances: %+v", list)
	}
}

func TestPinningRouter_ModelEndpointAndPolicyBoundary(t *testing.T) {
	tokens := NewTokenStore()
	arbiter := NewSlotArbiter(map[string]int{
		"model-alpha": 2,
		"model-beta":  1,
	})
	mgr, err := NewInstanceManager(InstanceManagerConfig{
		Tokens:  tokens,
		Arbiter: arbiter,
	})
	if err != nil {
		t.Fatalf("NewInstanceManager: %v", err)
	}
	if err := mgr.SetMode(ModeMultiPinned); err != nil {
		t.Fatalf("SetMode: %v", err)
	}
	if _, err := mgr.Spawn(SpawnRequest{AdapterType: "hermes", PinnedModel: "model-alpha"}); err != nil {
		t.Fatalf("spawn hermes-1: %v", err)
	}
	if _, err := mgr.Spawn(SpawnRequest{AdapterType: "hermes", PinnedModel: "model-beta"}); err != nil {
		t.Fatalf("spawn hermes-2: %v", err)
	}

	base := &recordingRouter{
		models: []ModelInfo{
			{ID: "model-alpha", Object: ObjectModel, OwnedBy: "swarm"},
			{ID: "model-beta", Object: ObjectModel, OwnedBy: "swarm"},
		},
		onRoute: func(req CompletionRequest) error {
			// Simulate node policy blocking hermes-2 when policy says so.
			if req.Agent == "hermes-2" && len(req.Messages) > 0 && req.Messages[0].Content == "forbidden" {
				return &PolicyRefusal{Rule: "machine_policy_denied"}
			}
			return nil
		},
	}
	pr := NewPinningRouter(base, mgr)
	ep, err := NewModelEndpoint(ModelEndpointConfig{Router: pr, Tokens: tokens})
	if err != nil {
		t.Fatalf("NewModelEndpoint: %v", err)
	}

	tok1, _ := mgr.TokenFor("hermes-1")
	tok2, _ := mgr.TokenFor("hermes-2")

	// 1. hermes-1 requests model-beta in body, but PinningRouter hard-binds it to model-alpha.
	body1 := []byte(`{"model":"model-beta","messages":[{"role":"user","content":"hello"}]}`)
	req1 := httptest.NewRequest(http.MethodPost, PathChatCompletions, bytes.NewReader(body1))
	req1.Header.Set("Authorization", "Bearer "+tok1)
	rec1 := httptest.NewRecorder()
	ep.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("hermes-1 status = %d, want 200: %s", rec1.Code, rec1.Body.String())
	}
	var resp1 CompletionResponse
	if err := json.Unmarshal(rec1.Body.Bytes(), &resp1); err != nil {
		t.Fatal(err)
	}
	if resp1.Model != "model-alpha" {
		t.Fatalf("hermes-1 got model %q, want pinned model-alpha", resp1.Model)
	}

	// 2. /v1/models for hermes-2 returns ONLY model-beta.
	mreq := httptest.NewRequest(http.MethodGet, PathModels, nil)
	mreq.Header.Set("Authorization", "Bearer "+tok2)
	mrec := httptest.NewRecorder()
	ep.ServeHTTP(mrec, mreq)
	if mrec.Code != http.StatusOK {
		t.Fatalf("models status = %d, want 200", mrec.Code)
	}
	var ml ModelList
	if err := json.Unmarshal(mrec.Body.Bytes(), &ml); err != nil {
		t.Fatal(err)
	}
	if len(ml.Data) != 1 || ml.Data[0].ID != "model-beta" {
		t.Fatalf("hermes-2 /v1/models = %+v, want only model-beta", ml.Data)
	}

	// 3. Downstream policy refusal still returns 403 for hermes-2.
	bodyForbidden := []byte(`{"model":"model-beta","messages":[{"role":"user","content":"forbidden"}]}`)
	reqPol := httptest.NewRequest(http.MethodPost, PathChatCompletions, bytes.NewReader(bodyForbidden))
	reqPol.Header.Set("Authorization", "Bearer "+tok2)
	recPol := httptest.NewRecorder()
	ep.ServeHTTP(recPol, reqPol)
	if recPol.Code != http.StatusForbidden {
		t.Fatalf("policy refusal status = %d, want 403", recPol.Code)
	}

	// 4. Stopped instance is refused with 403.
	if _, err := mgr.Stop("hermes-2"); err != nil {
		t.Fatalf("Stop(hermes-2): %v", err)
	}
	reqStopped := httptest.NewRequest(http.MethodPost, PathChatCompletions, bytes.NewReader(body1))
	reqStopped.Header.Set("Authorization", "Bearer "+tok2)
	recStopped := httptest.NewRecorder()
	ep.ServeHTTP(recStopped, reqStopped)
	if recStopped.Code != http.StatusForbidden {
		t.Fatalf("stopped instance status = %d, want 403", recStopped.Code)
	}

	// 5. Removed instance has its token revoked -> 401.
	if err := mgr.Remove("hermes-2"); err != nil {
		t.Fatalf("Remove(hermes-2): %v", err)
	}
	reqRemoved := httptest.NewRequest(http.MethodPost, PathChatCompletions, bytes.NewReader(body1))
	reqRemoved.Header.Set("Authorization", "Bearer "+tok2)
	recRemoved := httptest.NewRecorder()
	ep.ServeHTTP(recRemoved, reqRemoved)
	if recRemoved.Code != http.StatusUnauthorized {
		t.Fatalf("removed instance status = %d, want 401", recRemoved.Code)
	}
}

func TestPinningRouter_ConcurrentSlotContentionAndRace(t *testing.T) {
	tokens := NewTokenStore()
	arbiter := NewSlotArbiter(map[string]int{"model-single-slot": 1})
	mgr, err := NewInstanceManager(InstanceManagerConfig{
		Tokens:  tokens,
		Arbiter: arbiter,
	})
	if err != nil {
		t.Fatalf("NewInstanceManager: %v", err)
	}
	if err := mgr.SetMode(ModeMultiPinned); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Spawn(SpawnRequest{AdapterType: "hermes", PinnedModel: "model-single-slot"}); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Spawn(SpawnRequest{AdapterType: "openclaw", PinnedModel: "model-single-slot"}); err != nil {
		t.Fatal(err)
	}

	gate := make(chan struct{})
	inFlight := make(chan struct{}, 1)
	base := &recordingRouter{
		blockCh: gate,
		onRoute: func(CompletionRequest) error { return nil },
	}
	// Wrap base so we know when the first request has entered the slot.
	pr := NewPinningRouter(&signalingRouter{inner: base, entered: inFlight}, mgr)
	ep, err := NewModelEndpoint(ModelEndpointConfig{Router: pr, Tokens: tokens})
	if err != nil {
		t.Fatal(err)
	}

	tok1, _ := mgr.TokenFor("hermes-1")
	tok2, _ := mgr.TokenFor("openclaw-1")

	var wg sync.WaitGroup
	wg.Add(1)
	var code1 int
	go func() {
		defer wg.Done()
		req := httptest.NewRequest(http.MethodPost, PathChatCompletions, bytes.NewReader([]byte(`{"messages":[{"role":"user","content":"a"}]}`)))
		req.Header.Set("Authorization", "Bearer "+tok1)
		rec := httptest.NewRecorder()
		ep.ServeHTTP(rec, req)
		code1 = rec.Code
	}()

	<-inFlight

	// While hermes-1 holds the only slot, openclaw-1 gets 429 (model slot busy).
	req2 := httptest.NewRequest(http.MethodPost, PathChatCompletions, bytes.NewReader([]byte(`{"messages":[{"role":"user","content":"b"}]}`)))
	req2.Header.Set("Authorization", "Bearer "+tok2)
	rec2 := httptest.NewRecorder()
	ep.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("contended slot status = %d, want 429", rec2.Code)
	}

	// Release slot; first request completes 200 and subsequent request succeeds 200.
	close(gate)
	wg.Wait()
	if code1 != http.StatusOK {
		t.Fatalf("first request status = %d, want 200", code1)
	}

	req3 := httptest.NewRequest(http.MethodPost, PathChatCompletions, bytes.NewReader([]byte(`{"messages":[{"role":"user","content":"c"}]}`)))
	req3.Header.Set("Authorization", "Bearer "+tok2)
	rec3 := httptest.NewRecorder()
	ep.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("after slot release status = %d, want 200", rec3.Code)
	}
}

type signalingRouter struct {
	inner   *recordingRouter
	entered chan struct{}
	once    sync.Once
}

func (s *signalingRouter) Route(ctx context.Context, req CompletionRequest) (CompletionResponse, error) {
	s.once.Do(func() { s.entered <- struct{}{} })
	return s.inner.Route(ctx, req)
}

func (s *signalingRouter) Models(ctx context.Context, agent string) ([]ModelInfo, error) {
	return s.inner.Models(ctx, agent)
}
