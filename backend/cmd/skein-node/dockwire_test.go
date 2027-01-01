package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/dock"
	"skeinworks/shim/internal/node/dock/hermes"
	"skeinworks/shim/internal/node/dock/openclaw"
)

type testDockRouter struct {
	seenAgent string
}

func (r *testDockRouter) Route(_ context.Context, req dock.CompletionRequest) (dock.CompletionResponse, error) {
	r.seenAgent = req.Agent
	return dock.CompletionResponse{
		ID:      "resp-1",
		Model:   req.Model,
		Choices: []dock.Choice{{Index: 0, Message: dock.ChatMessage{Role: "assistant", Content: "ok"}}},
	}, nil
}

func (r *testDockRouter) Models(_ context.Context, agent string) ([]dock.ModelInfo, error) {
	r.seenAgent = agent
	return []dock.ModelInfo{{ID: "local-test"}}, nil
}

func TestRegisterDock_RejectsNonLoopback(t *testing.T) {
	p := &nodeProc{}
	if err := registerDock(p, serveOpts{dockModelListen: "198.51.100.10:18080"}); err == nil {
		p.Close()
		t.Fatal("expected non-loopback dock-model-listen to be refused")
	}
	if err := registerDock(p, serveOpts{dockMCPListen: "203.0.113.5:18081"}); err == nil {
		p.Close()
		t.Fatal("expected non-loopback dock-mcp-listen to be refused")
	}
}

func TestRegisterDock_BearerAuthAndBaselineDefaults(t *testing.T) {
	p := &nodeProc{}
	router := &testDockRouter{}
	err := registerDockWith(p, serveOpts{
		dockModelListen: "127.0.0.1:0",
		dockMCPListen:   "127.0.0.1:0",
	}, router, dockDefaultPolicy{}, dockDefaultSource{}, dockDefaultRunner{})
	if err != nil {
		t.Fatalf("registerDockWith: %v", err)
	}
	defer p.Close()

	// Unauthenticated requests to both endpoints must return 401.
	resp, err := http.Get("http://" + p.dock.ModelAddr() + "/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated model endpoint status = %d, want 401", resp.StatusCode)
	}

	resp, err = http.Post("http://"+p.dock.MCPAddr()+"/", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated MCP endpoint status = %d, want 401", resp.StatusCode)
	}

	// Valid per-agent bearer token works and ignores spoofed agent field.
	tok, ok := p.dock.TokenFor(hermes.AdapterID)
	if !ok || len(tok) != 64 {
		t.Fatalf("expected 32-byte hex bearer token for hermes, got len=%d ok=%v", len(tok), ok)
	}
	body, _ := json.Marshal(map[string]any{
		"agent":    "spoofed-admin",
		"model":    "local-test",
		"messages": []map[string]string{{"role": "user", "content": "hi"}},
	})
	req, _ := http.NewRequest(http.MethodPost, "http://"+p.dock.ModelAddr()+"/v1/chat/completions", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated completion status = %d, want 200", resp.StatusCode)
	}
	if router.seenAgent != hermes.AdapterID {
		t.Fatalf("router saw agent %q, want %q (spoofed field must be ignored)", router.seenAgent, hermes.AdapterID)
	}

	// MCP gateway with valid bearer token returns 200 JSON-RPC response.
	mcpReq, _ := http.NewRequest(http.MethodPost, "http://"+p.dock.MCPAddr()+"/", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`))
	mcpReq.Header.Set("Authorization", "Bearer "+tok)
	mcpReq.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(mcpReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated MCP tools/list status = %d, want 200", resp.StatusCode)
	}

	// Baseline defaults: native UIs off by default, OpenClaw messaging off by default.
	if p.dock.nativeUI.Setting(hermes.AdapterID).Enabled {
		t.Fatal("hermes native UI must be off by default")
	}
	if p.dock.nativeUI.Setting(openclaw.ProviderID).Enabled {
		t.Fatal("openclaw native UI must be off by default")
	}
	if _, err := p.dock.hermes.NativeUI(context.Background(), hermes.AdapterID); err == nil {
		t.Fatal("hermes.NativeUI must refuse when native UI is off by default")
	}
	if p.dock.openclaw.MessagingEnabled() {
		t.Fatal("openclaw messaging must be off by default")
	}
	if err := p.dock.openclaw.MessageSending(context.Background(), openclaw.MessageRequest{}); err == nil {
		t.Fatal("openclaw.SendMessage must refuse when messaging is off by default")
	}
}

func TestDockHTTP_MultiAgentInstancesAndModelPinning(t *testing.T) {
	p := &nodeProc{}
	router := &testDockRouter{}
	stateDir := t.TempDir()
	err := registerDockWith(p, serveOpts{
		state:           stateDir,
		dockModelListen: "127.0.0.1:0",
		dockMCPListen:   "127.0.0.1:0",
	}, router, dockDefaultPolicy{}, dockDefaultSource{}, dockDefaultRunner{})
	if err != nil {
		t.Fatalf("registerDockWith: %v", err)
	}
	defer p.Close()

	doDock := func(method, path string, payload any) *http.Response {
		var body []byte
		if payload != nil {
			body, _ = json.Marshal(payload)
		}
		req, _ := http.NewRequest(method, "http://127.0.0.1"+path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		p.dock.serveDockHTTP(rec, req)
		return rec.Result()
	}

	// 1. GET /v1/dock/status defaults to single_dynamic with policy_enforced=true.
	res := doDock(http.MethodGet, "/v1/dock/status", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/dock/status = %d, want 200", res.StatusCode)
	}
	var st struct {
		Mode           string          `json:"mode"`
		PolicyEnforced bool            `json:"policy_enforced"`
		Instances      []dock.Instance `json:"instances"`
	}
	if err := json.NewDecoder(res.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if st.Mode != string(dock.ModeSingleDynamic) || !st.PolicyEnforced {
		t.Fatalf("unexpected initial status: %+v", st)
	}

	// 2. Switch to multi_pinned mode.
	res = doDock(http.MethodPut, "/v1/dock/mode", map[string]string{"mode": "multi_pinned"})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("PUT /v1/dock/mode = %d, want 200", res.StatusCode)
	}
	_ = res.Body.Close()

	// Invalid mode rejected with 400.
	res = doDock(http.MethodPut, "/v1/dock/mode", map[string]string{"mode": "bogus"})
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid mode status = %d, want 400", res.StatusCode)
	}
	_ = res.Body.Close()

	// 3. Spawn two independent Hermes instances pinned to different models.
	res = doDock(http.MethodPost, "/v1/dock/instances", map[string]any{
		"adapter_type": "hermes",
		"display_name": "Hermes Alpha",
		"pinned_model": "model-alpha",
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("spawn hermes-1 status = %d, want 201", res.StatusCode)
	}
	_ = res.Body.Close()

	res = doDock(http.MethodPost, "/v1/dock/instances", map[string]any{
		"adapter_type": "hermes",
		"display_name": "Hermes Beta",
		"pinned_model": "model-beta",
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("spawn hermes-2 status = %d, want 201", res.StatusCode)
	}
	_ = res.Body.Close()

	// 4. Live loopback model endpoint enforces each instance's pinned model.
	tok1, ok1 := p.dock.TokenFor("hermes-1")
	tok2, ok2 := p.dock.TokenFor("hermes-2")
	if !ok1 || !ok2 || tok1 == tok2 {
		t.Fatalf("expected distinct tokens for hermes-1 and hermes-2")
	}

	callCompletion := func(tok, requestedModel string) (int, dock.CompletionResponse) {
		b, _ := json.Marshal(map[string]any{
			"model":    requestedModel,
			"messages": []map[string]string{{"role": "user", "content": "ping"}},
		})
		req, _ := http.NewRequest(http.MethodPost, "http://"+p.dock.ModelAddr()+"/v1/chat/completions", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out dock.CompletionResponse
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	code, out := callCompletion(tok1, "model-beta")
	if code != http.StatusOK || out.Model != "model-alpha" {
		t.Fatalf("hermes-1 completion: code=%d model=%q, want 200/model-alpha", code, out.Model)
	}
	code, out = callCompletion(tok2, "model-alpha")
	if code != http.StatusOK || out.Model != "model-beta" {
		t.Fatalf("hermes-2 completion: code=%d model=%q, want 200/model-beta", code, out.Model)
	}

	// 5. Re-pin hermes-2 to model-gamma and verify immediately enforced.
	res = doDock(http.MethodPut, "/v1/dock/instances/hermes-2/pin", map[string]string{"pinned_model": "model-gamma"})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("re-pin hermes-2 status = %d, want 200", res.StatusCode)
	}
	_ = res.Body.Close()
	code, out = callCompletion(tok2, "model-alpha")
	if code != http.StatusOK || out.Model != "model-gamma" {
		t.Fatalf("re-pinned hermes-2 completion: code=%d model=%q, want 200/model-gamma", code, out.Model)
	}

	// 6. Stop hermes-2 -> completions refused 403; start again -> 200.
	res = doDock(http.MethodPost, "/v1/dock/instances/hermes-2/stop", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("stop hermes-2 status = %d, want 200", res.StatusCode)
	}
	_ = res.Body.Close()
	code, _ = callCompletion(tok2, "model-gamma")
	if code != http.StatusForbidden {
		t.Fatalf("stopped hermes-2 completion status = %d, want 403", code)
	}

	res = doDock(http.MethodPost, "/v1/dock/instances/hermes-2/start", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("start hermes-2 status = %d, want 200", res.StatusCode)
	}
	_ = res.Body.Close()
	code, _ = callCompletion(tok2, "model-gamma")
	if code != http.StatusOK {
		t.Fatalf("restarted hermes-2 completion status = %d, want 200", code)
	}

	// 7. Hard security boundary: MCP gateway tool call for spawned instance still hits default-deny policy.
	mcpReq, _ := http.NewRequest(http.MethodPost, "http://"+p.dock.MCPAddr()+"/", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"shell","arguments":{}}}`))
	mcpReq.Header.Set("Authorization", "Bearer "+tok1)
	mcpReq.Header.Set("Content-Type", "application/json")
	mcpResp, err := http.DefaultClient.Do(mcpReq)
	if err != nil {
		t.Fatal(err)
	}
	var rpcResp map[string]any
	_ = json.NewDecoder(mcpResp.Body).Decode(&rpcResp)
	_ = mcpResp.Body.Close()
	if rpcResp["error"] == nil {
		t.Fatalf("expected MCP policy refusal for ungranted tool call on hermes-1, got %+v", rpcResp)
	}

	// 8. Delete hermes-2 revokes its bearer token -> 401.
	res = doDock(http.MethodDelete, "/v1/dock/instances/hermes-2", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("DELETE hermes-2 status = %d, want 200", res.StatusCode)
	}
	_ = res.Body.Close()
	code, _ = callCompletion(tok2, "model-gamma")
	if code != http.StatusUnauthorized {
		t.Fatalf("deleted hermes-2 completion status = %d, want 401", code)
	}
}

func TestDockHTTP_OneTapInstallAndCustomAgentApprovalFlow(t *testing.T) {
	p := &nodeProc{}
	stateDir := t.TempDir()
	if err := registerDockWith(p, serveOpts{state: stateDir}, &testDockRouter{}, dockDefaultPolicy{}, dockDefaultSource{}, dockDefaultRunner{}); err != nil {
		t.Fatalf("registerDockWith: %v", err)
	}
	defer p.Close()

	doDock := func(method, path string, payload any) *http.Response {
		var body []byte
		if payload != nil {
			body, _ = json.Marshal(payload)
		}
		req, _ := http.NewRequest(method, "http://127.0.0.1"+path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		p.dock.serveDockHTTP(rec, req)
		return rec.Result()
	}

	// 1. GET /v1/dock/catalog shows hermes and openclaw as available.
	res := doDock(http.MethodGet, "/v1/dock/catalog", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/dock/catalog = %d, want 200", res.StatusCode)
	}
	var cat struct {
		Adapters []dock.AdapterInstallRecord `json:"adapters"`
	}
	_ = json.NewDecoder(res.Body).Decode(&cat)
	_ = res.Body.Close()
	if len(cat.Adapters) != 3 {
		t.Fatalf("catalog count = %d, want 3", len(cat.Adapters))
	}
	{
		seen := map[string]bool{}
		for _, rec := range cat.Adapters {
			seen[rec.AdapterType] = rec.Kind == "reference"
		}
		for _, want := range []string{"hermes", "openclaw", "opencode"} {
			if !seen[want] {
				t.Fatalf("catalog missing built-in reference adapter %q: %+v", want, cat.Adapters)
			}
		}
	}

	// 2. One-tap install Hermes and OpenClaw -> ready.
	for _, name := range []string{"hermes", "openclaw", "opencode"} {
		res = doDock(http.MethodPost, "/v1/dock/install", map[string]string{"adapter_type": name})
		if res.StatusCode != http.StatusOK {
			t.Fatalf("POST /v1/dock/install (%s) = %d, want 200", name, res.StatusCode)
		}
		var out struct {
			Adapter dock.AdapterInstallRecord `json:"adapter"`
		}
		_ = json.NewDecoder(res.Body).Decode(&out)
		_ = res.Body.Close()
		if out.Adapter.State != dock.InstallReady || out.Adapter.NativeUIEnabled || !out.Adapter.PolicyEnforced {
			t.Fatalf("unexpected installed %s: %+v", name, out.Adapter)
		}
	}

	// 3. Submit custom agent -> 201 pending_approval with 0 approved capabilities.
	res = doDock(http.MethodPost, "/v1/dock/custom", map[string]any{
		"adapter_type":           "custom-coder",
		"label":                  "Custom Coder",
		"entrypoint":             "/usr/local/bin/custom-coder",
		"expected_sha256":        strings.Repeat("c", 64),
		"requested_capabilities": []string{"dock.adapter", "tools.read_file"},
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("POST /v1/dock/custom = %d, want 201", res.StatusCode)
	}
	var sub struct {
		Adapter dock.AdapterInstallRecord `json:"adapter"`
	}
	_ = json.NewDecoder(res.Body).Decode(&sub)
	_ = res.Body.Close()
	if sub.Adapter.State != dock.InstallPendingApproval || len(sub.Adapter.ApprovedCapabilities) != 0 {
		t.Fatalf("custom agent must start pending_approval/default-deny: %+v", sub.Adapter)
	}

	// 4. Unsigned approval is rejected 400.
	res = doDock(http.MethodPost, "/v1/dock/custom/custom-coder/approve", map[string]any{
		"signer":               "owner-1",
		"granted_capabilities": []string{"dock.adapter"},
	})
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("unsigned approval status = %d, want 400", res.StatusCode)
	}
	_ = res.Body.Close()

	// 5. Signed admin approval intersects capabilities and marks custom agent ready.
	res = doDock(http.MethodPost, "/v1/dock/custom/custom-coder/approve", map[string]any{
		"signer":               "owner-1",
		"signature":            "ed25519-admin-approval-sig",
		"granted_capabilities": []string{"dock.adapter", "tools.read_file", "tools.unrequested"},
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("signed approval status = %d, want 200", res.StatusCode)
	}
	var app struct {
		Adapter dock.AdapterInstallRecord `json:"adapter"`
	}
	_ = json.NewDecoder(res.Body).Decode(&app)
	_ = res.Body.Close()
	if app.Adapter.State != dock.InstallReady || len(app.Adapter.ApprovedCapabilities) != 2 {
		t.Fatalf("unexpected approved custom agent: %+v", app.Adapter)
	}

	// 6. Newly approved custom agent can immediately spawn an instance.
	res = doDock(http.MethodPost, "/v1/dock/instances", map[string]any{
		"adapter_type": "custom-coder",
		"display_name": "Custom Coder 1",
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("spawn custom-coder status = %d, want 201", res.StatusCode)
	}
	_ = res.Body.Close()
}

func TestDockHTTP_BringYourOwnCustomAgents(t *testing.T) {
	p := &nodeProc{}
	opts := serveOpts{
		state:           t.TempDir(),
		dockModelListen: "127.0.0.1:0",
	}
	if err := registerDockWith(p, opts, dockDefaultRouter{}, dockDefaultPolicy{}, dockDefaultSource{}, dockDefaultRunner{}); err != nil {
		t.Fatalf("registerDockWith: %v", err)
	}
	defer p.dock.Close()

	srv := httptest.NewServer(http.HandlerFunc(p.dock.serveDockHTTP))
	defer srv.Close()

	doDock := func(method, path string, body any) *http.Response {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatalf("encode body: %v", err)
			}
		}
		req, err := http.NewRequest(method, srv.URL+path, &buf)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("do %s %s: %v", method, path, err)
		}
		return res
	}

	// Start a live loopback HTTP custom agent responder.
	agentSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("{\"ok\":true}"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer agentSrv.Close()

	// 1. Non-loopback HTTP endpoint is rejected 400.
	res := doDock(http.MethodPost, "/v1/dock/custom-agents", map[string]any{
		"name":     "Remote Agent",
		"mode":     "http",
		"endpoint": "http://198.51.100.99:9100",
	})
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("non-loopback register status = %d, want 400", res.StatusCode)
	}
	_ = res.Body.Close()

	// 2. Register a valid loopback HTTP custom agent.
	res = doDock(http.MethodPost, "/v1/dock/custom-agents", map[string]any{
		"name":         "Local Python Agent",
		"mode":         "http",
		"endpoint":     agentSrv.URL,
		"notes":        "My 10-line local agent",
		"instructions": "Be concise and cite local files.",
	})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("register HTTP custom agent status = %d, want 201", res.StatusCode)
	}
	var created struct {
		Agent        dock.CustomAgent   `json:"agent"`
		CustomAgents []dock.CustomAgent `json:"custom_agents"`
	}
	if err := json.NewDecoder(res.Body).Decode(&created); err != nil {
		t.Fatalf("decode register: %v", err)
	}
	_ = res.Body.Close()
	if created.Agent.ID != "local-python-agent" || !created.Agent.PolicyEnforced || len(created.Agent.EnforcedHooks) == 0 {
		t.Fatalf("unexpected created agent: %+v", created.Agent)
	}
	if !strings.HasPrefix(created.Agent.ModelEndpointURL, "http://127.0.0.1:") {
		t.Fatalf("expected loopback model_endpoint_url, got %q", created.Agent.ModelEndpointURL)
	}

	// 3. Immutable HarnessSetup is bound and exposed on dockWiring.
	if hs, ok := p.dock.HarnessProfile("local-python-agent"); !ok || hs == nil {
		t.Fatalf("expected HarnessProfile for registered custom agent")
	}

	// 4. Health check against the live loopback agent succeeds.
	res = doDock(http.MethodPost, "/v1/dock/custom-agents/local-python-agent/health", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("health check status = %d, want 200", res.StatusCode)
	}
	var hc struct {
		Health dock.CustomAgentHealth `json:"health"`
	}
	if err := json.NewDecoder(res.Body).Decode(&hc); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	_ = res.Body.Close()
	if !hc.Health.Healthy || hc.Health.Status != "ok" || hc.Health.StatusCode != 200 {
		t.Fatalf("unexpected health response: %+v", hc.Health)
	}

	// 5. Update agent metadata.
	res = doDock(http.MethodPut, "/v1/dock/custom-agents/local-python-agent", map[string]any{
		"name":        "Local Python Agent v2",
		"mode":        "http",
		"endpoint":    agentSrv.URL,
		"health_path": "/health",
		"notes":       "Updated notes",
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("update custom agent status = %d, want 200", res.StatusCode)
	}
	_ = res.Body.Close()

	// 6. List via GET /v1/dock/custom-agents.
	res = doDock(http.MethodGet, "/v1/dock/custom-agents", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("list custom agents status = %d, want 200", res.StatusCode)
	}
	var listed struct {
		CustomAgents []dock.CustomAgent `json:"custom_agents"`
	}
	if err := json.NewDecoder(res.Body).Decode(&listed); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	_ = res.Body.Close()
	if len(listed.CustomAgents) != 1 || listed.CustomAgents[0].Name != "Local Python Agent v2" {
		t.Fatalf("unexpected list: %+v", listed.CustomAgents)
	}

	// 7. Delete agent.
	res = doDock(http.MethodDelete, "/v1/dock/custom-agents/local-python-agent", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("delete custom agent status = %d, want 200", res.StatusCode)
	}
	_ = res.Body.Close()

	res = doDock(http.MethodGet, "/v1/dock/custom-agents/local-python-agent", nil)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("get deleted agent status = %d, want 404", res.StatusCode)
	}
	_ = res.Body.Close()
}
