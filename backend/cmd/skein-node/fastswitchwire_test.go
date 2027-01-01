package main

import (
	"net/http"
	"path/filepath"
	"testing"

	"skeinworks/shim/internal/node/fastswitch"
)

func TestFastSwitch_AdminSeesSuggestionAndEnables(t *testing.T) {
	fx := newModelFixture(t, true)
	fx.mw.fastSwitch = fastswitch.New(filepath.Join(fx.dir, "fast-switch.json"))
	for _, m := range []string{"coder", "writer", "coder", "writer"} {
		fx.mw.fastSwitch.Observe(fastswitch.Use{MachineID: "local", MachineName: "This computer", Model: m, Runtime: "sglang", Task: "c-1"})
	}
	rec := fx.do(http.MethodGet, "/v1/models/fast-switch", "sid-owner", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("owner GET: %d %s", rec.Code, rec.Body.String())
	}
	out := decodeJSON(t, rec)
	sugs, _ := out["suggestions"].([]any)
	if len(sugs) != 1 {
		t.Fatalf("suggestions: %s", rec.Body.String())
	}
	s0 := sugs[0].(map[string]any)
	if s0["technique"] != "SGLang radix cache hot-loading" {
		t.Fatalf("technique: %v", s0)
	}

	rec = fx.do(http.MethodPost, "/v1/models/fast-switch", "sid-owner", map[string]any{"machine_id": "local", "enabled": true})
	if rec.Code != http.StatusOK {
		t.Fatalf("owner enable: %d %s", rec.Code, rec.Body.String())
	}
	reloaded := fastswitch.New(filepath.Join(fx.dir, "fast-switch.json"))
	if !reloaded.Enabled("local") {
		t.Fatal("enable not persisted")
	}
	out = decodeJSON(t, fx.do(http.MethodGet, "/v1/models/fast-switch", "sid-owner", nil))
	if sugs, _ := out["suggestions"].([]any); len(sugs) != 0 {
		t.Fatalf("suggestion remains after enable: %v", sugs)
	}
	machines, _ := out["machines"].([]any)
	if len(machines) != 1 {
		t.Fatalf("machines: %v", out)
	}
	m0 := machines[0].(map[string]any)
	if m0["enabled"] != true {
		t.Fatalf("machine not enabled: %v", m0)
	}
	plan, _ := m0["launch"].(map[string]any)
	if args, _ := plan["args"].([]any); len(args) == 0 {
		t.Fatalf("enabled machine has no fast-swap config: %v", m0)
	}
}

func TestFastSwitch_Dismiss(t *testing.T) {
	fx := newModelFixture(t, true)
	fx.mw.fastSwitch = fastswitch.New(filepath.Join(fx.dir, "fast-switch.json"))
	for _, m := range []string{"a", "b", "a", "b"} {
		fx.mw.fastSwitch.Observe(fastswitch.Use{MachineID: "local", MachineName: "This computer", Model: m, Runtime: "mlx", Task: "c"})
	}
	rec := fx.do(http.MethodPost, "/v1/models/fast-switch", "sid-owner", map[string]any{"machine_id": "local", "dismiss": true, "models": []string{"a", "b"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("dismiss: %d %s", rec.Code, rec.Body.String())
	}
	out := decodeJSON(t, fx.do(http.MethodGet, "/v1/models/fast-switch", "sid-owner", nil))
	if sugs, _ := out["suggestions"].([]any); len(sugs) != 0 {
		t.Fatalf("dismissed suggestion remains: %v", sugs)
	}
}

func TestFastSwitch_NonAdminsGetEmptyReadAndCannotWrite(t *testing.T) {
	fx := newModelFixture(t, true)
	fx.mw.fastSwitch = fastswitch.New(filepath.Join(fx.dir, "fast-switch.json"))
	for _, m := range []string{"a", "b", "a", "b"} {
		fx.mw.fastSwitch.Observe(fastswitch.Use{MachineID: "local", Model: m, Runtime: "vllm", Task: "c"})
	}
	for _, sid := range []string{"sid-adult", "sid-agent"} {
		rec := fx.do(http.MethodGet, "/v1/models/fast-switch", sid, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s GET: %d want 200", sid, rec.Code)
		}
		out := decodeJSON(t, rec)
		if sugs, _ := out["suggestions"].([]any); len(sugs) != 0 {
			t.Fatalf("%s saw suggestions: %v", sid, sugs)
		}
		if out["admin"] != false {
			t.Fatalf("%s admin flag: %v", sid, out["admin"])
		}
	}
	if rec := fx.do(http.MethodPost, "/v1/models/fast-switch", "sid-adult", map[string]any{"machine_id": "local", "enabled": true}); rec.Code != http.StatusForbidden {
		t.Fatalf("adult POST: %d want 403", rec.Code)
	}
	if rec := fx.do(http.MethodGet, "/v1/models/fast-switch", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth GET: %d want 401", rec.Code)
	}
}
