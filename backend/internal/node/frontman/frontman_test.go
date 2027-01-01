package frontman

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStore_DefaultAndAtomicPersist0600(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "frontman")
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	cfg := st.Get()
	if cfg.Role != RoleFrontman {
		t.Fatalf("default role = %q, want %q", cfg.Role, RoleFrontman)
	}
	if !cfg.Routing.AutoDelegate || !cfg.Routing.AllowExplicitOverride || !cfg.Routing.FallbackToFrontman {
		t.Fatalf("unexpected default routing policy: %+v", cfg.Routing)
	}
	if len(cfg.Specialists) != 3 {
		t.Fatalf("default specialists = %d, want 3", len(cfg.Specialists))
	}

	fmModel := "qwen-fast-4b"
	fmEngine := "ollama"
	minChars := 180
	specs := []SpecialistConfig{
		{ID: "research", Label: "Research Specialist", Category: CategoryResearch, EngineID: "ollama", Model: "qwen-32b", Enabled: true},
		{ID: "coding", Label: "Coding Specialist", Category: CategoryCoding, EngineID: "magnitude", Model: "coder-32b", Enabled: true},
		{ID: "reasoning", Label: "Deep Reasoning Specialist", Category: CategoryReasoning, EngineID: "ollama", Model: "reasoner-70b", Enabled: true},
	}
	updated, err := st.Update(Patch{
		Frontman:    &FrontmanBindingPatch{EngineID: &fmEngine, Model: &fmModel},
		Specialists: &specs,
		Routing:     &RoutingPolicyPatch{MinHeavyChars: &minChars},
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if updated.Frontman.Model != fmModel || updated.Frontman.EngineID != fmEngine || updated.Routing.MinHeavyChars != minChars {
		t.Fatalf("unexpected updated config: %+v", updated)
	}

	info, err := os.Stat(filepath.Join(dir, configFileName))
	if err != nil {
		t.Fatalf("stat config.json: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("config.json perm = %o, want 0600", perm)
	}

	reloaded, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	got := reloaded.Get()
	if got.Frontman.Model != fmModel || len(got.Specialists) != 3 || got.Specialists[1].Model != "coder-32b" {
		t.Fatalf("reloaded mismatch: %+v", got)
	}
}

func TestRoute_QuickVsSpecialistAndFallbacks(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Frontman.EngineID = "ollama"
	cfg.Frontman.Model = "fast-4b"
	cfg.Specialists = []SpecialistConfig{
		{ID: "research", Label: "Research Specialist", Category: CategoryResearch, EngineID: "ollama", Model: "research-32b", Enabled: true},
		{ID: "coding", Label: "Coding Specialist", Category: CategoryCoding, EngineID: "magnitude", Model: "coder-32b", Enabled: true},
		{ID: "reasoning", Label: "Deep Reasoning Specialist", Category: CategoryReasoning, EngineID: "ollama", Model: "reasoner-70b", Enabled: true},
	}

	d := Route("Set a timer note for groceries and remind me to grab milk.", cfg, "llama.cpp", nil)
	if d.Handler != HandlerFrontman || d.Delegated || d.Fallback {
		t.Fatalf("quick prompt should stay on Frontman: %+v", d)
	}
	if d.EngineID != "ollama" || d.Model != "fast-4b" {
		t.Fatalf("unexpected frontman binding: %+v", d)
	}

	d = Route("Please refactor this Go function and write a unit test for it.", cfg, "llama.cpp", nil)
	if d.Handler != HandlerSpecialist || !d.Delegated || d.Category != CategoryCoding || d.Model != "coder-32b" || d.EngineID != "magnitude" {
		t.Fatalf("coding prompt should delegate to Coding Specialist: %+v", d)
	}

	d = Route("Do a deep dive and compare and contrast local vector stores.", cfg, "llama.cpp", nil)
	if d.Handler != HandlerSpecialist || !d.Delegated || d.Category != CategoryResearch || d.Model != "research-32b" {
		t.Fatalf("research prompt should delegate to Research Specialist: %+v", d)
	}

	longPrompt := "Please analyze the following architectural constraints in detail: " + strings.Repeat("constraint detail ", 20)
	d = Route(longPrompt, cfg, "llama.cpp", nil)
	if d.Handler != HandlerSpecialist || !d.Delegated || d.Category != CategoryReasoning || d.Model != "reasoner-70b" {
		t.Fatalf("long analytical prompt should delegate to Deep Reasoning Specialist: %+v", d)
	}

	d = Route("/research solar battery storage", cfg, "llama.cpp", nil)
	if !d.Delegated || d.Category != CategoryResearch || d.Override != CategoryResearch || d.CleanPrompt != "solar battery storage" {
		t.Fatalf("explicit /research override failed: %+v", d)
	}

	d = Route("/frontman write a function to add two numbers", cfg, "llama.cpp", nil)
	if d.Handler != HandlerFrontman || d.Delegated || d.Override != HandlerFrontman || d.CleanPrompt != "write a function to add two numbers" {
		t.Fatalf("explicit /frontman override failed: %+v", d)
	}

	d = Route("Debug this stack trace in TypeScript", cfg, "llama.cpp", func(engineID, model string) bool {
		return false
	})
	if d.Handler != HandlerFrontman || d.Delegated || !d.Fallback || d.FallbackReason != FallbackUnreachable {
		t.Fatalf("expected unreachable fallback to Frontman: %+v", d)
	}

	unconfigured := DefaultConfig()
	d = Route("Write a function to parse CSV files", unconfigured, "llama.cpp", nil)
	if d.Handler != HandlerFrontman || d.Delegated || !d.Fallback || d.FallbackReason != FallbackNoSpecialist {
		t.Fatalf("expected unconfigured fallback to Frontman: %+v", d)
	}
}
