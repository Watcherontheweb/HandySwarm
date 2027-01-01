package fastswitch

import (
	"path/filepath"
	"reflect"
	"testing"
)

func feed(d *Detector, machine, task string, models ...string) {
	for _, m := range models {
		d.Observe(Use{MachineID: machine, MachineName: "Machine " + machine, Model: m, Runtime: "vllm", Task: task})
	}
}

func TestDetector_FrequentBackAndForthSuggests(t *testing.T) {
	d := New(filepath.Join(t.TempDir(), "fast-switch.json"))
	feed(d, "m1", "task-a", "coder", "writer", "coder", "writer")
	s := d.Suggestions()
	if len(s) != 1 {
		t.Fatalf("suggestions = %d, want 1: %+v", len(s), s)
	}
	if s[0].MachineID != "m1" || s[0].MachineName != "Machine m1" || s[0].Runtime != "vllm" {
		t.Fatalf("bad suggestion: %+v", s[0])
	}
	if !reflect.DeepEqual(s[0].Models, []string{"coder", "writer"}) {
		t.Fatalf("models = %v", s[0].Models)
	}
	if s[0].Technique != "vLLM memory-mapped model swapping" || !s[0].Supported {
		t.Fatalf("technique = %+v", s[0])
	}
}

func TestDetector_FewSwitchesOrOneWayDoNotSuggest(t *testing.T) {
	d := New(filepath.Join(t.TempDir(), "fast-switch.json"))
	feed(d, "m1", "t", "a", "b", "a")
	if s := d.Suggestions(); len(s) != 0 {
		t.Fatalf("two switches suggested: %+v", s)
	}
	feed(d, "m2", "t", "a", "b", "c", "d", "e")
	for _, s := range d.Suggestions() {
		if s.MachineID == "m2" {
			t.Fatalf("one-way sequence suggested: %+v", s)
		}
	}
	feed(d, "m3", "t", "a", "a", "a", "a", "a")
	for _, s := range d.Suggestions() {
		if s.MachineID == "m3" {
			t.Fatalf("single model suggested: %+v", s)
		}
	}
}

func TestDetector_NewTaskResetsWindow(t *testing.T) {
	d := New(filepath.Join(t.TempDir(), "fast-switch.json"))
	feed(d, "m1", "task-a", "a", "b", "a")
	feed(d, "m1", "task-b", "b")
	if s := d.Suggestions(); len(s) != 0 {
		t.Fatalf("switches across tasks suggested: %+v", s)
	}
}

func TestDetector_WindowIsBoundedByEventCount(t *testing.T) {
	d := New(filepath.Join(t.TempDir(), "fast-switch.json"))
	feed(d, "m1", "t", "a", "b", "a", "b")
	for i := 0; i < WindowUses; i++ {
		feed(d, "m1", "t", "c")
	}
	if s := d.Suggestions(); len(s) != 0 {
		t.Fatalf("old switches still counted: %+v", s)
	}
}

func TestDetector_MachinesAreIndependent(t *testing.T) {
	d := New(filepath.Join(t.TempDir(), "fast-switch.json"))
	feed(d, "m1", "t", "a", "b")
	feed(d, "m2", "t", "b", "a")
	if s := d.Suggestions(); len(s) != 0 {
		t.Fatalf("cross-machine switches suggested: %+v", s)
	}
}

func TestSettings_EnableDismissPersist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fast-switch.json")
	d := New(path)
	feed(d, "m1", "t", "a", "b", "a", "b")
	if err := d.SetEnabled("m1", true); err != nil {
		t.Fatal(err)
	}
	if s := d.Suggestions(); len(s) != 0 {
		t.Fatalf("enabled machine still suggested: %+v", s)
	}
	if !d.Enabled("m1") {
		t.Fatal("not enabled")
	}
	d2 := New(path)
	if !d2.Enabled("m1") {
		t.Fatal("enabled setting not persisted")
	}
	if err := d2.SetEnabled("m1", false); err != nil {
		t.Fatal(err)
	}
	feed(d2, "m1", "t", "a", "b", "a", "b")
	if s := d2.Suggestions(); len(s) != 1 {
		t.Fatalf("after disable want suggestion again, got %+v", s)
	}
	if err := d2.Dismiss("m1", []string{"b", "a"}); err != nil {
		t.Fatal(err)
	}
	if s := d2.Suggestions(); len(s) != 0 {
		t.Fatalf("dismissed set still suggested: %+v", s)
	}
	d3 := New(path)
	feed(d3, "m1", "t", "a", "b", "a", "b")
	if s := d3.Suggestions(); len(s) != 0 {
		t.Fatalf("dismissal not persisted: %+v", s)
	}
	// A different model set on the same machine may be suggested again.
	feed(d3, "m1", "t2", "x", "y", "x", "y")
	if s := d3.Suggestions(); len(s) != 1 {
		t.Fatalf("new model set should be suggested, got %+v", s)
	}
}

func TestCapability_PerRuntime(t *testing.T) {
	cases := map[string]string{
		"vllm":      "vLLM memory-mapped model swapping",
		"sglang":    "SGLang radix cache hot-loading",
		"mlx":       "MLX mmap'd weights for fast cold starts",
		"llama.cpp": "llama.cpp memory-mapped weights and model keep-alive",
		"ollama":    "Ollama model keep-alive",
	}
	for rt, want := range cases {
		c := CapabilityFor(rt)
		if !c.Supported || c.Technique != want {
			t.Errorf("%s: %+v want %q", rt, c, want)
		}
	}
	c := CapabilityFor("some-unknown-engine")
	if c.Supported || c.Technique == "" || c.Description == "" {
		t.Errorf("unknown runtime should be honestly unsupported: %+v", c)
	}
}

func TestLaunchPlan_FlagsOnlyWhenEnabled(t *testing.T) {
	want := map[string][]string{
		"vllm":      {"--load-format=safetensors", "--enable-sleep-mode"},
		"sglang":    {"--enable-weights-cpu-backup"},
		"mlx":       {"--lazy"},
		"llama.cpp": {"--mmap"},
	}
	for rt, args := range want {
		if p := LaunchPlan(rt, false); len(p.Args) != 0 || len(p.Env) != 0 {
			t.Errorf("%s disabled: %+v", rt, p)
		}
		p := LaunchPlan(rt, true)
		if !reflect.DeepEqual(p.Args, args) {
			t.Errorf("%s enabled args = %v want %v", rt, p.Args, args)
		}
	}
	if p := LaunchPlan("ollama", true); p.Env["OLLAMA_KEEP_ALIVE"] == "" {
		t.Errorf("ollama enabled env = %v", p.Env)
	}
	if p := LaunchPlan("unknown", true); len(p.Args) != 0 || len(p.Env) != 0 || p.Supported {
		t.Errorf("unknown enabled: %+v", p)
	}
}
