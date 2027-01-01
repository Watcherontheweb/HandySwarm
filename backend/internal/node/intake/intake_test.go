package intake

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const clearJSON = `{"clear": true, "questions": [], "brief": {"goal": "Write a haiku about rain", "context": "", "constraints": "", "deliverable": "one haiku", "done_when": "haiku written", "output_format": "three lines"}, "task_class": "writing", "confidence": 0.9}`

const unclearJSON = `Here you go:
{"clear": false, "questions": [{"question": "How long should the report be?", "options": ["One page", "Three pages", "Full report"], "recommended": 1}, {"question": "Who is it for?", "options": ["Me", "My team"], "recommended": "My team"}], "brief": {"goal": "Write a report on drip irrigation"}, "task_class": "writing", "confidence": 0.6}`

func mock(replies ...string) (ModelFunc, *int) {
	n := 0
	return func(ctx context.Context, system, user string) (string, error) {
		i := n
		n++
		if i >= len(replies) {
			i = len(replies) - 1
		}
		if replies[i] == "ERR" {
			return "", errors.New("model down")
		}
		return replies[i], nil
	}, &n
}

func TestRunClear(t *testing.T) {
	m, n := mock(clearJSON)
	d := Run(context.Background(), m, "write a haiku about rain please", nil)
	if d.Fallback || d.Result == nil || !d.Result.Clear || len(d.Result.Questions) != 0 {
		t.Fatalf("clear case: %+v", d)
	}
	if *n != 1 || d.Attempts != 1 {
		t.Fatalf("clear case should call the model once, got %d", *n)
	}
	if d.Result.Brief.Goal != "Write a haiku about rain" || d.Result.TaskClass != "writing" {
		t.Fatalf("brief not parsed: %+v", d.Result)
	}
}

func TestRunUnclear(t *testing.T) {
	m, _ := mock(unclearJSON)
	d := Run(context.Background(), m, "write a report on drip irrigation for the garden", nil)
	if d.Fallback || d.Result == nil || d.Result.Clear {
		t.Fatalf("unclear case: %+v", d)
	}
	if len(d.Result.Questions) != 2 {
		t.Fatalf("want 2 questions, got %d", len(d.Result.Questions))
	}
	if d.Result.Questions[0].Recommended != 1 || d.Result.Questions[1].Recommended != 1 {
		t.Fatalf("recommended not parsed: %+v", d.Result.Questions)
	}
	defs := DefaultAnswers(d.Result.Questions)
	if defs[0].Answer != "Three pages" || !defs[0].Default || defs[1].Answer != "My team" {
		t.Fatalf("defaults: %+v", defs)
	}
}

func TestRunBadJSONRetriesOnceThenFallsBack(t *testing.T) {
	m, n := mock("not json at all", "{broken")
	d := Run(context.Background(), m, "write a report on drip irrigation for the garden", nil)
	if !d.Fallback || d.Result != nil {
		t.Fatalf("bad JSON should fall back: %+v", d)
	}
	if *n != 2 || d.Attempts != 2 {
		t.Fatalf("want exactly one retry (2 calls), got %d", *n)
	}
}

func TestRunBadThenGood(t *testing.T) {
	m, n := mock("garbage", clearJSON)
	d := Run(context.Background(), m, "write a haiku about rain please", nil)
	if d.Fallback || d.Result == nil || *n != 2 {
		t.Fatalf("retry should recover: %+v calls=%d", d, *n)
	}
}

func TestRunModelErrorFallsBack(t *testing.T) {
	m, _ := mock("ERR")
	d := Run(context.Background(), m, "write a haiku about rain please", nil)
	if !d.Fallback || d.Error == "" {
		t.Fatalf("model error should fall back: %+v", d)
	}
	if d := Run(context.Background(), nil, "x", nil); !d.Fallback {
		t.Fatal("nil model should fall back")
	}
}

func TestParseStrict(t *testing.T) {
	bad := []string{
		`{"clear": true, "brief": {"goal": "x"}, "task_class": "chat"}`,                                                                            // no confidence
		`{"clear": true, "brief": {"goal": ""}, "task_class": "chat", "confidence": 0.5}`,                                                          // empty goal
		`{"clear": false, "questions": [{"question": "q", "options": ["only one"], "recommended": 0}], "brief": {"goal": "x"}, "confidence": 0.5}`, // 1 option
		`{"clear": false, "questions": [{"question": "q", "options": ["a","b"], "recommended": 5}], "brief": {"goal": "x"}, "confidence": 0.5}`,    // bad recommended
		`{"clear": false, "questions": [{"question":"1","options":["a","b"],"recommended":0},{"question":"2","options":["a","b"],"recommended":0},{"question":"3","options":["a","b"],"recommended":0},{"question":"4","options":["a","b"],"recommended":0}], "brief": {"goal": "x"}, "confidence": 0.5}`,
		`{"clear": true, "brief": {"goal": "x"}, "confidence": 3}`, // confidence out of range
		`{"brief": {"goal": "x"}, "confidence": 0.3}`,              // no clear
	}
	for i, b := range bad {
		if _, err := ParseResult(b); err == nil {
			t.Errorf("case %d should be rejected: %s", i, b)
		}
	}
}

func TestSkipHeuristic(t *testing.T) {
	cases := []struct {
		mode, prompt string
		raw, swarm   bool
		want         bool
	}{
		{ModeAuto, "hi", false, false, false},
		{ModeAuto, "Hello there, how are you?", false, false, false},
		{ModeAuto, "thanks!", false, false, false},
		{ModeAlways, "hey", false, false, false},
		{ModeAuto, "What is the capital of France?", false, false, false},
		{ModeAlways, "What is the capital of France?", false, false, true},
		{ModeAuto, "Build a website for my landscaping business and then write the launch plan", false, false, true},
		{ModeAuto, strings.Repeat("please explain this topic in detail. ", 10), false, false, true},
		{ModeAuto, "short swarm job text here", false, true, true},
		{ModeOff, strings.Repeat("long ", 100), false, true, false},
		{ModeAlways, "Build a website for my business please", true, false, false},
	}
	for i, c := range cases {
		got, why := ShouldRun(c.mode, c.prompt, c.raw, c.swarm)
		if got != c.want {
			t.Errorf("case %d (%q): got %v (%s), want %v", i, c.prompt, got, why, c.want)
		}
	}
	if p, raw := StripRaw("/raw build me a thing"); !raw || p != "build me a thing" {
		t.Fatalf("StripRaw: %q %v", p, raw)
	}
	if p, raw := StripRaw("build /raw thing"); raw || p != "build /raw thing" {
		t.Fatalf("StripRaw should only match a prefix: %q %v", p, raw)
	}
}

func TestRenderBriefKeepsOriginal(t *testing.T) {
	s := RenderBrief("make it nice", Brief{Goal: "Make a logo", OutputFormat: "PNG"}, []Answer{{Question: "Color?", Answer: "Blue"}})
	for _, want := range []string{"Goal: Make a logo", "Output format: PNG", "Answered: Color? -> Blue", "Original request (for reference):\nmake it nice"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in %q", want, s)
		}
	}
}
