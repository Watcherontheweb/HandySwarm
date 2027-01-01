package workers_test

import (
	"reflect"
	"strings"
	"testing"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/perms"
	"skeinworks/shim/internal/workers"
)

// userWithTools builds a synthetic user whose agent advertises the given tool list. It uses reflection so the test
// does not depend on the concrete agent type name, only on the fields internal/workers itself reads.
func userWithTools(t *testing.T, tools ...string) *model.User {
	t.Helper()
	u := &model.User{}
	uv := reflect.ValueOf(u).Elem()
	f := uv.FieldByName("Agent")
	if !f.IsValid() {
		t.Fatal("model.User has no Agent field")
	}
	if f.Kind() != reflect.Pointer {
		t.Fatalf("model.User.Agent is a %s, want a pointer", f.Kind())
	}
	av := reflect.New(f.Type().Elem())
	if len(tools) > 0 {
		tv := av.Elem().FieldByName("Tools")
		if !tv.IsValid() || tv.Kind() != reflect.Slice {
			t.Fatal("the agent record has no Tools slice")
		}
		s := reflect.MakeSlice(tv.Type(), len(tools), len(tools))
		for i, name := range tools {
			s.Index(i).SetString(name)
		}
		tv.Set(s)
	}
	f.Set(av)
	return u
}

func TestG3Workers_ToolName_stripsAnnotation(t *testing.T) {
	cases := []struct{ in, want string }{
		{"search_web (gated)", "search_web"},
		{"web_fetch", "web_fetch"},
		{"run_tests (guarded, strict)", "run_tests"},
		{"lint", "lint"},
	}
	for _, c := range cases {
		if got := workers.ToolName(c.in); got != c.want {
			t.Errorf("ToolName(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestG3Workers_ToolName_keepsPlainAndOddNames(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", ""},
		{"digest", "digest"},
		{" read_file", " read_file"},
		{"a b c", "a"},
	}
	for _, c := range cases {
		if got := workers.ToolName(c.in); got != c.want {
			t.Errorf("ToolName(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestG3Workers_Shorten_collapsesWhitespace(t *testing.T) {
	if got, want := workers.Shorten("  a   b \t c  ", 60), "a b c"; got != want {
		t.Errorf("Shorten collapsed whitespace to %q, want %q", got, want)
	}
	if got, want := workers.Shorten("", 60), ""; got != want {
		t.Errorf("Shorten of the empty string = %q, want %q", got, want)
	}
}

func TestG3Workers_Shorten_trimsWithEllipsis(t *testing.T) {
	if got, want := workers.Shorten("héllo wörld", 5), "héll…"; got != want {
		t.Errorf("Shorten by runes = %q, want %q", got, want)
	}
	if got, want := workers.Shorten("abc", 3), "abc"; got != want {
		t.Errorf("Shorten at exactly the limit = %q, want %q", got, want)
	}
	if got, want := workers.Shorten("abcd", 3), "ab…"; got != want {
		t.Errorf("Shorten one over the limit = %q, want %q", got, want)
	}
}

func TestG3Workers_Plan_webSearchWinsOverFetch(t *testing.T) {
	u := userWithTools(t, "search_web (gated)", "web_fetch")
	plan := workers.Plan(u, "please search the web for a summary")
	if len(plan) != 1 {
		t.Fatalf("Plan produced %d tools, want 1: %+v", len(plan), plan)
	}
	if plan[0].Name != "search_web" {
		t.Errorf("Plan chose %q, want search_web", plan[0].Name)
	}
	if want := `"please search the web for a summary" safe=strict`; plan[0].Args != want {
		t.Errorf("Plan args = %q, want %q", plan[0].Args, want)
	}
	if want := perms.WebAccess | perms.UseTools; plan[0].Need != want {
		t.Errorf("Plan need = %#x, want %#x", plan[0].Need, want)
	}
}

func TestG3Workers_Plan_webFetchFallback(t *testing.T) {
	u := userWithTools(t, "web_fetch")
	plan := workers.Plan(u, "fetch the latest news")
	if len(plan) != 1 {
		t.Fatalf("Plan produced %d tools, want 1: %+v", len(plan), plan)
	}
	if plan[0].Name != "web_fetch" {
		t.Errorf("Plan chose %q, want web_fetch", plan[0].Name)
	}
	if want := `"fetch the latest news"`; plan[0].Args != want {
		t.Errorf("Plan args = %q, want %q", plan[0].Args, want)
	}
	if want := perms.WebAccess | perms.UseTools; plan[0].Need != want {
		t.Errorf("Plan need = %#x, want %#x", plan[0].Need, want)
	}
}

func TestG3Workers_Plan_longPromptIsShortenedInArgs(t *testing.T) {
	u := userWithTools(t, "search_web")
	prompt := strings.Repeat("a", 70) + " search"
	plan := workers.Plan(u, prompt)
	if len(plan) != 1 {
		t.Fatalf("Plan produced %d tools, want 1: %+v", len(plan), plan)
	}
	want := `"` + strings.Repeat("a", 59) + `…" safe=strict`
	if plan[0].Args != want {
		t.Errorf("Plan args = %q, want %q", plan[0].Args, want)
	}
}

func TestG3Workers_Plan_runTestsAddsReadFirst(t *testing.T) {
	u := userWithTools(t, "run_tests")
	plan := workers.Plan(u, "check that the build still passes")
	if len(plan) != 2 {
		t.Fatalf("Plan produced %d tools, want 2: %+v", len(plan), plan)
	}
	if plan[0].Name != "read_file" || plan[0].Args != "frontend/src/lib/guardrails.ts" {
		t.Errorf("Plan[0] = %+v, want read_file of frontend/src/lib/guardrails.ts", plan[0])
	}
	if plan[1].Name != "run_tests" || plan[1].Args != "npm run typecheck && npm run build" {
		t.Errorf("Plan[1] = %+v, want run_tests of the typecheck and build command", plan[1])
	}
	if want := perms.UseTools; plan[0].Need != want || plan[1].Need != want {
		t.Errorf("Plan needs = %#x, %#x, want %#x each", plan[0].Need, plan[1].Need, want)
	}
}

func TestG3Workers_Plan_lintOnly(t *testing.T) {
	u := userWithTools(t, "lint")
	plan := workers.Plan(u, "lint the current diff")
	if len(plan) != 1 {
		t.Fatalf("Plan produced %d tools, want 1: %+v", len(plan), plan)
	}
	if plan[0].Name != "lint" || plan[0].Args != "spike/current-diff" {
		t.Errorf("Plan[0] = %+v, want lint of spike/current-diff", plan[0])
	}
	if want := perms.UseTools; plan[0].Need != want {
		t.Errorf("Plan need = %#x, want %#x", plan[0].Need, want)
	}
}

func TestG3Workers_Plan_queueJob(t *testing.T) {
	u := userWithTools(t, "queue_job")
	plan := workers.Plan(u, "queue a job")
	if len(plan) != 1 {
		t.Fatalf("Plan produced %d tools, want 1: %+v", len(plan), plan)
	}
	if plan[0].Name != "queue_job" || plan[0].Args != `"queue a job"` {
		t.Errorf("Plan[0] = %+v, want queue_job of the quoted prompt", plan[0])
	}
	if want := perms.QueueJobs; plan[0].Need != want {
		t.Errorf("Plan need = %#x, want %#x", plan[0].Need, want)
	}
}

func TestG3Workers_Plan_explainNeedsNothing(t *testing.T) {
	u := userWithTools(t, "explain")
	plan := workers.Plan(u, "explain this")
	if len(plan) != 1 {
		t.Fatalf("Plan produced %d tools, want 1: %+v", len(plan), plan)
	}
	if plan[0].Name != "explain" || plan[0].Args != `"explain this"` {
		t.Errorf("Plan[0] = %+v, want explain of the quoted prompt", plan[0])
	}
	if plan[0].Need != 0 {
		t.Errorf("Plan need = %#x, want 0", plan[0].Need)
	}
}

func TestG3Workers_Plan_noAgentNoPlan(t *testing.T) {
	if plan := workers.Plan(&model.User{}, "search the web"); len(plan) != 0 {
		t.Errorf("Plan for a user with no agent = %+v, want no tools", plan)
	}
}

func TestG3Workers_Plan_unplannedToolsAreNotUsed(t *testing.T) {
	u := userWithTools(t, "digest", "read_file")
	if plan := workers.Plan(u, "check that the build still passes"); len(plan) != 0 {
		t.Errorf("Plan = %+v, want no tools when only digest and read_file are advertised", plan)
	}
}

func TestG3Workers_Need_unionsBits(t *testing.T) {
	if got := workers.Need(nil); got != 0 {
		t.Errorf("Need of an empty plan = %#x, want 0", got)
	}
	plan := []model.PlannedTool{
		{Name: "search_web", Need: perms.WebAccess | perms.UseTools},
		{Name: "queue_job", Need: perms.QueueJobs},
	}
	want := perms.WebAccess | perms.UseTools | perms.QueueJobs
	if got := workers.Need(plan); got != want {
		t.Errorf("Need = %#x, want %#x", got, want)
	}
}

func TestG3Workers_EventTerminal(t *testing.T) {
	terminal := []string{workers.EvDone, workers.EvFailed, workers.EvCanceled}
	for _, typ := range terminal {
		if !(workers.Event{Type: typ}).Terminal() {
			t.Errorf("Event %q is not terminal", typ)
		}
	}
	open := []string{workers.EvStarted, workers.EvToolStart, workers.EvToolEnd, workers.EvChunk, workers.EvProgress}
	for _, typ := range open {
		if (workers.Event{Type: typ}).Terminal() {
			t.Errorf("Event %q is wrongly terminal", typ)
		}
	}
	if (workers.Event{}).Terminal() {
		t.Error("an event with no type is wrongly terminal")
	}
}
