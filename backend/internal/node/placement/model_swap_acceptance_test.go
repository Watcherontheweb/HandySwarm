package placement

import (
	"math"
	"testing"
	"time"
)

func TestSwapAcceptance(t *testing.T) {
	base := ModelSwapInput{CurrentModel: "model-a", TargetModel: "model-b", Idle: true, JobTokens: 1000,
		CurrentTokensPerSec: 10, TargetTokensPerSec: 20, LoadTime: 30 * time.Second, SinceLastSwap: 5 * time.Minute}
	cases := []struct {
		name string
		edit func(*ModelSwapInput)
		want bool
	}{
		{"worthwhile", func(x *ModelSwapInput) {}, true},
		{"same model", func(x *ModelSwapInput) { x.TargetModel = "model-a" }, false},
		{"empty target", func(x *ModelSwapInput) { x.TargetModel = "" }, false},
		{"busy", func(x *ModelSwapInput) { x.Idle = false }, false},
		{"empty job", func(x *ModelSwapInput) { x.JobTokens = 0 }, false},
		{"negative job", func(x *ModelSwapInput) { x.JobTokens = -1 }, false},
		{"negative current", func(x *ModelSwapInput) { x.CurrentTokensPerSec = -1 }, false},
		{"zero target", func(x *ModelSwapInput) { x.TargetTokensPerSec = 0 }, false},
		{"negative target", func(x *ModelSwapInput) { x.TargetTokensPerSec = -1 }, false},
		{"nan current", func(x *ModelSwapInput) { x.CurrentTokensPerSec = math.NaN() }, false},
		{"nan target", func(x *ModelSwapInput) { x.TargetTokensPerSec = math.NaN() }, false},
		{"inf current", func(x *ModelSwapInput) { x.CurrentTokensPerSec = math.Inf(1) }, false},
		{"inf target", func(x *ModelSwapInput) { x.TargetTokensPerSec = math.Inf(-1) }, false},
		{"negative load", func(x *ModelSwapInput) { x.LoadTime = -1 }, false},
		{"negative since", func(x *ModelSwapInput) { x.SinceLastSwap = -1 }, false},
		{"negative cooldown", func(x *ModelSwapInput) { x.Cooldown = -1 }, false},
		{"default cooldown short", func(x *ModelSwapInput) { x.SinceLastSwap = 5*time.Minute - time.Nanosecond }, false},
		{"cooldown equality", func(x *ModelSwapInput) { x.SinceLastSwap = 5 * time.Minute }, true},
		{"custom cooldown short", func(x *ModelSwapInput) { x.Cooldown = 10 * time.Minute }, false},
		{"custom cooldown equal", func(x *ModelSwapInput) { x.Cooldown = time.Minute; x.SinceLastSwap = time.Minute }, true},
		{"small job", func(x *ModelSwapInput) { x.JobTokens = 100 }, false},
		{"break even", func(x *ModelSwapInput) { x.JobTokens = 600 }, false},
		{"slower target", func(x *ModelSwapInput) { x.TargetTokensPerSec = 5; x.LoadTime = 0 }, false},
		{"zero load improvement", func(x *ModelSwapInput) { x.LoadTime = 0 }, true},
		{"current cannot run", func(x *ModelSwapInput) { x.CurrentTokensPerSec = 0 }, true},
		{"current cannot run cooldown", func(x *ModelSwapInput) { x.CurrentTokensPerSec = 0; x.SinceLastSwap = 0 }, false},
		{"large job", func(x *ModelSwapInput) { x.JobTokens = 1000000 }, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			x := base
			c.edit(&x)
			before := x
			got, reason := ShouldSwapModel(x)
			if got != c.want {
				t.Fatalf("got %v (%q), want %v", got, reason, c.want)
			}
			if got && reason != "" {
				t.Fatalf("success reason %q", reason)
			}
			if !got && reason == "" {
				t.Fatal("refusal needs a reason")
			}
			if c.name != "nan current" && c.name != "nan target" && x != before {
				t.Fatal("changed input")
			}
		})
	}
}
