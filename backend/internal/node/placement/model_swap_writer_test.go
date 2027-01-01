// FILE: internal/node/placement/model_swap_writer_test.go
package placement

import (
	"math"
	"testing"
	"time"
)

func TestModelSwapWriterAdditionalCases(t *testing.T) {
	base := ModelSwapInput{
		CurrentModel:        "model-a",
		TargetModel:         "model-b",
		Idle:                true,
		JobTokens:           1000,
		CurrentTokensPerSec: 10,
		TargetTokensPerSec:  20,
		LoadTime:            30 * time.Second,
		SinceLastSwap:       5 * time.Minute,
	}
	cases := []struct {
		name string
		edit func(*ModelSwapInput)
		want bool
	}{
		{"exactly break even", func(x *ModelSwapInput) { x.JobTokens = 600 }, false},
		{"just above break even", func(x *ModelSwapInput) { x.JobTokens = 601 }, true},
		{"negative infinity current", func(x *ModelSwapInput) { x.CurrentTokensPerSec = math.Inf(-1) }, false},
		{"positive infinity target", func(x *ModelSwapInput) { x.TargetTokensPerSec = math.Inf(1) }, false},
		{"custom cooldown blocks", func(x *ModelSwapInput) { x.Cooldown = time.Hour }, false},
		{"zero current after custom cooldown", func(x *ModelSwapInput) {
			x.CurrentTokensPerSec = 0
			x.Cooldown = time.Minute
			x.SinceLastSwap = time.Minute
		}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			x := base
			c.edit(&x)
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
		})
	}
}
