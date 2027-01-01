// FILE: internal/node/placement/model_swap.go
package placement

import (
	"math"
	"time"
)

// ModelSwapInput describes a possible switch of the model loaded on one machine.
// TokensPerSec matches placement.Candidate.TokensPerSec.
type ModelSwapInput struct {
	CurrentModel        string
	TargetModel         string
	Idle                bool
	JobTokens           int
	CurrentTokensPerSec float64
	TargetTokensPerSec  float64
	LoadTime            time.Duration
	SinceLastSwap       time.Duration
	Cooldown            time.Duration
}

// ShouldSwapModel reports whether swapping models is worthwhile without flip-flopping.
func ShouldSwapModel(in ModelSwapInput) (swap bool, reason string) {
	if in.TargetModel == "" {
		return false, "target model is empty"
	}
	if in.CurrentModel == in.TargetModel {
		return false, "target model is already current"
	}
	if !in.Idle {
		return false, "machine is not idle"
	}
	if in.JobTokens <= 0 {
		return false, "job has no tokens"
	}
	if in.TargetTokensPerSec <= 0 {
		return false, "target speed is not positive"
	}
	if in.CurrentTokensPerSec < 0 {
		return false, "current speed is negative"
	}
	if in.LoadTime < 0 || in.SinceLastSwap < 0 || in.Cooldown < 0 {
		return false, "duration is negative"
	}
	if math.IsNaN(in.CurrentTokensPerSec) || math.IsInf(in.CurrentTokensPerSec, 0) ||
		math.IsNaN(in.TargetTokensPerSec) || math.IsInf(in.TargetTokensPerSec, 0) {
		return false, "speed is not finite"
	}

	cooldown := in.Cooldown
	if cooldown == 0 {
		cooldown = 5 * time.Minute
	}
	if in.SinceLastSwap < cooldown {
		return false, "swap cooldown is active"
	}

	if in.CurrentTokensPerSec == 0 {
		return true, ""
	}

	currentTime := float64(in.JobTokens) / in.CurrentTokensPerSec
	targetTime := float64(in.JobTokens) / in.TargetTokensPerSec
	if currentTime-targetTime > in.LoadTime.Seconds() {
		return true, ""
	}
	return false, "speed improvement does not repay load time"
}
