package intake

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Candidate is one model on one machine that could do intake.
type Candidate struct {
	ID            string  `json:"id"` // "<machine>|<model>"
	Machine       string  `json:"machine"`
	Model         string  `json:"model"`
	Local         bool    `json:"local"`
	Idle          bool    `json:"idle"`
	ParamsB       float64 `json:"params_b,omitempty"` // billions of parameters, 0 = unknown
	ContextTokens int     `json:"context_tokens,omitempty"`
	TokensPerSec  float64 `json:"tokens_per_sec,omitempty"`
	Adapter       bool    `json:"adapter,omitempty"` // a fine-tuned LoRA/adapter
}

// Recommendation is the model HandySwarm suggests for intake.
type Recommendation struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

var paramRe = regexp.MustCompile(`(?i)(d+(?:.d+)?)s*b`)

// ParamsFromName guesses a model's size in billions from its name (0 = unknown).
func ParamsFromName(name string) float64 {
	best := 0.0
	for _, m := range paramRe.FindAllStringSubmatch(name, -1) {
		if v, err := strconv.ParseFloat(m[1], 64); err == nil && v > best && v < 2000 {
			best = v
		}
	}
	return best
}

func score(c Candidate) float64 {
	s := 0.0
	// Intake wants a small, fast model: it only writes a short JSON brief.
	switch p := c.ParamsB; {
	case p == 0:
		s += 20
	case p <= 4:
		s += 50
	case p <= 9:
		s += 35
	case p <= 20:
		s += 15
	default:
		s -= 10
	}
	if c.Idle {
		s += 30
	} else {
		s -= 40
	}
	if c.ContextTokens > 0 && c.ContextTokens < 2048 {
		s -= 30
	}
	if c.TokensPerSec > 0 {
		s += min(c.TokensPerSec/5, 20)
	}
	if c.Local {
		s += 5
	}
	if c.Adapter {
		s += 8 // a fine-tuned intake adapter is tuned for exactly this job
	}
	return s
}

// Recommend picks the best intake model for the swarm as it is now.
func Recommend(cands []Candidate) (Recommendation, bool) {
	if len(cands) == 0 {
		return Recommendation{}, false
	}
	sorted := append([]Candidate(nil), cands...)
	sort.SliceStable(sorted, func(i, j int) bool {
		si, sj := score(sorted[i]), score(sorted[j])
		if si != sj {
			return si > sj
		}
		return sorted[i].ID < sorted[j].ID
	})
	c := sorted[0]
	var why []string
	if c.ParamsB > 0 {
		why = append(why, fmt.Sprintf("small (%s parameters)", strings.TrimSuffix(strconv.FormatFloat(c.ParamsB, 'f', 1, 64), ".0")+"B"))
	} else {
		why = append(why, "small and quick")
	}
	if c.TokensPerSec > 0 {
		why = append(why, fmt.Sprintf("about %.0f tokens/sec", c.TokensPerSec))
	}
	if c.Idle {
		why = append(why, "idle right now")
	}
	if c.Adapter {
		why = append(why, "fine-tuned for intake")
	}
	where := c.Machine
	if c.Local {
		where = "this computer"
	}
	return Recommendation{ID: c.ID, Reason: fmt.Sprintf("%s on %s is %s.", c.Model, where, strings.Join(why, ", "))}, true
}

// BetterThan reports whether rec is a different, available choice than chosen.
func BetterThan(rec Recommendation, chosen string, cands []Candidate) bool {
	if rec.ID == "" || chosen == "" || chosen == "auto" || rec.ID == chosen {
		return false
	}
	for _, c := range cands {
		if c.ID == chosen {
			return true
		}
	}
	return true
}
