package frontman

import "strings"

const (
	HandlerFrontman   = "frontman"
	HandlerSpecialist = "specialist"

	FallbackNoSpecialist = "no_specialist_configured"
	FallbackUnreachable  = "specialist_unreachable"
)

// Decision is the Frontman routing plan for one chat turn.
type Decision struct {
	Handler        string `json:"handler"`
	RoleLabel      string `json:"role_label"`
	Category       string `json:"category"`
	Delegated      bool   `json:"delegated"`
	Fallback       bool   `json:"fallback,omitempty"`
	FallbackReason string `json:"fallback_reason,omitempty"`
	Override       string `json:"override,omitempty"`
	SpecialistID   string `json:"specialist_id,omitempty"`
	EngineID       string `json:"engine_id,omitempty"`
	Model          string `json:"model,omitempty"`
	Reason         string `json:"reason"`
	CleanPrompt    string `json:"-"`
}

// AvailabilityFunc reports whether a specialist's engine/model is currently reachable.
// Nil means assume any configured specialist is available.
type AvailabilityFunc func(engineID, model string) bool

var codingCues = []string{
	"```",
	"stack trace",
	"traceback",
	"compile error",
	"syntax error",
	"unit test",
	"write a function",
	"write a script",
	"implement ",
	"refactor",
	"debug ",
	"fix this bug",
	"fix the bug",
	"pull request",
	"sql query",
	"regex",
	"algorithm",
	"typescript",
	"golang",
	"python script",
	"rust ",
	"dockerfile",
	"makefile",
}

var researchCues = []string{
	"research ",
	"deep research",
	"deep dive",
	"literature review",
	"compare and contrast",
	"comprehensive overview",
	"pros and cons",
	"fact-check",
	"fact check",
	"market analysis",
	"benchmark comparison",
	"investigate ",
	"summarize sources",
	"survey of ",
}

var reasoningCues = []string{
	"step-by-step analysis",
	"step by step analysis",
	"root cause analysis",
	"architectural trade-off",
	"architecture trade-off",
	"design a system",
	"system design",
	"formal verification",
	"prove that",
	"mathematical proof",
	"evaluate the strategy",
	"multi-step plan",
	"tradeoffs between",
	"trade-offs between",
}

var heavyAnalyticalVerbs = []string{
	"analyze",
	"analyse",
	"design",
	"evaluate",
	"architect",
	"compare",
	"diagnose",
	"explain why",
	"plan out",
}

// Route decides whether Frontman handles prompt directly or delegates it to a
// configured specialist model. selectedEngineID is the node's currently
// selected inference engine, used whenever a binding omits its own EngineID.
func Route(prompt string, cfg Config, selectedEngineID string, avail AvailabilityFunc) Decision {
	trimmed := strings.TrimSpace(prompt)
	frontmanEngine := strings.TrimSpace(cfg.Frontman.EngineID)
	if frontmanEngine == "" {
		frontmanEngine = strings.TrimSpace(selectedEngineID)
	}
	frontmanModel := strings.TrimSpace(cfg.Frontman.Model)

	baseFrontman := func(category, override, reason, clean string) Decision {
		return Decision{
			Handler:     HandlerFrontman,
			RoleLabel:   LeadModelLabel,
			Category:    category,
			Delegated:   false,
			Override:    override,
			EngineID:    frontmanEngine,
			Model:       frontmanModel,
			Reason:      reason,
			CleanPrompt: clean,
		}
	}

	if trimmed == "" {
		return baseFrontman(CategoryQuick, "", "Quick everyday prompt handled directly by the lead model", trimmed)
	}

	overrideCat, cleanPrompt := detectExplicitOverride(trimmed)
	if !cfg.Routing.AllowExplicitOverride {
		overrideCat = ""
		cleanPrompt = trimmed
	}

	if overrideCat == HandlerFrontman {
		return baseFrontman(CategoryCommand, HandlerFrontman, "Explicit lead model override handled directly by the lead model", cleanPrompt)
	}

	targetCat := ""
	if overrideCat != "" {
		if overrideCat == "specialist" {
			targetCat = classifyHeavyCategory(cleanPrompt, cfg.Routing.MinHeavyChars)
			if targetCat == "" {
				targetCat = CategoryReasoning
			}
		} else {
			targetCat = overrideCat
		}
	} else if cfg.Routing.AutoDelegate {
		detected := classifyHeavyCategory(cleanPrompt, cfg.Routing.MinHeavyChars)
		if detected != "" && categoryEnabled(cfg.Routing.Categories, detected) {
			targetCat = detected
		}
	}

	if targetCat == "" {
		cat := CategoryQuick
		if strings.HasPrefix(trimmed, "/") {
			cat = CategoryCommand
		}
		return baseFrontman(cat, "", "Everyday prompt handled directly by the lead model", cleanPrompt)
	}

	spec, ok := findSpecialist(cfg.Specialists, targetCat)
	if !ok {
		d := baseFrontman(targetCat, overrideCat, "No configured "+targetCat+" specialist; handled by the lead model", cleanPrompt)
		d.Fallback = true
		d.FallbackReason = FallbackNoSpecialist
		return d
	}

	specEngine := strings.TrimSpace(spec.EngineID)
	if specEngine == "" {
		specEngine = frontmanEngine
	}
	specModel := strings.TrimSpace(spec.Model)

	if avail != nil && !avail(specEngine, specModel) {
		if cfg.Routing.FallbackToFrontman {
			d := baseFrontman(targetCat, overrideCat, spec.Label+" is unreachable; fell back to the lead model", cleanPrompt)
			d.Fallback = true
			d.FallbackReason = FallbackUnreachable
			return d
		}
	}

	reason := "Delegated " + targetCat + " task to " + spec.Label
	if overrideCat != "" {
		reason = "Explicit override delegated " + targetCat + " task to " + spec.Label
	}
	return Decision{
		Handler:      HandlerSpecialist,
		RoleLabel:    spec.Label,
		Category:     targetCat,
		Delegated:    true,
		Override:     overrideCat,
		SpecialistID: spec.ID,
		EngineID:     specEngine,
		Model:        specModel,
		Reason:       reason,
		CleanPrompt:  cleanPrompt,
	}
}

func detectExplicitOverride(prompt string) (override string, clean string) {
	lower := strings.ToLower(prompt)
	prefixes := []struct {
		prefix string
		cat    string
	}{
		{"/frontman", HandlerFrontman},
		{"/quick", HandlerFrontman},
		{"/research", CategoryResearch},
		{"/coding", CategoryCoding},
		{"/code", CategoryCoding},
		{"/reasoning", CategoryReasoning},
		{"/reason", CategoryReasoning},
		{"/deep", CategoryReasoning},
		{"/specialist", "specialist"},
	}
	for _, p := range prefixes {
		if lower == p.prefix {
			return p.cat, ""
		}
		if strings.HasPrefix(lower, p.prefix+" ") || strings.HasPrefix(lower, p.prefix+"\n") || strings.HasPrefix(lower, p.prefix+"\t") {
			return p.cat, strings.TrimSpace(prompt[len(p.prefix):])
		}
	}

	// Natural explicit delegation phrases.
	switch {
	case strings.Contains(lower, "use the coding specialist"),
		strings.Contains(lower, "ask the coding specialist"),
		strings.Contains(lower, "delegate to coding"):
		return CategoryCoding, prompt
	case strings.Contains(lower, "use the research specialist"),
		strings.Contains(lower, "ask the research specialist"),
		strings.Contains(lower, "deep research on"),
		strings.Contains(lower, "research in depth"):
		return CategoryResearch, prompt
	case strings.Contains(lower, "use the reasoning specialist"),
		strings.Contains(lower, "ask the reasoning specialist"),
		strings.Contains(lower, "deep reasoning on"):
		return CategoryReasoning, prompt
	case strings.Contains(lower, "delegate to specialist"),
		strings.Contains(lower, "ask a specialist"),
		strings.Contains(lower, "ask the specialist"):
		return "specialist", prompt
	}
	return "", prompt
}

func classifyHeavyCategory(prompt string, minHeavyChars int) string {
	lower := strings.ToLower(prompt)
	if matchesAny(lower, codingCues) {
		return CategoryCoding
	}
	if matchesAny(lower, researchCues) {
		return CategoryResearch
	}
	if matchesAny(lower, reasoningCues) {
		return CategoryReasoning
	}
	if minHeavyChars <= 0 {
		minHeavyChars = DefaultMinHeavyChars
	}
	if len(prompt) >= minHeavyChars && matchesAny(lower, heavyAnalyticalVerbs) {
		return CategoryReasoning
	}
	return ""
}

func matchesAny(s string, cues []string) bool {
	for _, cue := range cues {
		if strings.Contains(s, cue) {
			return true
		}
	}
	return false
}

func categoryEnabled(cats []string, target string) bool {
	for _, c := range cats {
		if c == target {
			return true
		}
	}
	return false
}

// findSpecialist returns the first enabled specialist for cat that has a
// configured model or explicit engine binding.
func findSpecialist(specs []SpecialistConfig, cat string) (SpecialistConfig, bool) {
	for _, s := range specs {
		if s.Enabled && s.Category == cat && (strings.TrimSpace(s.Model) != "" || strings.TrimSpace(s.EngineID) != "") {
			return s, true
		}
	}
	return SpecialistConfig{}, false
}
