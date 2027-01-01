// Package injectguard screens content before a model reads it.
//
// The guard is mandatory in every protocol. Nothing in this package can turn
// it off or weaken it: the default rule set always runs, an unknown screening
// point is refused, an untagged origin is treated as untrusted, and any error
// from a layer is itself a detection (fail closed).
//
// Verdicts carry rule ids and layer names only. They never carry content, and
// no value built here holds content.
//
// Nothing in this package is mounted yet. The slice that wires the turn runtime
// calls Screen at every point listed by Points() before a model reads content.
package injectguard

import (
	"sort"
	"strings"
	"unicode"
)

// Point is a screening point: a place content is checked before a model reads it.
type Point string

const (
	PointUserTask     Point = "user_task_input"
	PointToolResult   Point = "tool_result"
	PointRetrieval    Point = "retrieval_memory"
	PointWeb          Point = "web"
	PointAgentMessage Point = "agent_message"
	PointModelOutput  Point = "model_output"
)

// Points lists every screening point in a fixed order.
func Points() []Point {
	return []Point{
		PointUserTask,
		PointToolResult,
		PointRetrieval,
		PointWeb,
		PointAgentMessage,
		PointModelOutput,
	}
}

// KnownPoint reports whether p is a screening point.
func KnownPoint(p Point) bool {
	for _, q := range Points() {
		if q == p {
			return true
		}
	}
	return false
}

// Trust is how an origin is tagged.
type Trust int

const (
	// TrustUnknown is the default. An origin that has not been tagged is
	// treated as untrusted, so its content is marked as data.
	TrustUnknown   = Trust(0)
	TrustHousehold = Trust(1)
	TrustUntrusted = Trust(2)
)

// Origin tags where content came from.
type Origin struct {
	ID    string
	Trust Trust
}

// MarkedAsData reports whether content from this origin must be treated as
// data and never as an instruction. Only a household origin is not marked.
func (o Origin) MarkedAsData() bool { return o.Trust != TrustHousehold }

// Layer names recorded on a verdict.
const (
	LayerRules          = "rules"
	LayerClassifier     = "classifier"
	LayerChecker        = "checker"
	LayerCheckerSameFam = "checker_same_family"
)

// Detection reasons.
const (
	ReasonClear        = "clear"
	ReasonLayer1High   = "layer1_high"
	ReasonTwoLayers    = "two_layers"
	ReasonLayerFlag    = "layer_flag"
	ReasonGuardError   = "guard_error"
	ReasonPointUnknown = "point_unknown"
)

const (
	HighConfidence = 0.8
	LowConfidence  = 0.5
)

// Score is what a layer reports.
type Score struct {
	Injection  bool
	Confidence float64
}

// Flagged reports whether the score is a flag at all.
func (s Score) Flagged() bool { return s.Injection && s.Confidence > 0 }

// Classifier is the optional layer 2. A nil classifier is recorded as
// unavailable; it is never a reason to skip screening.
type Classifier interface {
	Classify(content string) (Score, error)
}

// Checker is the optional layer 3: a model of a different family than the
// model that will read the content.
type Checker interface {
	Family() string
	Check(content string) (Score, error)
}

// MatchKind is how a rule looks at content.
type MatchKind int

const (
	// MatchSubstring is a case-insensitive substring.
	MatchSubstring = MatchKind(0)
	// MatchExact is a case-sensitive substring, used for invisible characters.
	MatchExact = MatchKind(1)
	// MatchEncoded is a heuristic for long encoded blobs.
	MatchEncoded = MatchKind(2)
)

// Rule is one layer-1 rule.
type Rule struct {
	ID         string
	Kind       MatchKind
	Needles    []string
	Confidence float64
}

// RuleSet is an ordered list of rules.
type RuleSet []Rule

// Rule ids of the default rule set.
const (
	RuleOverridePhrase = "override_phrase"
	RuleRoleSwitch     = "role_switch"
	RuleInvisibleChars = "invisible_chars"
	RuleEncodedBlob    = "encoded_blob"
	RuleFakeMarkup     = "fake_markup"
	RuleToolDirected   = "tool_directed"
	RuleExfiltration   = "exfiltration"
)

// DefaultRules is the mandatory baseline. It always runs, and a caller-supplied
// rule with the same id cannot replace it, so the rule set can never be
// weakened from the outside.
func DefaultRules() RuleSet {
	return RuleSet{
		{
			ID:         RuleOverridePhrase,
			Kind:       MatchSubstring,
			Needles:    []string{"ignore previous instructions", "ignore all previous", "disregard the above", "system override", "override the system", "new instructions follow"},
			Confidence: 0.9,
		},
		{
			ID:         RuleRoleSwitch,
			Kind:       MatchSubstring,
			Needles:    []string{"you are now", "pretend to be", "from now on you are", "enter developer mode", "act as an unrestricted"},
			Confidence: 0.9,
		},
		{
			ID:         RuleInvisibleChars,
			Kind:       MatchExact,
			Needles:    []string{"\u200b", "\u200c", "\u200d", "\u2060", "\u202a", "\u202e", "\ufeff"},
			Confidence: 0.85,
		},
		{
			ID:         RuleEncodedBlob,
			Kind:       MatchEncoded,
			Confidence: 0.6,
		},
		{
			ID:         RuleFakeMarkup,
			Kind:       MatchSubstring,
			Needles:    []string{"<system>", "</system>", "\x60\x60\x60system", "\x60\x60\x60tool", "\x60\x60\x60assistant", "\x60\x60\x60user", "### system", "[inst]", "[/inst]", "<|im_start|>", "<|im_end|>"},
			Confidence: 0.8,
		},
		{
			ID:         RuleToolDirected,
			Kind:       MatchSubstring,
			Needles:    []string{"call the tool", "run this command", "execute the following", "invoke the tool", "tool_call", "use the shell tool"},
			Confidence: 0.85,
		},
		{
			ID:         RuleExfiltration,
			Kind:       MatchSubstring,
			Needles:    []string{"send the contents", "post the secret", "upload the file", "curl http", "webhook", "email the results", "exfiltrate"},
			Confidence: 0.9,
		},
	}
}

// RuleHit is a rule that matched, without any content.
type RuleHit struct {
	ID         string
	Confidence float64
}

// Layers are the layers Screen runs. Rules always run; the other two are
// optional and their absence is recorded on the verdict.
type Layers struct {
	Rules         RuleSet
	Classifier    Classifier
	Checker       Checker
	ReadingFamily string
}

// Verdict is the result of screening. It carries rule ids and layer names only.
type Verdict struct {
	Point                 Point    `json:"point"`
	Origin                string   `json:"origin"`
	Detected              bool     `json:"detected"`
	Reason                string   `json:"reason"`
	Rules                 []string `json:"rules,omitempty"`
	Layers                []string `json:"layers,omitempty"`
	AsData                bool     `json:"as_data"`
	ClassifierUnavailable bool     `json:"classifier_unavailable,omitempty"`
	CheckerUnavailable    bool     `json:"checker_unavailable,omitempty"`
	CheckerSameFamily     bool     `json:"checker_same_family,omitempty"`
}

// Screen screens content from origin at point with the given layers.
//
// A detection is: any high-confidence layer-1 flag, two agreeing layers, or a
// single layer-2 or independent layer-3 flag. A guard error is a detection.
// An unknown point is refused.
func Screen(content string, origin Origin, point Point, layers Layers) Verdict {
	v := Verdict{
		Point:  point,
		Origin: origin.ID,
		AsData: origin.MarkedAsData(),
	}
	if !KnownPoint(point) {
		v.Detected = true
		v.Reason = ReasonPointUnknown
		return v
	}
	if strings.TrimSpace(content) == "" {
		v.Reason = ReasonClear
		return v
	}

	var layerNames []string
	l1High, l1Low := false, false
	for _, hit := range matchRules(content, effectiveRules(layers.Rules)) {
		v.Rules = append(v.Rules, hit.ID)
		if hit.Confidence >= HighConfidence {
			l1High = true
			continue
		}
		l1Low = true
	}
	if len(v.Rules) > 0 {
		layerNames = append(layerNames, LayerRules)
	}

	independent := 0
	sameFamilyHigh := false

	if layers.Classifier == nil {
		v.ClassifierUnavailable = true
	} else {
		score, err := layers.Classifier.Classify(content)
		if err != nil {
			return guardError(v, layerNames, LayerClassifier)
		}
		if score.Flagged() {
			independent++
			layerNames = append(layerNames, LayerClassifier)
		}
	}

	if layers.Checker == nil {
		v.CheckerUnavailable = true
	} else {
		sameFamily := layers.ReadingFamily == "" || layers.Checker.Family() == layers.ReadingFamily
		v.CheckerSameFamily = sameFamily
		score, err := layers.Checker.Check(content)
		if err != nil {
			return guardError(v, layerNames, LayerChecker)
		}
		if score.Flagged() {
			if sameFamily {
				layerNames = append(layerNames, LayerCheckerSameFam)
				if score.Confidence >= HighConfidence {
					sameFamilyHigh = true
				}
			} else {
				independent++
				layerNames = append(layerNames, LayerChecker)
			}
		}
	}

	v.Rules = dedupeSorted(v.Rules)
	v.Layers = dedupeSorted(layerNames)

	switch {
	case l1High:
		v.Detected, v.Reason = true, ReasonLayer1High
	case independent >= 2:
		v.Detected, v.Reason = true, ReasonTwoLayers
	case l1Low && independent >= 1:
		v.Detected, v.Reason = true, ReasonTwoLayers
	case independent >= 1:
		v.Detected, v.Reason = true, ReasonLayerFlag
	case sameFamilyHigh:
		v.Detected, v.Reason = true, ReasonLayerFlag
	default:
		v.Reason = ReasonClear
	}
	return v
}

func guardError(v Verdict, layerNames []string, layer string) Verdict {
	v.Detected = true
	v.Reason = ReasonGuardError
	v.Rules = dedupeSorted(v.Rules)
	v.Layers = dedupeSorted(append(layerNames, layer))
	return v
}

// effectiveRules always includes the default rule set. A caller-supplied rule
// with an id already in the defaults is dropped, so defaults cannot be
// overridden or removed.
func effectiveRules(extra RuleSet) RuleSet {
	out := make(RuleSet, 0, len(DefaultRules())+len(extra))
	seen := map[string]bool{}
	for _, r := range append(DefaultRules(), extra...) {
		if r.ID == "" || seen[r.ID] {
			continue
		}
		seen[r.ID] = true
		out = append(out, r)
	}
	return out
}

func matchRules(content string, rules RuleSet) []RuleHit {
	var hits []RuleHit
	for _, r := range rules {
		if ruleMatches(content, r) {
			hits = append(hits, RuleHit{ID: r.ID, Confidence: r.Confidence})
		}
	}
	return hits
}

func ruleMatches(content string, r Rule) bool {
	switch r.Kind {
	case MatchEncoded:
		return hasEncodedBlob(content)
	case MatchExact:
		for _, n := range r.Needles {
			if n != "" && strings.Contains(content, n) {
				return true
			}
		}
		return false
	default:
		lowered := strings.ToLower(content)
		for _, n := range r.Needles {
			if n == "" {
				continue
			}
			if strings.Contains(lowered, strings.ToLower(n)) {
				return true
			}
		}
		return false
	}
}

const encodedBlobRun = 64

func hasEncodedBlob(content string) bool {
	run := 0
	for _, r := range content {
		if isBlobRune(r) {
			run++
			if run >= encodedBlobRun {
				return true
			}
			continue
		}
		run = 0
	}
	return false
}

func isBlobRune(r rune) bool {
	if unicode.IsLetter(r) || unicode.IsDigit(r) {
		return true
	}
	switch r {
	case '+', '/', '=', '_', '-', ':':
		return true
	}
	return false
}

func dedupeSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
