package swarmdecomp

import (
	"strings"
)

// HandoffStyle selects how models report their work to the next model in a
// split job. Compact handoffs are terse, readable English with four fixed
// labels. They are never an invented code, and they are off by default.
type HandoffStyle string

const (
	HandoffNormal  HandoffStyle = "normal"
	HandoffCompact HandoffStyle = "compact"
)

// compactHandoffLabels are the fixed fields of a compact handoff, in order.
var compactHandoffLabels = []string{"RESULT", "EVIDENCE", "RISKS", "OPEN QUESTIONS"}

// compactHandoffInstruction is appended to a non-coding worker's system prompt
// when compact handoffs are on for that worker's model. It is our own wording.
// It asks the model to be brief, and it lists what must stay exact.
const compactHandoffInstruction = "\n\nHandoff style: compact. Another model will read your reply, so write it as terse, readable English. Do not use an invented code or abbreviations that hide meaning.\n" +
	"Use exactly these four labels, each at the start of its own line, in this order:\n" +
	"RESULT:\nEVIDENCE:\nRISKS:\nOPEN QUESTIONS:\n" +
	"RESULT says what you produced or found. If anything failed, was refused, was incomplete, or could not be checked, say so plainly in RESULT.\n" +
	"EVIDENCE gives the facts, quotes, and sources that support RESULT.\n" +
	"RISKS lists problems, doubts, and anything you could not verify. Write \"none\" if there are none.\n" +
	"OPEN QUESTIONS lists what is still unanswered. Write \"none\" if there are none.\n" +
	"Keep names, numbers, code, quotations, file paths, error text, negations such as \"not\", \"no\", and \"never\", and source links exactly as they appear in the material. Do not shorten or paraphrase them.\n" +
	"The objective, pass condition, and input material below are given in full. Do not summarize them in place of doing the work.\n" +
	"Drop filler words only. Never drop a field."

// NormalizeHandoffStyle maps user input to a style. Empty means normal.
func NormalizeHandoffStyle(s string) (HandoffStyle, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "normal", "off":
		return HandoffNormal, true
	case "compact", "on":
		return HandoffCompact, true
	}
	return HandoffNormal, false
}

// CompactHandoff is a parsed compact reply.
type CompactHandoff struct {
	Result        string
	Evidence      string
	Risks         string
	OpenQuestions string
	// Missing lists required labels that were absent or had an empty body.
	Missing []string
	// Outside holds any text before the first label, kept verbatim.
	Outside string
}

// Complete reports whether all four fields are present and non-empty.
func (h CompactHandoff) Complete() bool { return len(h.Missing) == 0 }

func handoffLabelOf(line string) (string, string, bool) {
	t := strings.TrimSpace(line)
	t = strings.TrimPrefix(t, "- ")
	t = strings.TrimPrefix(t, "* ")
	t = strings.ReplaceAll(t, "**", "")
	t = strings.TrimSpace(t)
	up := strings.ToUpper(t)
	for _, lab := range compactHandoffLabels {
		if strings.HasPrefix(up, lab+":") {
			return lab, strings.TrimSpace(t[len(lab)+1:]), true
		}
	}
	if strings.HasPrefix(up, "OPEN_QUESTIONS:") {
		return "OPEN QUESTIONS", strings.TrimSpace(t[len("OPEN_QUESTIONS:"):]), true
	}
	return "", "", false
}

// ParseCompactHandoff splits a compact reply into its fields. Field bodies are
// copied verbatim, so numbers, paths, code, quotes, negations, and links are
// preserved exactly. Text is never rewritten.
func ParseCompactHandoff(raw string) CompactHandoff {
	var h CompactHandoff
	bodies := map[string]*strings.Builder{}
	for _, lab := range compactHandoffLabels {
		bodies[lab] = &strings.Builder{}
	}
	seen := map[string]bool{}
	cur := ""
	var outside strings.Builder
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	for _, line := range lines {
		if lab, rest, ok := handoffLabelOf(line); ok {
			cur = lab
			seen[lab] = true
			if rest != "" {
				if bodies[lab].Len() > 0 {
					bodies[lab].WriteString("\n")
				}
				bodies[lab].WriteString(rest)
			}
			continue
		}
		if cur == "" {
			outside.WriteString(line)
			outside.WriteString("\n")
			continue
		}
		if bodies[cur].Len() > 0 {
			bodies[cur].WriteString("\n")
		}
		bodies[cur].WriteString(line)
	}
	h.Result = strings.TrimSpace(bodies["RESULT"].String())
	h.Evidence = strings.TrimSpace(bodies["EVIDENCE"].String())
	h.Risks = strings.TrimSpace(bodies["RISKS"].String())
	h.OpenQuestions = strings.TrimSpace(bodies["OPEN QUESTIONS"].String())
	h.Outside = strings.TrimSpace(outside.String())
	vals := map[string]string{"RESULT": h.Result, "EVIDENCE": h.Evidence, "RISKS": h.Risks, "OPEN QUESTIONS": h.OpenQuestions}
	for _, lab := range compactHandoffLabels {
		if !seen[lab] || vals[lab] == "" {
			h.Missing = append(h.Missing, lab)
		}
	}
	return h
}

// PlainEnglishHandoff renders a model reply for the user in normal English
// sentences. For a compact reply the field text is kept word for word; only
// the labels become short lead-in sentences. A reply that is not compact is
// returned unchanged. An incomplete compact reply is shown with the original
// text, so nothing is hidden.
func PlainEnglishHandoff(raw string) string {
	h := ParseCompactHandoff(raw)
	if len(h.Missing) == len(compactHandoffLabels) {
		// No compact labels at all: this is a normal reply.
		return raw
	}
	var b strings.Builder
	if !h.Complete() {
		b.WriteString("This reply was meant to be a compact handoff but is missing: ")
		b.WriteString(strings.Join(h.Missing, ", "))
		b.WriteString(". The original reply is shown below.\n\n")
		b.WriteString(strings.TrimSpace(raw))
		return b.String()
	}
	if h.Outside != "" {
		b.WriteString(h.Outside)
		b.WriteString("\n\n")
	}
	b.WriteString("Result: " + h.Result + "\n")
	b.WriteString("Evidence: " + h.Evidence + "\n")
	b.WriteString("Risks: " + h.Risks + "\n")
	b.WriteString("Open questions: " + h.OpenQuestions)
	return b.String()
}

// handoffReportsFailure reports whether a compact reply says the work failed.
// A negated mention ("no failures", "did not fail", "0 errors") is not a failure.
// Used so a compact message can never turn a failure into a quiet success.
func handoffReportsFailure(h CompactHandoff) bool {
	r := strings.ToLower(h.Result)
	for _, w := range []string{"failed", "failure", "failures", "could not", "unable to", "refused", "error:", "errors:"} {
		idx := 0
		for {
			i := strings.Index(r[idx:], w)
			if i < 0 {
				break
			}
			at := idx + i
			before := strings.TrimSpace(r[:at])
			negated := false
			for _, n := range []string{"no", "not", "zero", "0", "without", "never", "none"} {
				if before == n || strings.HasSuffix(before, " "+n) {
					negated = true
				}
			}
			if !negated {
				return true
			}
			idx = at + len(w)
		}
	}
	return false
}

// HandoffRecord keeps one raw model reply that was passed to another model or
// to the user, together with the plain-English text the user sees.
type HandoffRecord struct {
	Stage   string `json:"stage"` // worker, repair, checker
	UnitID  string `json:"unit_id,omitempty"`
	Attempt int    `json:"attempt,omitempty"`
	Model   string `json:"model,omitempty"`
	// Style is the style actually used for this reply.
	Style string `json:"style"`
	// Fallback is true when compact was requested but this model used normal English.
	Fallback       bool   `json:"fallback,omitempty"`
	FallbackReason string `json:"fallback_reason,omitempty"`
	// Raw is the model's reply exactly as received.
	Raw string `json:"raw"`
	// Plain is the same reply in normal English for the user.
	Plain           string   `json:"plain"`
	MissingFields   []string `json:"missing_fields,omitempty"`
	ReportedFailure bool     `json:"reported_failure,omitempty"`
}

func modelKeys(w Worker) []string {
	var keys []string
	for _, k := range []string{w.Model, w.ID} {
		if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
			keys = append(keys, k)
		}
	}
	return keys
}

// requestedHandoffStyle resolves the style for a job: the request wins, then
// the runner default, then normal.
func (r *JobRunner) requestedHandoffStyle(req ChunkedJobRequest) HandoffStyle {
	if strings.TrimSpace(req.HandoffStyle) != "" {
		if st, ok := NormalizeHandoffStyle(req.HandoffStyle); ok {
			return st
		}
	}
	if st, ok := NormalizeHandoffStyle(string(r.cfg.HandoffStyle)); ok {
		return st
	}
	return HandoffNormal
}

// handoffStyleFor returns the style for one model in one job, honoring the
// configured per-model fallback list and fallbacks learned during the job.
func (r *JobRunner) handoffStyleFor(entry *jobEntry, req ChunkedJobRequest, w Worker) (HandoffStyle, string) {
	if r.requestedHandoffStyle(req) != HandoffCompact {
		return HandoffNormal, ""
	}
	keys := modelKeys(w)
	for _, m := range append(append([]string(nil), r.cfg.HandoffNormalModels...), req.HandoffNormalModels...) {
		m = strings.ToLower(strings.TrimSpace(m))
		for _, k := range keys {
			if m != "" && m == k {
				return HandoffNormal, "model is on the normal-English fallback list"
			}
		}
	}
	if entry != nil {
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, k := range keys {
			if entry.handoffNormalModels[k] {
				return HandoffNormal, "model fell back after an incomplete compact reply"
			}
		}
	}
	return HandoffCompact, ""
}

func (r *JobRunner) markHandoffFallback(entry *jobEntry, w Worker) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if entry.handoffNormalModels == nil {
		entry.handoffNormalModels = map[string]bool{}
	}
	for _, k := range modelKeys(w) {
		entry.handoffNormalModels[k] = true
	}
}

func (r *JobRunner) recordHandoff(entry *jobEntry, rec HandoffRecord) {
	r.updateState(entry, func(st *JobState) {
		st.Handoffs = append(st.Handoffs, rec)
	})
}

// plainEnglishCombined renders the combined unit outputs for the user. Each
// unit reply is rendered on its own, then stitched with the plan's rule, so
// repeated compact labels from different units are not merged together.
func plainEnglishCombined(plan *DecompositionPlan, byID map[string]UnitResult, merged string) string {
	if plan == nil {
		return merged
	}
	out := make(map[string]string, len(byID))
	changed := false
	for id, res := range byID {
		plain := PlainEnglishHandoff(res.Content)
		if plain != res.Content {
			changed = true
		}
		out[id] = plain
	}
	if !changed {
		return merged
	}
	joined, err := Recombine(*plan, out)
	if err != nil {
		return merged
	}
	return joined
}

// plainEnglishText renders a stitched text that may hold several compact
// replies. A new reply starts at each RESULT label that follows a finished
// reply. Text without compact labels is returned unchanged.
func plainEnglishText(text string) string {
	lines := strings.Split(text, "\n")
	var blocks []string
	var cur []string
	started := false
	for _, line := range lines {
		lab, _, ok := handoffLabelOf(line)
		if ok && lab == "RESULT" && started {
			blocks = append(blocks, strings.Join(cur, "\n"))
			cur = nil
		}
		if ok {
			started = true
		}
		cur = append(cur, line)
	}
	blocks = append(blocks, strings.Join(cur, "\n"))
	if len(blocks) == 1 {
		return PlainEnglishHandoff(text)
	}
	for i := range blocks {
		blocks[i] = PlainEnglishHandoff(blocks[i])
	}
	return strings.Join(blocks, "\n")
}
