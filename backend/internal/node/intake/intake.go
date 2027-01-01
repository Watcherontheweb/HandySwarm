// Package intake reads a person's request before the router and the job
// splitter see it. A small, fast local model checks whether the request is
// clear, suggests up to three multiple-choice questions when an answer would
// change the result, and rewrites the request as a short brief. Every failure
// falls back to the original prompt unchanged, so intake never blocks anyone.
package intake

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// Modes of the per-user intake setting.
const (
	ModeAuto   = "auto"
	ModeAlways = "always"
	ModeOff    = "off"
)

// Limits for questions.
const (
	MaxQuestions = 3
	MinOptions   = 2
	MaxOptions   = 6
)

// LongPromptChars is the length from which Auto mode runs intake on a chat message.
const LongPromptChars = 240

// ModelTimeout bounds one intake model call.
const ModelTimeout = 25 * time.Second

// Brief is the rewritten request.
type Brief struct {
	Goal         string `json:"goal"`
	Context      string `json:"context,omitempty"`
	Constraints  string `json:"constraints,omitempty"`
	Deliverable  string `json:"deliverable,omitempty"`
	DoneWhen     string `json:"done_when,omitempty"`
	OutputFormat string `json:"output_format,omitempty"`
}

// Question is one clarifying question with clickable options.
type Question struct {
	Question    string   `json:"question"`
	Options     []string `json:"options"`
	Recommended int      `json:"recommended"`
}

// Result is the validated model output.
type Result struct {
	Clear      bool       `json:"clear"`
	Questions  []Question `json:"questions"`
	Brief      Brief      `json:"brief"`
	TaskClass  string     `json:"task_class"`
	Confidence float64    `json:"confidence"`
}

// Answer is what the person picked for one question.
type Answer struct {
	Question string `json:"question"`
	Answer   string `json:"answer"`
	Default  bool   `json:"default,omitempty"` // the recommended option was used (timeout or skipped)
	Typed    bool   `json:"typed,omitempty"`
}

// ModelFunc asks a model and returns its text reply.
type ModelFunc func(ctx context.Context, system, user string) (string, error)

// Decision is what intake decided for one prompt.
type Decision struct {
	Ran       bool    `json:"ran"`
	Reason    string  `json:"reason"`
	Raw       bool    `json:"raw,omitempty"`
	Fallback  bool    `json:"fallback,omitempty"`
	Attempts  int     `json:"attempts,omitempty"`
	Result    *Result `json:"result,omitempty"`
	Model     string  `json:"model,omitempty"`
	LatencyMS int64   `json:"latency_ms"`
	Error     string  `json:"error,omitempty"`
}

var (
	rawPrefix = regexp.MustCompile(`(?is)^\s*/raw(\s+|$)`)
	wordRe    = regexp.MustCompile("[" + "\\p{L}\\p{N}']+")
)

// StripRaw removes a leading "/raw" and reports whether it was there.
func StripRaw(prompt string) (string, bool) {
	if loc := rawPrefix.FindStringIndex(prompt); loc != nil {
		return strings.TrimSpace(prompt[loc[1]:]), true
	}
	return prompt, false
}

var chitChat = map[string]bool{
	"hi": true, "hello": true, "hey": true, "yo": true, "thanks": true, "thank": true, "thx": true, "ty": true,
	"ok": true, "okay": true, "cool": true, "nice": true, "great": true, "bye": true, "goodnight": true,
	"lol": true, "yes": true, "no": true, "yeah": true, "yep": true, "nope": true, "sure": true, "morning": true,
	"good": true, "how": true, "are": true, "you": true, "what's": true, "whats": true, "up": true, "there": true,
	"cheers": true, "awesome": true, "perfect": true, "got": true, "it": true, "sounds": true, "fine": true,
}

var swarmCues = regexp.MustCompile(`(?i)\b(swarm|split (this|it|the)|in parallel|step by step|multi[- ]step|and then|research\b.*\band\b|build|implement|refactor|write (a|an|the) (program|script|app|report|story|plan|guide)|compare\b.*\band\b|analy[sz]e|design|draft|generate|create)\b`)

// Trivial reports whether a prompt is chit-chat or too small to benefit from intake.
func Trivial(prompt string) bool {
	p := strings.TrimSpace(prompt)
	if p == "" {
		return true
	}
	words := wordRe.FindAllString(strings.ToLower(p), -1)
	if len(words) <= 3 {
		return true
	}
	if len(words) <= 8 {
		all := true
		for _, w := range words {
			if !chitChat[w] {
				all = false
				break
			}
		}
		if all {
			return true
		}
	}
	letters := 0
	for _, r := range p {
		if unicode.IsLetter(r) {
			letters++
		}
	}
	return letters < 6
}

// LooksLikeSwarmJob reports whether a chat prompt reads like a bigger job.
func LooksLikeSwarmJob(prompt string) bool {
	return swarmCues.MatchString(prompt)
}

// ShouldRun applies the mode, the /raw override and the fast skip heuristic.
// swarmJob is true when the request is headed for the swarm job splitter.
func ShouldRun(mode, prompt string, raw, swarmJob bool) (bool, string) {
	if raw {
		return false, "sent as written (/raw)"
	}
	if mode == ModeOff {
		return false, "intake is off"
	}
	if Trivial(prompt) {
		return false, "short or chit-chat message"
	}
	if mode == ModeAlways {
		return true, "intake is set to always"
	}
	if swarmJob {
		return true, "swarm job"
	}
	if len([]rune(strings.TrimSpace(prompt))) >= LongPromptChars {
		return true, "long prompt"
	}
	if LooksLikeSwarmJob(prompt) {
		return true, "reads like a bigger job"
	}
	return false, "short chat"
}

// SystemPrompt is the instruction given to the intake model.
const SystemPrompt = `You prepare requests for a team of AI workers. Read the user's request.
Decide if it is clear enough to act on. Only ask a question when the answer would change the result, and never ask about things the user already said. Each option must be a possible answer, not a question. If in doubt, set clear to true and ask nothing.
Reply with ONE JSON object and nothing else, in this exact shape:
{"clear": true, "questions": [], "brief": {"goal": "", "context": "", "constraints": "", "deliverable": "", "done_when": "", "output_format": ""}, "task_class": "", "confidence": 0.0}
Rules:
- questions: at most 3. Each has "question", 2 to 6 short "options", and "recommended" (the 0-based index of the best default option). Empty when clear is true.
- brief: rewrite the request so a worker can do it well. Keep every detail and requirement the user gave. Do not invent requirements. goal is required.
- task_class: one of chat, code, writing, research, analysis, image, audio, planning, other.
- confidence: 0 to 1.`

// BuildUserMessage wraps the prompt (and any answers) for the intake model.
func BuildUserMessage(prompt string, answers []Answer) string {
	var b strings.Builder
	b.WriteString("User request:\n")
	b.WriteString(strings.TrimSpace(prompt))
	if len(answers) > 0 {
		b.WriteString("\n\nThe user answered these questions:\n")
		for _, a := range answers {
			fmt.Fprintf(&b, "- %s -> %s\n", a.Question, a.Answer)
		}
		b.WriteString("Use the answers in the brief. Set clear to true and questions to [].")
	}
	return b.String()
}

// ParseResult strictly validates the model's reply.
func ParseResult(text string) (Result, error) {
	js := extractJSON(text)
	if js == "" {
		return Result{}, errors.New("no JSON object in reply")
	}
	var raw struct {
		Clear     *bool `json:"clear"`
		Questions []struct {
			Question    string           `json:"question"`
			Options     []string         `json:"options"`
			Recommended *json.RawMessage `json:"recommended"`
		} `json:"questions"`
		Brief      *Brief   `json:"brief"`
		TaskClass  string   `json:"task_class"`
		Confidence *float64 `json:"confidence"`
	}
	if err := json.Unmarshal([]byte(js), &raw); err != nil {
		return Result{}, fmt.Errorf("bad JSON: %v", err)
	}
	if raw.Clear == nil || raw.Brief == nil || raw.Confidence == nil {
		return Result{}, errors.New("missing clear, brief or confidence")
	}
	if strings.TrimSpace(raw.Brief.Goal) == "" {
		return Result{}, errors.New("brief.goal is empty")
	}
	if *raw.Confidence < 0 || *raw.Confidence > 1 {
		return Result{}, errors.New("confidence out of range")
	}
	if len(raw.Questions) > MaxQuestions {
		return Result{}, errors.New("more than 3 questions")
	}
	out := Result{Clear: *raw.Clear, Brief: trimBrief(*raw.Brief), TaskClass: strings.ToLower(strings.TrimSpace(raw.TaskClass)), Confidence: *raw.Confidence}
	for _, q := range raw.Questions {
		qq := Question{Question: clip(strings.TrimSpace(q.Question), 500)}
		if qq.Question == "" {
			return Result{}, errors.New("empty question")
		}
		seen := map[string]bool{}
		for _, o := range q.Options {
			o = clip(strings.TrimSpace(o), 200)
			if o == "" || seen[strings.ToLower(o)] {
				continue
			}
			seen[strings.ToLower(o)] = true
			qq.Options = append(qq.Options, o)
		}
		if len(qq.Options) < MinOptions || len(qq.Options) > MaxOptions {
			return Result{}, errors.New("a question needs 2 to 6 options")
		}
		if !UsefulQuestion(qq.Question, qq.Options) {
			continue // options that are questions themselves, or repeat the question, cannot be clicked as answers
		}
		qq.Recommended = 0
		if q.Recommended != nil {
			var idx int
			var s string
			if err := json.Unmarshal(*q.Recommended, &idx); err == nil {
				qq.Recommended = idx
			} else if err := json.Unmarshal(*q.Recommended, &s); err == nil {
				qq.Recommended = -1
				for i, o := range qq.Options {
					if strings.EqualFold(o, strings.TrimSpace(s)) {
						qq.Recommended = i
					}
				}
			} else {
				return Result{}, errors.New("recommended must be an option index")
			}
		}
		if qq.Recommended < 0 || qq.Recommended >= len(qq.Options) {
			return Result{}, errors.New("recommended option is not one of the options")
		}
		out.Questions = append(out.Questions, qq)
	}
	if out.Clear {
		out.Questions = nil
	}
	if out.TaskClass == "" {
		out.TaskClass = "other"
	}
	return out, nil
}

// ResponseSchema is the JSON schema llama.cpp uses to constrain the intake reply.
var ResponseSchema = map[string]any{
	"type": "object",
	"properties": map[string]any{
		"clear":      map[string]any{"type": "boolean"},
		"questions":  map[string]any{"type": "array", "maxItems": 3, "items": map[string]any{"type": "object", "properties": map[string]any{"question": map[string]any{"type": "string"}, "options": map[string]any{"type": "array", "minItems": 2, "maxItems": 6, "items": map[string]any{"type": "string"}}, "recommended": map[string]any{"type": "integer"}}, "required": []string{"question", "options", "recommended"}}},
		"brief":      map[string]any{"type": "object", "properties": map[string]any{"goal": map[string]any{"type": "string"}, "context": map[string]any{"type": "string"}, "constraints": map[string]any{"type": "string"}, "deliverable": map[string]any{"type": "string"}, "done_when": map[string]any{"type": "string"}, "output_format": map[string]any{"type": "string"}}, "required": []string{"goal"}},
		"task_class": map[string]any{"type": "string"},
		"confidence": map[string]any{"type": "number"},
	},
	"required": []string{"clear", "questions", "brief", "task_class", "confidence"},
}

// UsefulQuestion reports whether a question's options are real answers a person can pick.
func UsefulQuestion(question string, options []string) bool {
	q := strings.ToLower(strings.TrimSpace(question))
	for _, o := range options {
		lo := strings.ToLower(strings.TrimSpace(o))
		if strings.HasSuffix(lo, "?") || lo == q {
			return false
		}
	}
	return true
}

func extractJSON(text string) string {
	start := strings.Index(text, "{")
	end := strings.LastIndex(text, "}")
	if start < 0 || end <= start {
		return ""
	}
	return text[start : end+1]
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

func trimBrief(b Brief) Brief {
	b.Goal = clip(strings.TrimSpace(b.Goal), 2000)
	b.Context = clip(strings.TrimSpace(b.Context), 2000)
	b.Constraints = clip(strings.TrimSpace(b.Constraints), 2000)
	b.Deliverable = clip(strings.TrimSpace(b.Deliverable), 1000)
	b.DoneWhen = clip(strings.TrimSpace(b.DoneWhen), 1000)
	b.OutputFormat = clip(strings.TrimSpace(b.OutputFormat), 500)
	return b
}

// Run calls the model, retrying once on bad output or error. On failure the
// decision says Fallback and the caller uses the original prompt.
func Run(ctx context.Context, model ModelFunc, prompt string, answers []Answer) (d Decision) {
	d = Decision{Ran: true}
	start := time.Now()
	defer func() {
		d.LatencyMS = time.Since(start).Milliseconds()
	}()
	if model == nil {
		d.Fallback, d.Error = true, "no intake model available"
		return d
	}
	user := BuildUserMessage(prompt, answers)
	var lastErr error
	for attempt := 1; attempt <= 2; attempt++ {
		d.Attempts = attempt
		cctx, cancel := context.WithTimeout(ctx, ModelTimeout)
		reply, err := model(cctx, SystemPrompt, user)
		cancel()
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				break
			}
			continue
		}
		res, perr := ParseResult(reply)
		if perr != nil {
			lastErr = perr
			continue
		}
		if len(answers) > 0 {
			res.Clear, res.Questions = true, nil
		}
		d.Result = &res
		return d
	}
	d.Fallback = true
	if lastErr != nil {
		d.Error = lastErr.Error()
	}
	return d
}

// DefaultAnswers returns the recommended option for each question.
func DefaultAnswers(qs []Question) []Answer {
	out := make([]Answer, 0, len(qs))
	for _, q := range qs {
		out = append(out, Answer{Question: q.Question, Answer: q.Options[q.Recommended], Default: true})
	}
	return out
}

// RenderBrief turns the brief into the text sent on to the router and splitter.
// The original prompt stays attached for reference.
func RenderBrief(original string, b Brief, answers []Answer) string {
	var s strings.Builder
	s.WriteString("Goal: " + b.Goal + "\n")
	if b.Context != "" {
		s.WriteString("Context: " + b.Context + "\n")
	}
	if b.Constraints != "" {
		s.WriteString("Constraints: " + b.Constraints + "\n")
	}
	if b.Deliverable != "" {
		s.WriteString("Deliverable: " + b.Deliverable + "\n")
	}
	if b.DoneWhen != "" {
		s.WriteString("Done when: " + b.DoneWhen + "\n")
	}
	if b.OutputFormat != "" {
		s.WriteString("Output format: " + b.OutputFormat + "\n")
	}
	for _, a := range answers {
		s.WriteString("Answered: " + a.Question + " -> " + a.Answer + "\n")
	}
	s.WriteString("\nOriginal request (for reference):\n" + strings.TrimSpace(original))
	return strings.TrimSpace(s.String())
}

// ContractLine is a compact one-paragraph form of the brief for a shared contract.
func ContractLine(b Brief) string {
	parts := []string{"Goal: " + b.Goal}
	for _, kv := range [][2]string{{"Context", b.Context}, {"Constraints", b.Constraints}, {"Deliverable", b.Deliverable}, {"Done when", b.DoneWhen}, {"Output format", b.OutputFormat}} {
		if kv[1] != "" {
			parts = append(parts, kv[0]+": "+kv[1])
		}
	}
	return strings.Join(parts, " | ")
}
