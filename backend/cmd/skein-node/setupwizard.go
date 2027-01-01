// Two-path Setup Wizard: mounts /v1/setup/* on the models wiring.
//
// When the wizard opens, the user picks one of two paths:
//   - AI-Assisted Setup: a plain-English interview. When a local engine with a
//     loaded model is reachable it helps phrase the guidance; on a fresh
//     install with no model it falls back to a built-in guided assistant.
//   - Guided Step-by-Step Setup: the classic button-guided click-through.
//
// Both paths end in a Review & Confirm summary and one confirm action that
// writes the chosen settings to the real stores: engine selection, Frontman
// and specialist config, memory backend, benchmark/community-sharing policy
// (safety defaults), and setup completion. The chosen path can be switched at
// any time before finishing.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"skeinworks/shim/internal/node/engines"
	"skeinworks/shim/internal/node/frontman"
	"skeinworks/shim/internal/node/memory"
	"skeinworks/shim/internal/training"
)

const (
	setupPrefix        = "/v1/setup"
	setupWizardPath    = setupPrefix + "/wizard"
	setupPathPath      = setupPrefix + "/wizard/path"
	setupInterviewPath = setupPrefix + "/wizard/interview"
	setupPreviewPath   = setupPrefix + "/wizard/preview"
	setupApplyPath     = setupPrefix + "/wizard/apply"
	setupMaxBody       = 64 << 10
	setupAssistTimeout = 20 * time.Second
)

// setupAnswers holds the user's plain-English choices from either path.
type setupAnswers struct {
	UseCases          []string `json:"use_cases"`
	EngineComfort     string   `json:"engine_comfort"`
	EngineID          string   `json:"engine_id"`
	FrontmanStyle     string   `json:"frontman_style"`
	Specialists       []string `json:"specialists"`
	MemoryBackend     string   `json:"memory_backend"`
	HonchoEndpoint    string   `json:"honcho_endpoint,omitempty"`
	HonchoWorkspaceID string   `json:"honcho_workspace_id,omitempty"`
	Privacy           string   `json:"privacy"`
	Benchmarking      string   `json:"benchmarking"`
	Training          string   `json:"training"`
}

type setupApplied struct {
	EngineSelected    string `json:"engine_selected"`
	FrontmanStyle     string `json:"frontman_style"`
	MemoryBackend     string `json:"memory_backend"`
	CommunityShareOpt bool   `json:"community_share_opt_in"`
	Benchmarking      string `json:"benchmarking"`
	Training          string `json:"training"`
}

type setupProfile struct {
	Path          string        `json:"path,omitempty"`
	Completed     bool          `json:"completed"`
	CompletedAt   string        `json:"completed_at,omitempty"`
	CompletedPath string        `json:"completed_path,omitempty"`
	Answers       setupAnswers  `json:"answers"`
	Applied       *setupApplied `json:"applied,omitempty"`
}

type setupQuestion struct {
	ID      string              `json:"id"`
	Prompt  string              `json:"prompt"`
	Help    string              `json:"help"`
	Multi   bool                `json:"multi"`
	Options []map[string]string `json:"options"`
}

func opt(v, label, desc string) map[string]string {
	return map[string]string{"value": v, "label": label, "description": desc}
}

func setupQuestions() []setupQuestion {
	return []setupQuestion{
		{ID: "use_cases", Multi: true, Prompt: "What would you like help with most?", Help: "Pick any that apply. This helps tune which helpers are ready for you.",
			Options: []map[string]string{
				opt("chat", "Everyday chat and questions", "Quick answers, writing, and general help."),
				opt("writing", "Writing and research", "Summaries, research, and longer documents."),
				opt("coding", "Coding", "Writing, explaining, and fixing code."),
				opt("creative", "Creative projects", "Stories, ideas, and brainstorming."),
			}},
		{ID: "engine_comfort", Prompt: "How comfortable are you choosing the program that runs your AI models?", Help: "Most people can keep the recommended default and change it later on the Models page.",
			Options: []map[string]string{
				opt("default", "Keep the recommended default", "Use the standard local engine (llama.cpp)."),
				opt("pick", "I want to choose my engine", "Pick from the engines installed on this computer."),
				opt("later", "Decide later", "Keep the current engine for now."),
			}},
		{ID: "frontman_style", Prompt: "Should harder tasks be handed to specialist helpers?", Help: "Your lead model is your everyday assistant. Specialists handle research, coding, and deep reasoning.",
			Options: []map[string]string{
				opt("specialists", "Yes, use specialists for harder tasks", "Recommended: quick questions stay with your lead model, harder ones go to a specialist."),
				opt("frontman_only", "No, let the lead model handle everything", "Every message is answered by your lead model."),
			}},
		{ID: "memory_backend", Prompt: "Where should your assistant keep its memory?", Help: "Built-in memory stays on this computer. External Honcho is optional and only for people who run their own Honcho server.",
			Options: []map[string]string{
				opt("builtin", "Built-in memory (recommended)", "Private memory stored on this computer."),
				opt("honcho_external", "My own external Honcho server", "Use a Honcho server you run on this computer or your home network."),
			}},
		{ID: "privacy", Prompt: "How private should benchmarking be?", Help: "Nothing is shared unless you opt in. Community sharing never sends raw prompts.",
			Options: []map[string]string{
				opt("local_only", "Keep everything on my computers (recommended)", "No community sharing."),
				opt("community_share", "Share anonymized benchmark scores", "Helps match your hardware with community recommendations."),
			}},
		{ID: "benchmarking", Prompt: "When would you like to benchmark your models?", Help: "Benchmarking compares your models to find the best fit for your hardware.",
			Options: []map[string]string{
				opt("after_setup", "Right after setup", "Go to the benchmark step when setup finishes."),
				opt("later", "Remind me later", "Finish setup now; a reminder will appear later."),
				opt("skip", "Not for now", "Skip benchmarking for now."),
			}},
	}
}

func defaultSetupAnswers() setupAnswers {
	return setupAnswers{
		UseCases:      []string{"chat"},
		EngineComfort: "default",
		FrontmanStyle: "specialists",
		Specialists:   []string{"research", "coding", "reasoning"},
		MemoryBackend: memory.BackendBuiltin,
		Privacy:       "local_only",
		Benchmarking:  "later",
		Training:      "later",
	}
}

func oneOf(v string, allowed ...string) bool {
	for _, a := range allowed {
		if v == a {
			return true
		}
	}
	return false
}

// normalizeSetupAnswers fills blanks with defaults and rejects unknown values.
func normalizeSetupAnswers(a setupAnswers) (setupAnswers, error) {
	d := defaultSetupAnswers()
	if len(a.UseCases) == 0 {
		a.UseCases = d.UseCases
	}
	seen := map[string]bool{}
	uses := []string{}
	for _, u := range a.UseCases {
		u = strings.ToLower(strings.TrimSpace(u))
		if !oneOf(u, "chat", "writing", "coding", "creative") {
			return a, fmt.Errorf("unknown use case %q", u)
		}
		if !seen[u] {
			seen[u] = true
			uses = append(uses, u)
		}
	}
	a.UseCases = uses
	if a.EngineComfort == "" {
		a.EngineComfort = d.EngineComfort
	}
	if !oneOf(a.EngineComfort, "default", "pick", "later") {
		return a, errors.New("engine_comfort must be default, pick, or later")
	}
	a.EngineID = engines.NormalizeID(a.EngineID)
	if a.FrontmanStyle == "" {
		a.FrontmanStyle = d.FrontmanStyle
	}
	if !oneOf(a.FrontmanStyle, "specialists", "frontman_only") {
		return a, errors.New("frontman_style must be specialists or frontman_only")
	}
	if a.Specialists == nil {
		a.Specialists = d.Specialists
	}
	specs := []string{}
	seen = map[string]bool{}
	for _, s := range a.Specialists {
		s = strings.ToLower(strings.TrimSpace(s))
		if !oneOf(s, "research", "coding", "reasoning") {
			return a, fmt.Errorf("unknown specialist %q", s)
		}
		if !seen[s] {
			seen[s] = true
			specs = append(specs, s)
		}
	}
	a.Specialists = specs
	if a.MemoryBackend == "" {
		a.MemoryBackend = d.MemoryBackend
	}
	if !oneOf(a.MemoryBackend, memory.BackendBuiltin, memory.BackendHoncho) {
		return a, errors.New("memory_backend must be builtin or honcho_external")
	}
	a.HonchoEndpoint = strings.TrimSpace(a.HonchoEndpoint)
	a.HonchoWorkspaceID = strings.TrimSpace(a.HonchoWorkspaceID)
	if a.MemoryBackend == memory.BackendHoncho && a.HonchoEndpoint != "" {
		if err := memory.ValidateEndpoint(a.HonchoEndpoint); err != nil {
			return a, errors.New("the Honcho address must be on this computer or your home network")
		}
	}
	if a.Privacy == "" {
		a.Privacy = d.Privacy
	}
	if !oneOf(a.Privacy, "local_only", "community_share") {
		return a, errors.New("privacy must be local_only or community_share")
	}
	if a.Benchmarking == "" {
		a.Benchmarking = d.Benchmarking
	}
	if !oneOf(a.Benchmarking, "after_setup", "later", "skip") {
		return a, errors.New("benchmarking must be after_setup, later, or skip")
	}
	if a.Training == "" {
		a.Training = d.Training
	}
	if !oneOf(a.Training, "later", "interested", "skip") {
		return a, errors.New("training must be later, interested, or skip")
	}
	return a, nil
}

// ---------------------------------------------------------------------------
// Profile persistence
// ---------------------------------------------------------------------------

func (m *modelWiring) setupProfileFile() string {
	if strings.TrimSpace(m.dir) == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(m.dir), "setup", "wizard.json")
}

func (m *modelWiring) loadSetupProfile() setupProfile {
	m.setupMu.Lock()
	defer m.setupMu.Unlock()
	p := setupProfile{Answers: defaultSetupAnswers()}
	if m.setupLoaded {
		return m.setupProfile
	}
	if f := m.setupProfileFile(); f != "" {
		if raw, err := os.ReadFile(f); err == nil {
			var saved setupProfile
			if json.Unmarshal(raw, &saved) == nil {
				p = saved
				if len(p.Answers.UseCases) == 0 {
					p.Answers = defaultSetupAnswers()
				}
			}
		}
	}
	m.setupProfile = p
	m.setupLoaded = true
	return p
}

func (m *modelWiring) saveSetupProfile(p setupProfile) error {
	m.setupMu.Lock()
	defer m.setupMu.Unlock()
	m.setupProfile = p
	m.setupLoaded = true
	f := m.setupProfileFile()
	if f == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	tmp := f + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, f)
}

// ---------------------------------------------------------------------------
// Bench linkage (safety defaults + setup completion)
// ---------------------------------------------------------------------------

func (b *benchWiring) setupBenchSnapshot() (bool, string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.policy.CommunityShareOpt, b.wizard.Status
}

// applySetupBench saves the community-sharing choice and records setup
// completion in the wizard benchmark state: finished, or deferred ("later" /
// "skip") so the existing benchmark reminder still applies.
func (b *benchWiring) applySetupBench(share bool, benchmarking string) error {
	now := b.now().UTC().Format(time.RFC3339)
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.policy
	p.CommunityShareOpt = share
	if err := b.saveJSON("policy.json", p); err != nil {
		return err
	}
	b.policy = p
	switch benchmarking {
	case "later", "skip":
		if b.wizard.Status != "completed" {
			b.wizard.Status = "skipped"
			b.wizard.SkippedAt = now
		}
	default:
		b.wizard.Status = "completed"
		b.wizard.CompletedAt = now
	}
	b.wizard.LastError = ""
	return b.saveJSON("wizard.json", b.wizard)
}

// ---------------------------------------------------------------------------
// Plan / review
// ---------------------------------------------------------------------------

type setupPlan struct {
	answers setupAnswers
	engine  string
}

func (m *modelWiring) engineKnown(id string) bool {
	if id == "" {
		return false
	}
	_, list := m.engineStatuses()
	for _, e := range list {
		if e.ID == id {
			return true
		}
	}
	return false
}

func (m *modelWiring) currentEngine() string {
	if m.engineStore != nil {
		if s := m.engineStore.Selected(); s != "" {
			return s
		}
	}
	return engines.IDLlamaCpp
}

func (m *modelWiring) planSetup(a setupAnswers) (setupPlan, error) {
	n, err := normalizeSetupAnswers(a)
	if err != nil {
		return setupPlan{}, err
	}
	eng := m.currentEngine()
	switch n.EngineComfort {
	case "default":
		eng = engines.IDLlamaCpp
	case "pick":
		if n.EngineID != "" {
			if !m.engineKnown(n.EngineID) {
				return setupPlan{}, fmt.Errorf("unknown engine %q", n.EngineID)
			}
			eng = n.EngineID
		}
	}
	return setupPlan{answers: n, engine: eng}, nil
}

func engineLabel(m *modelWiring, id string) string {
	_, list := m.engineStatuses()
	for _, e := range list {
		if e.ID == id {
			return e.Name
		}
	}
	return id
}

func setupEngineReview(name, id string) string {
	if id == "llama.cpp" {
		return "llama.cpp"
	}
	if name == "" {
		return id
	}
	return name
}

func (m *modelWiring) setupReview(p setupPlan) []map[string]string {
	a := p.answers
	useLabels := map[string]string{"chat": "everyday chat", "writing": "writing and research", "coding": "coding", "creative": "creative projects"}
	uses := []string{}
	for _, u := range a.UseCases {
		uses = append(uses, useLabels[u])
	}
	front := "Your lead model answers everyday questions; harder research, coding, and reasoning tasks go to specialists."
	if a.FrontmanStyle == "frontman_only" {
		front = "Your lead model answers every message; specialists are turned off."
	} else if len(a.Specialists) < 3 {
		if len(a.Specialists) == 0 {
			front = "Your lead model answers every message; no specialists are enabled."
		} else {
			front = "Your lead model answers everyday questions; harder tasks go to these specialists: " + strings.Join(a.Specialists, ", ") + "."
		}
	}
	mem := "Built-in memory on this computer."
	if a.MemoryBackend == memory.BackendHoncho {
		ep := a.HonchoEndpoint
		if ep == "" && m.memoryStore != nil {
			ep = m.memoryStore.Get().Honcho.Endpoint
		}
		mem = "Your own external Honcho server (" + ep + "), falling back to built-in memory if it is offline."
	}
	priv := "Everything stays on your computers. Community benchmark sharing stays off, and outside network access keeps its safe defaults."
	if a.Privacy == "community_share" {
		priv = "Anonymized benchmark scores may be shared with the community (never raw prompts). Outside network access keeps its safe defaults."
	}
	bench := map[string]string{
		"after_setup": "You will go to the benchmark step right after setup.",
		"later":       "Benchmarking is deferred; you will be reminded later.",
		"skip":        "Benchmarking is skipped for now.",
	}[a.Benchmarking]
	train := map[string]string{
		"later":      "Training stays off for now; you can open the Training Suite any time.",
		"interested": "Training Suite is enabled with safe defaults (new tasks only, idle-only, manual review before activation).",
		"skip":       "Training stays off.",
	}[a.Training]
	return []map[string]string{
		{"id": "use_cases", "label": "Main uses", "value": strings.Join(uses, ", ")},
		{"id": "engine", "label": "Model engine", "value": setupEngineReview(engineLabel(m, p.engine), p.engine)},
		{"id": "frontman", "label": "Lead model and specialists", "value": front},
		{"id": "memory", "label": "Memory", "value": mem},
		{"id": "privacy", "label": "Privacy and safety", "value": priv},
		{"id": "benchmarking", "label": "Benchmarking", "value": bench},
		{"id": "training", "label": "Training", "value": train},
	}
}

func (m *modelWiring) setupView() map[string]any {
	p := m.loadSetupProfile()
	enginesOut := []map[string]any{}
	_, list := m.engineStatuses()
	for _, e := range list {
		enginesOut = append(enginesOut, map[string]any{"id": e.ID, "name": e.Name, "selected": e.ID == m.currentEngine()})
	}
	memBackend := memory.BackendBuiltin
	honchoEndpoint := memory.DefaultEndpoint
	if m.memoryStore != nil {
		c := m.memoryStore.Get()
		memBackend = c.Backend
		honchoEndpoint = c.Honcho.Endpoint
	}
	share := false
	wiz := ""
	if m.setupBench != nil {
		share, wiz = m.setupBench.setupBenchSnapshot()
	}
	assistant := m.setupAssistantProbe()
	return map[string]any{
		"paths": []map[string]string{
			{"id": "ai", "title": "AI-Assisted Setup", "description": "Answer a few plain-English questions and the assistant prepares your settings for you to review."},
			{"id": "guided", "title": "Guided Step-by-Step Setup", "description": "Click through each step yourself with clear buttons."},
		},
		"path":                   p.Path,
		"completed":              p.Completed,
		"completed_at":           p.CompletedAt,
		"completed_path":         p.CompletedPath,
		"answers":                p.Answers,
		"applied":                p.Applied,
		"questions":              setupQuestions(),
		"engines":                enginesOut,
		"selected_engine":        m.currentEngine(),
		"memory_backend":         memBackend,
		"honcho_endpoint":        honchoEndpoint,
		"community_share_opt_in": share,
		"wizard_status":          wiz,
		"assistant":              map[string]any{"mode": assistant.Mode, "engine": assistant.Engine, "model": assistant.Model, "note": assistant.Note},
		"notice":                 "Nothing is changed until you confirm the Review & Confirm summary.",
	}
}

// ---------------------------------------------------------------------------
// Assistant
// ---------------------------------------------------------------------------

type setupAssistant struct {
	Mode   string
	Engine string
	Model  string
	Note   string
	ep     string
	prefix string
}

func (m *modelWiring) setupAssistantProbe() setupAssistant {
	builtin := setupAssistant{Mode: "builtin", Note: "No local model is loaded yet, so the built-in setup assistant will guide you."}
	if m.setupAssistantOff {
		return builtin
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	_, list := m.engineStatuses()
	probes := m.engineProbeList(ctx)
	sel := m.currentEngine()
	order := []int{}
	for i, e := range list {
		if e.ID == sel {
			order = append([]int{i}, order...)
		} else {
			order = append(order, i)
		}
	}
	for _, i := range order {
		if i >= len(probes) {
			continue
		}
		pr := probes[i]
		if pr.Reachable && len(pr.Models) > 0 {
			return setupAssistant{Mode: "local_model", Engine: list[i].ID, Model: pr.Models[0],
				Note: "A local model is available and will help guide your setup. Nothing leaves this computer.",
				ep:   list[i].Endpoint, prefix: m.enginePrefix(list[i].ID)}
		}
	}
	return builtin
}

func setupBuiltinMessage(step string) string {
	msgs := map[string]string{
		"start":          "Hi! I'll ask a few short questions and then show you everything I'm about to set up before changing anything.",
		"use_cases":      "Thanks! Next, let's talk about the program that runs your models.",
		"engine_comfort": "Got it. Now, would you like specialist helpers for harder tasks?",
		"frontman_style": "Great. Next is memory: where your assistant keeps what it learns.",
		"memory_backend": "Noted. Let's check your privacy preference.",
		"privacy":        "Almost done. Last question: benchmarking and training.",
		"benchmarking":   "All set. Here is a summary of everything I'm about to configure. You can change anything before confirming.",
	}
	if s, ok := msgs[step]; ok {
		return s
	}
	return msgs["start"]
}

func (a setupAssistant) ask(ctx context.Context, step string, answers setupAnswers) (string, bool) {
	if a.Mode != "local_model" {
		return "", false
	}
	ctx, cancel := context.WithTimeout(ctx, setupAssistTimeout)
	defer cancel()
	ans, _ := json.Marshal(answers)
	body, _ := json.Marshal(map[string]any{
		"model": a.Model,
		"messages": []map[string]string{
			{"role": "system", "content": "You are a friendly setup helper for a private home AI app. Reply with one or two short, plain-English sentences guiding a first-time user to the next setup question. Do not use technical jargon, lists, or code."},
			{"role": "user", "content": "The user just answered the setup question '" + step + "'. Their choices so far: " + string(ans) + ". Give a short friendly lead-in to the next question."},
		},
		"max_tokens":  90,
		"temperature": 0.4,
		"stream":      false,
	})
	status, reply, err := engines.ChatPrefix(ctx, a.ep, a.prefix, body)
	if err != nil || status < 200 || status >= 300 {
		return "", false
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if json.Unmarshal(reply, &out) != nil || len(out.Choices) == 0 {
		return "", false
	}
	text := strings.TrimSpace(out.Choices[0].Message.Content)
	if text == "" {
		return "", false
	}
	if len(text) > 600 {
		text = text[:600]
	}
	return text, true
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

func decodeSetupBody(raw []byte, v any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	return json.Unmarshal(raw, v)
}

func (m *modelWiring) handleSetupWizard(w http.ResponseWriter, r *http.Request) {
	if _, ok := m.readRoute(w, r); !ok {
		return
	}
	writeBenchJSON(w, http.StatusOK, m.setupView())
}

func (m *modelWiring) handleSetupPath(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return
	}
	raw, ok := m.memoryAdmin(w, r)
	if !ok {
		return
	}
	var req struct {
		Path    string        `json:"path"`
		Answers *setupAnswers `json:"answers,omitempty"`
	}
	if decodeSetupBody(raw, &req) != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	if !oneOf(req.Path, "ai", "guided", "") {
		writeBenchJSON(w, http.StatusBadRequest, map[string]any{"error": "bad_path", "detail": "path must be ai or guided"})
		return
	}
	p := m.loadSetupProfile()
	p.Path = req.Path
	if req.Answers != nil {
		n, err := normalizeSetupAnswers(*req.Answers)
		if err != nil {
			writeBenchJSON(w, http.StatusBadRequest, map[string]any{"error": "bad_answers", "detail": err.Error()})
			return
		}
		p.Answers = n
	}
	if err := m.saveSetupProfile(p); err != nil {
		writeBenchErr(w, refuse(http.StatusInternalServerError, "persist_failed"))
		return
	}
	writeBenchJSON(w, http.StatusOK, m.setupView())
}

func (m *modelWiring) handleSetupInterview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return
	}
	if _, ok := m.readPrincipalAny(w, r); !ok {
		return
	}
	raw, err := readLimited(r, setupMaxBody)
	if err != nil {
		writeBenchErr(w, refuse(http.StatusRequestEntityTooLarge, "body_too_large"))
		return
	}
	var req struct {
		Step    string        `json:"step"`
		Answers *setupAnswers `json:"answers,omitempty"`
	}
	if decodeSetupBody(raw, &req) != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	answers := m.loadSetupProfile().Answers
	if req.Answers != nil {
		n, err := normalizeSetupAnswers(*req.Answers)
		if err != nil {
			writeBenchJSON(w, http.StatusBadRequest, map[string]any{"error": "bad_answers", "detail": err.Error()})
			return
		}
		answers = n
	}
	step := strings.TrimSpace(req.Step)
	a := m.setupAssistantProbe()
	msg, ok := a.ask(r.Context(), step, answers)
	mode := "local_model"
	if !ok {
		msg = setupBuiltinMessage(step)
		mode = "builtin"
	}
	out := map[string]any{"message": msg, "mode": mode, "step": step}
	if mode == "local_model" {
		out["engine"] = a.Engine
		out["model"] = a.Model
	} else if a.Mode == "local_model" {
		out["fallback"] = true
	}
	writeBenchJSON(w, http.StatusOK, out)
}

func (m *modelWiring) handleSetupPreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return
	}
	if _, ok := m.readPrincipalAny(w, r); !ok {
		return
	}
	raw, err := readLimited(r, setupMaxBody)
	if err != nil {
		writeBenchErr(w, refuse(http.StatusRequestEntityTooLarge, "body_too_large"))
		return
	}
	var req struct {
		Answers *setupAnswers `json:"answers,omitempty"`
	}
	if decodeSetupBody(raw, &req) != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	answers := m.loadSetupProfile().Answers
	if req.Answers != nil {
		answers = *req.Answers
	}
	plan, err := m.planSetup(answers)
	if err != nil {
		writeBenchJSON(w, http.StatusBadRequest, map[string]any{"error": "bad_answers", "detail": err.Error()})
		return
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{"answers": plan.answers, "engine": plan.engine, "review": m.setupReview(plan)})
}

func (m *modelWiring) handleSetupApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return
	}
	raw, ok := m.memoryAdmin(w, r)
	if !ok {
		return
	}
	var req struct {
		Path    string        `json:"path"`
		Confirm bool          `json:"confirm"`
		Answers *setupAnswers `json:"answers,omitempty"`
	}
	if decodeSetupBody(raw, &req) != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	if !req.Confirm {
		writeBenchJSON(w, http.StatusBadRequest, map[string]any{"error": "confirm_required", "detail": "Review the summary and confirm before settings are applied."})
		return
	}
	prof := m.loadSetupProfile()
	path := req.Path
	if path == "" {
		path = prof.Path
	}
	if !oneOf(path, "ai", "guided") {
		writeBenchJSON(w, http.StatusBadRequest, map[string]any{"error": "bad_path", "detail": "path must be ai or guided"})
		return
	}
	answers := prof.Answers
	if req.Answers != nil {
		answers = *req.Answers
	}
	plan, err := m.planSetup(answers)
	if err != nil {
		writeBenchJSON(w, http.StatusBadRequest, map[string]any{"error": "bad_answers", "detail": err.Error()})
		return
	}
	a := plan.answers

	var memPatch *memory.Patch
	if m.memoryStore != nil {
		backend := a.MemoryBackend
		mp := memory.Patch{Backend: &backend}
		if backend == memory.BackendHoncho && (a.HonchoEndpoint != "" || a.HonchoWorkspaceID != "") {
			hp := &memory.HonchoPatch{}
			if a.HonchoEndpoint != "" {
				ep := a.HonchoEndpoint
				hp.Endpoint = &ep
			}
			if a.HonchoWorkspaceID != "" {
				ws := a.HonchoWorkspaceID
				hp.WorkspaceID = &ws
			}
			mp.Honcho = hp
		}
		memPatch = &mp
	}

	applied := []string{}
	fail := func(part string, err error) {
		writeBenchJSON(w, http.StatusBadRequest, map[string]any{"error": "apply_failed", "part": part, "detail": err.Error(), "applied": applied})
	}
	if m.engineStore != nil {
		sel := plan.engine
		if _, err := m.engineStore.Update(engines.Patch{Selected: &sel}); err != nil {
			fail("engine", err)
			return
		}
		applied = append(applied, "engine")
	}
	if m.frontmanStore != nil {
		cur := m.frontmanStore.Get()
		auto := a.FrontmanStyle == "specialists" && len(a.Specialists) > 0
		enabled := map[string]bool{}
		for _, s := range a.Specialists {
			enabled[s] = true
		}
		specs := append([]frontman.SpecialistConfig{}, cur.Specialists...)
		for i := range specs {
			specs[i].Enabled = auto && enabled[specs[i].Category]
		}
		fp := frontman.Patch{Specialists: &specs, Routing: &frontman.RoutingPolicyPatch{AutoDelegate: &auto}}
		if _, err := m.frontmanStore.Update(fp); err != nil {
			fail("frontman", err)
			return
		}
		applied = append(applied, "frontman")
	}
	if memPatch != nil {
		if _, err := m.memoryStore.Update(*memPatch); err != nil {
			fail("memory", err)
			return
		}
		applied = append(applied, "memory")
	}
	share := a.Privacy == "community_share"
	if m.setupBench != nil {
		if err := m.setupBench.applySetupBench(share, a.Benchmarking); err != nil {
			fail("benchmark_policy", err)
			return
		}
		applied = append(applied, "safety", "setup_completion")
	}
	if m.setupTrain != nil && m.setupTrain.mgr != nil {
		enabled := a.Training == "interested"
		optInNew := true
		if _, err := m.setupTrain.mgr.UpdatePolicy(training.PolicyPatch{
			Enabled:           &enabled,
			OptInNewTasksOnly: &optInNew,
		}); err != nil {
			fail("training_policy", err)
			return
		}
		applied = append(applied, "training")
	}
	prof.Path = path
	prof.Answers = a
	prof.Completed = true
	prof.CompletedAt = time.Now().UTC().Format(time.RFC3339)
	prof.CompletedPath = path
	prof.Applied = &setupApplied{EngineSelected: plan.engine, FrontmanStyle: a.FrontmanStyle, MemoryBackend: a.MemoryBackend,
		CommunityShareOpt: share, Benchmarking: a.Benchmarking, Training: a.Training}
	if err := m.saveSetupProfile(prof); err != nil {
		writeBenchErr(w, refuse(http.StatusInternalServerError, "persist_failed"))
		return
	}
	out := m.setupView()
	out["saved"] = true
	out["applied_parts"] = applied
	out["review"] = m.setupReview(plan)
	out["next"] = "home"
	if a.Benchmarking == "after_setup" {
		out["next"] = "benchmark"
	}
	writeBenchJSON(w, http.StatusOK, out)
}

// readPrincipalAny accepts a signed-in GUI or proof-of-possession request of
// any method (used by setup preview/interview, which change nothing).
func (m *modelWiring) readPrincipalAny(w http.ResponseWriter, r *http.Request) (string, bool) {
	if p, ok := guiBridgePrincipal(r); ok {
		return p, true
	}
	p, err := m.verifyPoPValues(r.Method, r.URL.Path,
		strings.TrimSpace(r.Header.Get(benchSessionHeader)),
		strings.TrimSpace(r.Header.Get(benchNonceHeader)),
		strings.TrimSpace(r.Header.Get(benchSigHeader)))
	if err != nil {
		writeBenchErr(w, err)
		return "", false
	}
	return p, true
}
