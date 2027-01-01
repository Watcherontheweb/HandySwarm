// Chat turn routing, loopback OpenAI-compatible engine dispatch, and
// optional external Honcho memory integration for turnService.
//
// Default llama.cpp Unix-socket turns remain untouched when llama.cpp is the
// resolved engine. When a non-llama.cpp loopback engine (Magnitude, Ollama,
// LM Studio, custom, etc.) is selected or bound by Frontman/Specialist, turns
// dispatch over engines.ChatPrefix. When external Honcho memory is enabled,
// context is fetched before generation (with silent fallback to built-in
// SQLite on error/offline) and completed turns are recorded non-fatally.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"skeinworks/shim/internal/node/engines"
	"skeinworks/shim/internal/node/frontman"
	"skeinworks/shim/internal/node/memory"
	"skeinworks/shim/internal/node/runtime"
)

// attachRuntimeStores wires the node's engine, memory, and Frontman stores
// into the live turn service.
func (s *turnService) attachRuntimeStores(es *engines.Store, ms *memory.Store, fs *frontman.Store) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.engines = es
	s.memory = ms
	s.frontman = fs
	s.mu.Unlock()
}

func (s *turnService) selectedEngineID() string {
	if s == nil || s.engines == nil {
		return engines.IDLlamaCpp
	}
	id := strings.TrimSpace(s.engines.Selected())
	if id == "" {
		return engines.IDLlamaCpp
	}
	return id
}

// hasLoopbackEngine reports whether the selected engine or any configured
// Frontman/specialist binding resolves to a non-llama.cpp loopback HTTP engine.
func (s *turnService) hasLoopbackEngine() bool {
	if s == nil || s.engines == nil {
		return false
	}
	if _, _, ok := s.resolveLoopbackEngine(s.selectedEngineID()); ok {
		return true
	}
	if s.frontman != nil {
		cfg := s.frontman.Get()
		if cfg.Frontman.EngineID != "" {
			if _, _, ok := s.resolveLoopbackEngine(cfg.Frontman.EngineID); ok {
				return true
			}
		}
		for _, sp := range cfg.Specialists {
			if !sp.Enabled || sp.EngineID == "" {
				continue
			}
			if _, _, ok := s.resolveLoopbackEngine(sp.EngineID); ok {
				return true
			}
		}
	}
	return false
}

// resolveLoopbackEngine reports whether engineID should dispatch through an
// OpenAI-compatible loopback HTTP endpoint instead of the llama.cpp Unix socket.
func (s *turnService) resolveLoopbackEngine(engineID string) (endpoint, prefix string, ok bool) {
	if s == nil || s.engines == nil {
		return "", "", false
	}
	id := engines.NormalizeID(engineID)
	if id == "" {
		id = s.selectedEngineID()
	}
	if id == engines.IDLlamaCpp {
		return "", "", false
	}
	ep := strings.TrimSpace(s.engines.EffectiveEndpoint(id))
	if ep == "" {
		return "", "", false
	}
	pref := engines.DefaultAPIPathPrefix
	if e, found := s.engines.Find(id); found && strings.TrimSpace(e.APIPathPrefix) != "" {
		pref = e.APIPathPrefix
	}
	return ep, pref, true
}

// planTurnRoute computes the Frontman decision and optional runtime.RouteMeta
// for prompt. When no Frontman store is attached (e.g. legacy unit tests), it
// returns a nil RouteMeta and leaves prompt unchanged.
func (s *turnService) planTurnRoute(prompt string) (frontman.Decision, *runtime.RouteMeta, string) {
	if s == nil || s.frontman == nil {
		return frontman.Decision{EngineID: s.selectedEngineID(), CleanPrompt: prompt}, nil, prompt
	}
	cfg := s.frontman.Get()
	d := frontman.Route(prompt, cfg, s.selectedEngineID(), nil)
	meta := &runtime.RouteMeta{
		Handler:        d.Handler,
		RoleLabel:      d.RoleLabel,
		Category:       d.Category,
		Delegated:      d.Delegated,
		Fallback:       d.Fallback,
		FallbackReason: d.FallbackReason,
		EngineID:       d.EngineID,
		Model:          d.Model,
		Reason:         d.Reason,
	}
	clean := d.CleanPrompt
	if strings.TrimSpace(clean) == "" {
		clean = prompt
	}
	if rep, rerouted := s.checkTurnCapabilities(prompt, d); rep != nil {
		meta.Capability = rep
		if rerouted != "" {
			d.EngineID = rerouted
			meta.EngineID = rerouted
		}
	}
	return d, meta, clean
}

// checkTurnCapabilities runs the Frontman's general capability check at the
// handoff: what the task needs versus what each engine can do. It only reports
// and, when the chosen engine cannot do it but another can, routes there.
func (s *turnService) checkTurnCapabilities(prompt string, d frontman.Decision) (*frontman.CapabilityReport, string) {
	needs := frontman.DetectNeeds(prompt, false)
	if to := s.capabilityRouteFor(needs); to != "" && len(needs) > 0 {
		return &frontman.CapabilityReport{Needs: needs, ChosenEngine: to, RoutedEngine: to, PlainSummary: "Sent to " + to + ", the model you chose in guided setup for this kind of task."}, to
	}
	if len(needs) == 0 || s.engines == nil {
		return nil, ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	inv := []frontman.EngineCapability{}
	for _, e := range s.engines.Engines() {
		ep := strings.TrimSpace(s.engines.EffectiveEndpoint(e.ID))
		if ep == "" {
			continue
		}
		inv = append(inv, frontman.ProbeEngine(ctx, frontman.ProbeTarget{ID: e.ID, Name: e.Name, Endpoint: ep, Key: s.engines.APIKeyFor(e.ID)}))
	}
	chosen := d.EngineID
	if strings.TrimSpace(chosen) == "" {
		chosen = s.selectedEngineID()
	}
	rep := frontman.CheckCapabilities(needs, chosen, inv)
	if rep.RoutedEngine != "" && rep.RoutedEngine != chosen {
		return &rep, rep.RoutedEngine
	}
	return &rep, ""
}

// buildTurnModel constructs the runtime.Model for one turn, combining engine
// selection, Frontman->Specialist fallback, and optional external Honcho memory.
func (s *turnService) buildTurnModel(decision frontman.Decision, slot int, requester, conversation string) runtime.Model {
	var primary runtime.Model
	sysPrompt := ""
	var cfg frontman.Config
	if s.frontman != nil {
		cfg = s.frontman.Get()
		if !decision.Delegated {
			sysPrompt = cfg.Frontman.SystemPrompt
		}
	}

	if ep, pref, ok := s.resolveLoopbackEngine(decision.EngineID); ok {
		primary = engineChatModel{
			endpoint:     ep,
			prefix:       pref,
			model:        decision.Model,
			systemPrompt: sysPrompt,
			apiKey:       s.engineKey(decision.EngineID),
			routing:      s.openRouterRouting(decision.EngineID, ep),
			openRouter:   engines.IsOpenRouterEndpoint(ep),
		}
	} else {
		primary = gatewayModel{complete: s.complete, slot: slot}
	}

	// If Frontman delegated to a specialist and fallback is enabled, wrap with
	// a runtime fallback to Frontman's own engine/model if the specialist fails.
	if decision.Delegated && s.frontman != nil && cfg.Routing.FallbackToFrontman {
		fmEngine := strings.TrimSpace(cfg.Frontman.EngineID)
		if fmEngine == "" {
			fmEngine = s.selectedEngineID()
		}
		var fallback runtime.Model
		if ep, pref, ok := s.resolveLoopbackEngine(fmEngine); ok {
			fallback = engineChatModel{
				endpoint:     ep,
				prefix:       pref,
				model:        cfg.Frontman.Model,
				systemPrompt: cfg.Frontman.SystemPrompt,
				apiKey:       s.engineKey(fmEngine),
				routing:      s.openRouterRouting(fmEngine, ep),
				openRouter:   engines.IsOpenRouterEndpoint(ep),
			}
		} else if s.complete != nil {
			fallback = gatewayModel{complete: s.complete, slot: slot}
		}
		if fallback != nil {
			primary = fallbackModel{primary: primary, fallback: fallback}
		}
	}

	if s.memory != nil && s.memory.Get().Backend == memory.BackendHoncho {
		primary = memoryContextModel{
			inner:        primary,
			store:        s.memory,
			requester:    requester,
			conversation: conversation,
		}
	}
	return primary
}

// recordMemoryTurn records a completed turn to the optional external Honcho
// server non-fatally. Built-in SQLite remains the default when disabled.
func (s *turnService) recordMemoryTurn(tr *turnRun) {
	if s == nil || s.memory == nil || tr == nil || !tr.completed {
		return
	}
	if s.memory.Get().Backend != memory.BackendHoncho {
		return
	}
	prompt := strings.TrimSpace(tr.prompt)
	resp := strings.TrimSpace(tr.response.String())
	if prompt == "" && resp == "" {
		return
	}
	peer := strings.TrimSpace(tr.requester)
	if peer == "" {
		peer = "user"
	}
	sess := strings.TrimSpace(tr.conversation)
	if sess == "" {
		sess = "default"
	}
	store := s.memory
	go func() {
		if prompt != "" {
			_ = store.RecordMessage(context.Background(), "", peer, sess, "User: "+prompt)
		}
		if resp != "" {
			_ = store.RecordMessage(context.Background(), "", peer, sess, "Assistant: "+resp)
		}
	}()
}

// engineChatModel dispatches one turn to a loopback OpenAI-compatible engine.
type engineChatModel struct {
	endpoint     string
	prefix       string
	model        string
	systemPrompt string
	apiKey       string
	routing      engines.OpenRouterRouting
	openRouter   bool
}

type openAIChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type openAIChatRequest struct {
	Model    string              `json:"model,omitempty"`
	Messages []openAIChatMessage `json:"messages"`
	Stream   bool                `json:"stream"`
}

type openAIChatResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		Text string `json:"text"`
	} `json:"choices"`
}

func (m engineChatModel) Generate(ctx context.Context, prompt string) (<-chan runtime.Chunk, error) {
	msgs := make([]openAIChatMessage, 0, 2)
	if sp := strings.TrimSpace(m.systemPrompt); sp != "" {
		msgs = append(msgs, openAIChatMessage{Role: "system", Content: sp})
	}
	msgs = append(msgs, openAIChatMessage{Role: "user", Content: prompt})
	modelName := strings.TrimSpace(m.model)
	if modelName == "" {
		modelName = "default"
	}
	reqBody, err := json.Marshal(openAIChatRequest{
		Model:    modelName,
		Messages: msgs,
		Stream:   true,
	})
	if err != nil {
		return nil, errors.New("engine: request encode failed")
	}
	resp, err := engines.OpenChatStreamPrefixWithKey(m.chatContext(ctx), m.endpoint, m.prefix, m.apiKey, reqBody)
	if err != nil {
		return nil, errors.New("engine: completion failed")
	}
	out := make(chan runtime.Chunk, 16)
	firstReady := make(chan error, 1)
	go func() {
		defer resp.Body.Close()
		defer close(out)
		sentFirst := false
		signalFirst := func(err error) {
			if !sentFirst {
				sentFirst = true
				firstReady <- err
			}
		}
		streamErr := engines.ReadChatStream(ctx, resp, func(tok string) error {
			select {
			case out <- runtime.Chunk{Text: tok}:
				signalFirst(nil)
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
		if streamErr != nil {
			if !sentFirst {
				signalFirst(streamErr)
				return
			}
			select {
			case out <- runtime.Chunk{Err: streamErr}:
			case <-ctx.Done():
			}
			return
		}
		signalFirst(nil)
	}()
	if err := <-firstReady; err != nil {
		return nil, errors.New("engine: completion failed")
	}
	return out, nil
}

// fallbackModel tries primary and falls back to fallback if primary fails to start.
type fallbackModel struct {
	primary  runtime.Model
	fallback runtime.Model
}

func (m fallbackModel) Generate(ctx context.Context, prompt string) (<-chan runtime.Chunk, error) {
	ch, err := m.primary.Generate(ctx, prompt)
	if err == nil {
		return ch, nil
	}
	return m.fallback.Generate(ctx, prompt)
}

// memoryContextModel fetches optional external Honcho memory context before
// running the inner model, falling back cleanly to the original prompt if
// Honcho is offline or returns an error.
type memoryContextModel struct {
	inner        runtime.Model
	store        *memory.Store
	requester    string
	conversation string
}

func (m memoryContextModel) Generate(ctx context.Context, prompt string) (<-chan runtime.Chunk, error) {
	effective := prompt
	if m.store != nil {
		peer := strings.TrimSpace(m.requester)
		if peer == "" {
			peer = "user"
		}
		sess := strings.TrimSpace(m.conversation)
		if sess == "" {
			sess = "default"
		}
		if res, err := m.store.FetchContext(ctx, "", peer, sess); err == nil && res.Source == memory.BackendHoncho && !res.Fallback {
			if block := formatHonchoContext(res); block != "" {
				effective = "[Memory context]\n" + block + "\n\n[User]\n" + prompt
			}
		}
	}
	return m.inner.Generate(ctx, effective)
}

func formatHonchoContext(res memory.ContextResult) string {
	parts := make([]string, 0, 3)
	if s := strings.TrimSpace(res.Summary); s != "" {
		parts = append(parts, "Summary: "+s)
	}
	if len(res.PeerCard) > 0 {
		parts = append(parts, "Facts: "+strings.Join(res.PeerCard, "; "))
	}
	if len(res.Messages) > 0 {
		parts = append(parts, "Recent: "+strings.Join(res.Messages, " | "))
	}
	return strings.Join(parts, "\n")
}

func (m engineChatModel) chatContext(ctx context.Context) context.Context {
	if m.openRouter {
		return engines.WithOpenRouterRouting(ctx, m.routing)
	}
	return ctx
}

func (s *turnService) engineKey(id string) string {
	if s == nil || s.engines == nil {
		return ""
	}
	return s.engines.APIKeyFor(id)
}

func (s *turnService) openRouterRouting(id, endpoint string) engines.OpenRouterRouting {
	if s == nil || s.engines == nil || !engines.IsOpenRouterEndpoint(endpoint) {
		return engines.OpenRouterRouting{}
	}
	_ = id
	return s.engines.Get().OpenRouter
}
