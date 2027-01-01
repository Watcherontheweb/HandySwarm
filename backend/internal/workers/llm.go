package workers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"skeinworks/shim/pkg/bugreport"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"skeinworks/shim/internal/botpreset"
	"skeinworks/shim/internal/node/engines"
)

// EngineEndpoint describes the active local OpenAI-compatible inference engine.
type EngineEndpoint struct {
	ID       string
	Endpoint string
	Prefix   string
	APIKey   string
	// Paid is true when an administrator marked this engine as paid, or it is an external engine reached with an API key.
	Paid bool
}

// LLM is a live worker adapter that sends Bot chats directly to the node's
// ModelUse reports which model answered on which swarm machine.
type ModelUse struct {
	MachineID   string
	MachineName string
	Model       string
	Runtime     string
	Task        string
}

const peerModelsNotSharedMessage = "A paired computer is connected, but it has not shared its models with this computer. On the other computer's Swarm page, turn on See my models for this computer."

const modelBusyTimeoutMessage = "The model is busy finishing another request and timed out waiting for a free slot. Please try again in a moment."

var waitingPhaseDelay = 3 * time.Second

type busyNotifyKey struct{}

// BusyNotifyFunc is called when a target model or paired peer reports all slots busy.
type BusyNotifyFunc func(peerName string)

// WithBusyNotify attaches a busy-slot notification callback to ctx.
func WithBusyNotify(ctx context.Context, fn BusyNotifyFunc) context.Context {
	if fn == nil {
		return ctx
	}
	return context.WithValue(ctx, busyNotifyKey{}, fn)
}

// NotifyModelBusy invokes any busy-slot callback attached to ctx.
func NotifyModelBusy(ctx context.Context, peerName string) {
	if ctx == nil {
		return
	}
	if fn, ok := ctx.Value(busyNotifyKey{}).(BusyNotifyFunc); ok && fn != nil {
		fn(peerName)
	}
}

func isTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline exceeded")
}

// SetModelUseObserver sets a callback told about each model that starts answering.
func (l *LLM) SetModelUseObserver(fn func(ModelUse)) {
	l.mu.Lock()
	l.modelUseObserver = fn
	l.mu.Unlock()
}

func (l *LLM) noteModelUse(u ModelUse) {
	l.mu.Lock()
	fn := l.modelUseObserver
	l.mu.Unlock()
	if fn != nil && u.Model != "" {
		fn(u)
	}
}

// configured local OpenAI-compatible inference engine (e.g. llama.cpp on
// loopback) and streams tokens back in real time.
type LLM struct {
	resolve            func() EngineEndpoint
	swarmContext       func(ctx context.Context) string
	peerChatFallback   func(ctx context.Context, preferredModel string, body []byte) (*http.Response, string, string, error)
	peerBudgetResolver func(ctx context.Context, preferredModel string) (ContextBudget, bool)
	mu                 sync.Mutex
	running            map[string]context.CancelFunc
	lines              *Lines
	modelUseObserver   func(ModelUse)
	pinnedResolver     func(string) (EngineEndpoint, bool)
}

// SetPinnedResolver routes a bot pinned to a managed local model to that model's server.
func (l *LLM) SetPinnedResolver(fn func(string) (EngineEndpoint, bool)) {
	l.mu.Lock()
	l.pinnedResolver = fn
	l.mu.Unlock()
}

// EndpointForModel returns the engine serving the specified pinned model.
func (l *LLM) EndpointForModel(model string) EngineEndpoint {
	ep, _ := l.endpointForModel(model)
	return ep
}

func (l *LLM) endpointForModel(model string) (EngineEndpoint, bool) {
	l.mu.Lock()
	fn := l.pinnedResolver
	l.mu.Unlock()
	if fn != nil && !isDynamicModel(model) {
		if ep, ok := fn(strings.TrimSpace(model)); ok {
			return ep, true
		}
	}
	return l.endpoint(), false
}

// SetLines shares one line tracker between the direct model chat and the agent paths.
func (l *LLM) SetLines(ln *Lines) {
	l.mu.Lock()
	l.lines = ln
	l.mu.Unlock()
}

// Lines returns the line tracker this adapter uses.
func (l *LLM) Lines() *Lines {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lines
}

// Endpoint returns the engine endpoint the adapter currently resolves.
func (l *LLM) Endpoint() EngineEndpoint { return l.endpoint() }

// SetSwarmContext configures a callback returning a live plain-English summary
// of all computers, loaded models, and bots in the swarm.
func (l *LLM) SetSwarmContext(fn func(ctx context.Context) string) {
	l.mu.Lock()
	l.swarmContext = fn
	l.mu.Unlock()
}

// SetPeerChatFallback configures a fallback that forwards chat completions to
// an online paired LAN peer when this node has no local model running.
func (l *LLM) SetPeerChatFallback(fn func(ctx context.Context, preferredModel string, body []byte) (*http.Response, string, string, error)) {
	l.mu.Lock()
	l.peerChatFallback = fn
	l.mu.Unlock()
}

// SetPeerBudgetResolver supplies the context budget of the remote peer that
// would answer a chat when the local model server is unavailable.
func (l *LLM) SetPeerBudgetResolver(fn func(ctx context.Context, preferredModel string) (ContextBudget, bool)) {
	l.mu.Lock()
	l.peerBudgetResolver = fn
	l.mu.Unlock()
}

// NewLLM returns a live local-model worker adapter.
func NewLLM(resolve func() EngineEndpoint) *LLM {
	return &LLM{
		resolve: resolve,
		running: map[string]context.CancelFunc{},
		lines:   NewLines(),
	}
}

func (l *LLM) Name() string { return "local-llm" }

func (l *LLM) Health(ctx context.Context) Health {
	ep := l.endpoint()
	l.mu.Lock()
	n := len(l.running)
	l.mu.Unlock()
	if strings.TrimSpace(ep.Endpoint) == "" {
		return Health{Adapter: l.Name(), OK: false, Workers: 0, Queue: n, Detail: "no local engine configured"}
	}
	pr := engines.ProbePrefixWithKey(ctx, ep.ID, ep.Endpoint, ep.Prefix, ep.APIKey)
	detail := ep.ID + " at " + ep.Endpoint
	if !pr.Reachable && pr.Error != "" {
		detail += " (" + pr.Error + ")"
	}
	return Health{Adapter: l.Name(), OK: pr.Reachable, Workers: 1, Queue: n, Detail: detail}
}

func (l *LLM) Cancel(_ context.Context, jobID string) error {
	l.mu.Lock()
	c := l.running[jobID]
	l.mu.Unlock()
	if c == nil {
		return fmt.Errorf("job %s is not running", jobID)
	}
	c()
	return nil
}

func (l *LLM) endpoint() EngineEndpoint {
	if l.resolve == nil {
		return EngineEndpoint{}
	}
	ep := l.resolve()
	if strings.TrimSpace(ep.Prefix) == "" {
		ep.Prefix = engines.DefaultAPIPathPrefix
	}
	return ep
}

func isDynamicModel(m string) bool {
	s := strings.ToLower(strings.TrimSpace(m))
	return s == "" || s == "auto" || s == "local-default" || s == "party-line"
}

type chatCompletionReq struct {
	Model              string              `json:"model"`
	Messages           []chatCompletionMsg `json:"messages"`
	Stream             bool                `json:"stream"`
	IDSlot             *int                `json:"id_slot,omitempty"`
	MaxTokens          int                 `json:"max_tokens,omitempty"`
	ChatTemplateKwargs map[string]any      `json:"chat_template_kwargs,omitempty"` // the model server line for this request (own-line bots)
}

type chatCompletionMsg struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

func buildBotSystemPrompt(req JobRequest, modelID, swarmSummary string) string {
	name := strings.TrimSpace(req.AgentName)
	if name == "" {
		name = "Assistant"
	}
	role := strings.TrimSpace(req.AgentTitle)
	if role == "" {
		role = "Personal Assistant"
	}
	user := strings.TrimSpace(req.RequesterName)
	if user == "" {
		user = "the user"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "You are %s, a local AI bot with the role %q running on %s's HandySwarm node (model: %s).\n", name, role, user, modelID)
	b.WriteString("Speak naturally, warmly, and concisely in plain English. ")
	b.WriteString("Answer casual chat, greetings, and simple questions directly yourself. ")
	b.WriteString("Do NOT give canned acknowledgments or pretend you dispatched a background task. ")
	b.WriteString("Only mention breaking work into multi-step swarm chunks if the user actually asks for a large multi-step project.")
	if req.RequesterIsKid {
		b.WriteString("\n\n")
		b.WriteString(kidSafetyPrompt)
	}
	if rs := strings.TrimSpace(req.ReactionSignals); rs != "" {
		b.WriteString("\n\nReactions people left on your messages (short signals; respond to them naturally):\n")
		b.WriteString(rs)
	}
	if d := strings.TrimSpace(req.Directives); d != "" {
		b.WriteString("\n\nDirectives from the owner:\n")
		b.WriteString(d)
	}
	if sf := strings.TrimSpace(req.SoulFile); sf != "" {
		b.WriteString("\n\nPersonality & Soul File:\n")
		b.WriteString(sf)
	}
	if len(req.HistorySnippets) > 0 {
		b.WriteString("\n\nRelevant excerpts from your earlier chats with ")
		b.WriteString(user)
		b.WriteString(" (use only if helpful to answer their question):\n")
		for _, sn := range req.HistorySnippets {
			content := strings.TrimSpace(sn.Content)
			if len(content) > 300 {
				content = content[:300] + "..."
			}
			fmt.Fprintf(&b, "- [%s] %s: %s\n", sn.CreatedAt, sn.Author, content)
		}
	}
	if sc := strings.TrimSpace(swarmSummary); sc != "" {
		b.WriteString("\n\n")
		b.WriteString(sc)
	}
	return b.String()
}

func (l *LLM) Dispatch(ctx context.Context, req JobRequest) (<-chan Event, error) {
	jobCtx, cancel := context.WithCancel(ctx)
	l.mu.Lock()
	if _, dup := l.running[req.JobID]; dup {
		l.mu.Unlock()
		cancel()
		return nil, fmt.Errorf("job %s is already running", req.JobID)
	}
	l.running[req.JobID] = cancel
	l.mu.Unlock()

	out := make(chan Event, 16)
	go func() {
		defer close(out)
		defer func() {
			l.mu.Lock()
			delete(l.running, req.JobID)
			l.mu.Unlock()
			cancel()
		}()
		send := func(e Event) bool {
			select {
			case out <- e:
				return true
			case <-ctx.Done():
				return false
			}
		}

		l.mu.Lock()
		swarmCtxFn := l.swarmContext
		peerFallback := l.peerChatFallback
		l.mu.Unlock()

		swarmSummary := ""
		if swarmCtxFn != nil && req.SupportPrompt == "" {
			sctx, scancel := context.WithTimeout(jobCtx, 1500*time.Millisecond)
			swarmSummary = swarmCtxFn(sctx)
			scancel()
		}

		modelID := strings.TrimSpace(req.PinnedModel)
		ep, managed := l.endpointForModel(modelID)
		if a := req.Answer; a != nil {
			ep, managed = a.Endpoint, true
			modelID = a.Model
			if modelID == "" {
				modelID = "auto"
			}
			if a.Call != nil && modelID == "auto" {
				modelID = a.Label
			}
		}
		if managed {
			peerFallback = nil
		}
		usePeerFallback := false
		explicitCall := req.Answer != nil && req.Answer.Call != nil
		if explicitCall {
			// The chosen target answers through its own call.
		} else if strings.TrimSpace(ep.Endpoint) == "" {
			if peerFallback != nil {
				usePeerFallback = true
			} else {
				msg := "No local inference engine is configured yet. Open Setup Wizard or Model Library to connect a local model server."
				send(Event{Type: EvStarted, Worker: "unconfigured", Phase: "error"})
				send(Event{Type: EvChunk, Text: msg, Phase: "error"})
				send(Event{Type: EvFailed, Phase: "failed", Error: msg})
				return
			}
		} else if isDynamicModel(modelID) {
			models, err := engines.ListModelsPrefixWithKey(jobCtx, ep.Endpoint, ep.Prefix, ep.APIKey, 4*time.Second)
			if err != nil || len(models) == 0 {
				if peerFallback != nil {
					usePeerFallback = true
				} else {
					msg := fmt.Sprintf("I couldn't reach your local model engine at %s right now. Make sure your local inference server is running and try again.", ep.Endpoint)
					send(Event{Type: EvStarted, Worker: ep.ID, Phase: "error"})
					send(Event{Type: EvChunk, Text: msg, Phase: "error"})
					send(Event{Type: EvFailed, Phase: "failed", Error: msg})
					return
				}
			} else {
				modelID = models[0]
				if pref := preferredModel(req.Prompt, models); pref != "" && req.Answer == nil {
					modelID = pref
				}
			}
		}

		displayModel := modelID
		if displayModel == "" {
			displayModel = "swarm-peer"
		}
		if !send(Event{Type: EvStarted, Worker: displayModel, Model: displayModel, Phase: "thinking", Progress: 0.1}) {
			return
		}

		bugreport.Debug("routing", "selected model=%s managed=%t peer fallback=%t engine=%s", displayModel, managed, usePeerFallback, ep.ID)
		msgs := make([]chatCompletionMsg, 0, len(req.History)+2)
		system := buildBotSystemPrompt(req, displayModel, swarmSummary)
		if req.SupportPrompt != "" {
			system = req.SupportPrompt
			if req.RequesterIsKid {
				system += "\n" + kidSafetyPrompt
			}
		}
		msgs = append(msgs, chatCompletionMsg{Role: "system", Content: system})
		for _, h := range req.History {
			c := strings.TrimSpace(h.Content)
			if c == "" {
				continue
			}
			role := h.Role
			if role != "assistant" {
				role = "user"
			}
			msgs = append(msgs, chatCompletionMsg{Role: role, Content: c})
		}
		msgs = append(msgs, chatCompletionMsg{Role: "user", Content: req.Prompt})

		creq := chatCompletionReq{
			Model:    modelID,
			Messages: msgs,
			Stream:   true,
		}
		if req.SupportPrompt != "" {
			creq.MaxTokens = 300
			creq.ChatTemplateKwargs = map[string]any{"enable_thinking": false}
		}
		if !usePeerFallback && !explicitCall {
			l.mu.Lock()
			lines := l.lines
			l.mu.Unlock()
			if slot, release := lines.Pick(jobCtx, ep, req); slot >= 0 {
				defer release()
				creq.IDSlot = &slot
			}
		}
		body, err := json.Marshal(creq)
		if err == nil {
			body, err = botpreset.Apply(body, req.Temperature, req.Sampling)
		}
		if err != nil {
			send(Event{Type: EvFailed, Phase: "failed", Error: "failed to encode chat request"})
			return
		}

		var resp *http.Response
		servedByPeer := false
		peerMachine := ""
		servedModel := modelID
		var peerErr error
		var busyNotified atomic.Bool
		callCtx := WithBusyNotify(jobCtx, func(_ string) {
			if busyNotified.CompareAndSwap(false, true) {
				send(Event{Type: EvProgress, Phase: "peer_model_busy", Model: displayModel, Progress: 0.15})
			}
		})
		waitDone := make(chan struct{})
		go func() {
			timer := time.NewTimer(waitingPhaseDelay)
			defer timer.Stop()
			select {
			case <-waitDone:
			case <-jobCtx.Done():
			case <-timer.C:
				if !busyNotified.Load() {
					send(Event{Type: EvProgress, Phase: "waiting_for_model", Model: displayModel, Progress: 0.15})
				}
			}
		}()
		if usePeerFallback && peerFallback != nil {
			var peerModel, peerName string
			resp, peerModel, peerName, err = peerFallback(callCtx, modelID, body)
			peerErr = err
			if err == nil {
				servedByPeer, peerMachine = true, peerName
				if peerModel != "" {
					servedModel = peerModel
				}
			}
			if err == nil && peerModel != "" {
				modelID = peerModel
				if peerName != "" {
					modelID = peerModel + " (" + peerName + ")"
				}
			}
		} else if explicitCall {
			resp, err = req.Answer.Call(callCtx, body)
		} else {
			if engines.ProbeSlotsBusy(jobCtx, ep.Endpoint) {
				if busyNotified.CompareAndSwap(false, true) {
					send(Event{Type: EvProgress, Phase: "model_busy", Model: displayModel, Progress: 0.15})
				}
			}
			resp, err = engines.OpenChatStreamPrefixWithKey(callCtx, ep.Endpoint, ep.Prefix, ep.APIKey, body)
			if err != nil && peerFallback != nil {
				var pResp *http.Response
				var pm, pn string
				pResp, pm, pn, peerErr = peerFallback(callCtx, modelID, body)
				if peerErr == nil {
					resp, err = pResp, nil
					servedByPeer, peerMachine = true, pn
					if pm != "" {
						servedModel = pm
					}
					if pm != "" {
						modelID = pm
						if pn != "" {
							modelID = pm + " (" + pn + ")"
						}
					}
				}
			}
		}
		close(waitDone)
		if servedByPeer {
			bugreport.Debug("routing", "request served by paired computer; model=%s", servedModel)
		}
		if peerErr != nil {
			bugreport.Problem("model server", "paired computer request failed: %v", peerErr)
		}
		if err != nil {
			bugreport.Problem("model server", "dispatch failed for model=%s: %v", displayModel, err)
			if jobCtx.Err() != nil {
				send(Event{Type: EvCanceled, Phase: "canceled"})
				return
			}
			msg := "No AI model is running on this computer or any paired device right now. Load a model in Model Library or connect a cloud provider to chat."
			if peerErr != nil && strings.Contains(peerErr.Error(), "no paired peer has a loaded model") {
				msg = peerModelsNotSharedMessage
			} else if isTimeoutErr(err) || isTimeoutErr(peerErr) {
				msg = modelBusyTimeoutMessage
			}
			if req.SupportPrompt != "" {
				// Preserve the actual error for this report's diagnostics.
				send(Event{Type: EvFailed, Phase: "failed", Model: modelID, Error: err.Error()})
				return
			}
			send(Event{Type: EvChunk, Text: msg, Model: modelID, Phase: "error"})
			send(Event{Type: EvFailed, Phase: "failed", Model: modelID, Error: msg})
			return
		}
		defer resp.Body.Close()
		if servedByPeer && peerMachine == "" {
			peerMachine = "Another computer"
		}
		if servedByPeer {
			l.noteModelUse(ModelUse{MachineID: "peer:" + peerMachine, MachineName: peerMachine, Model: servedModel, Task: req.ChannelID})
		} else {
			l.noteModelUse(ModelUse{MachineID: "local", MachineName: "This computer", Model: servedModel, Runtime: ep.ID, Task: req.ChannelID})
		}

		var tokensOut int
		var wroteAny bool
		streamErr := engines.ReadChatStream(jobCtx, resp, func(tok string) error {
			if tok == "" {
				return nil
			}
			wroteAny = true
			tokensOut++
			if !send(Event{Type: EvChunk, Text: tok, Model: modelID, Phase: "writing", Progress: 0.6, TokensOut: tokensOut}) {
				return context.Canceled
			}
			return nil
		})
		if streamErr != nil {
			if jobCtx.Err() != nil {
				send(Event{Type: EvCanceled, Phase: "canceled"})
				return
			}
			if !wroteAny {
				msg := fmt.Sprintf("Lost connection to the local model engine at %s while generating a reply.", ep.Endpoint)
				send(Event{Type: EvChunk, Text: msg, Model: modelID, Phase: "error"})
			}
			send(Event{Type: EvFailed, Phase: "failed", Model: modelID, Error: streamErr.Error()})
			return
		}
		if !wroteAny {
			msg := fmt.Sprintf("The local model (%s) returned an empty response. Try sending your message again.", modelID)
			send(Event{Type: EvChunk, Text: msg, Model: modelID, Phase: "error"})
			send(Event{Type: EvFailed, Phase: "failed", Model: modelID, Error: msg})
			return
		}
		send(Event{
			Type:      EvDone,
			Phase:     "done",
			Model:     modelID,
			Progress:  1,
			TokensIn:  len(strings.Fields(req.Prompt)) * 2,
			TokensOut: tokensOut,
		})
	}()
	return out, nil
}

// kidSafetyPrompt is added when the person asking is a Kid account.
const kidSafetyPrompt = "The person you are talking with is a child. Use simple, friendly, age-appropriate language. Never include sexual, violent, frightening, hateful or otherwise adult content, and never ask for personal information such as their full name, address, school or passwords. If they bring up something serious, upsetting or unsafe, be kind and suggest they talk with a parent, guardian or another trusted adult."

// KidSafetyPrompt is the child-safety guidance added for Kid accounts.
func KidSafetyPrompt() string { return kidSafetyPrompt }

// PeerChatFallback returns the configured paired-computer chat fallback, or nil.
func (l *LLM) PeerChatFallback() func(ctx context.Context, preferredModel string, body []byte) (*http.Response, string, string, error) {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.peerChatFallback
}
