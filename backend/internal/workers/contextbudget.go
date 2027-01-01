package workers

import (
	"context"
	"log"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/swarmdecomp"
)

// Context budgets for chat bots come from the same place the job splitter
// takes a worker's context from: the model server's own report of the context
// each of its lines (slots) has, read from GET /props
// (default_generation_settings.n_ctx, which llama.cpp reports per line).

// FallbackChatContextWindow is used for a chat bot only when no model server
// reports a context size. It is the value bots were always given before.
const FallbackChatContextWindow = 32768

// fallbackSplitterContextWindow is what the job splitter uses for a worker
// whose context size is unknown (kept as it was).
const fallbackSplitterContextWindow = 16384

// SplitterContextWindow turns a reported (or unknown, 0) context size into the
// window the job splitter plans with.
func SplitterContextWindow(reported int) int {
	if reported < swarmdecomp.MinNCtx {
		return fallbackSplitterContextWindow
	}
	return reported
}

// SplitterOutputReservation is the room the job splitter leaves for a worker's
// answer: one eighth of the window, at least 1024 and at most 16384 tokens.
func SplitterOutputReservation(nctx int) int {
	out := nctx / 8
	if out < 1024 {
		out = 1024
	}
	if out > 16384 {
		out = 16384
	}
	return out
}

// ContextBudget is the context window and output reservation for one model server.
type ContextBudget struct {
	Window            int
	OutputReservation int
	Known             bool // false when the server did not report its context
}

// BudgetForReported turns a reported per-line context size into the budget the
// job splitter would give that worker.
func BudgetForReported(reported int) ContextBudget {
	return BudgetFromReported(reported, 0)
}

// BudgetFromReported turns a reported per-line context size and optional output
// reservation into a ContextBudget. When reportedOut is outside (0, reported),
// SplitterOutputReservation is used.
func BudgetFromReported(reported, reportedOut int) ContextBudget {
	w := SplitterContextWindow(reported)
	known := reported >= swarmdecomp.MinNCtx
	out := SplitterOutputReservation(w)
	if known && reportedOut > 0 && reportedOut < w {
		out = reportedOut
	}
	return ContextBudget{Window: w, OutputReservation: out, Known: known}
}

// SplitterBudgetForWorker returns the budget for a worker in the job splitter.
// Older nodes that do not report their context size fall back to 16,384 tokens
// and are logged once in a while.
func SplitterBudgetForWorker(workerLabel string, reported, reportedOut int) ContextBudget {
	b := BudgetFromReported(reported, reportedOut)
	if !b.Known {
		logSplitterFallback(workerLabel)
	}
	return b
}

const contextProbeTTL = 15 * time.Second

type ctxProbeEntry struct {
	nctx int
	at   time.Time
}

var (
	ctxProbeMu     sync.Mutex
	ctxProbeCache  = map[string]ctxProbeEntry{}
	fallbackLogMu  sync.Mutex
	fallbackLogged = map[string]time.Time{}
)

// ProbeContextTokens returns the per-line context window the model server
// reports, or 0 when it does not say. Answers are remembered briefly.
func ProbeContextTokens(ctx context.Context, ep EngineEndpoint) int {
	key := strings.TrimSpace(ep.Endpoint) + "|" + strings.TrimSpace(ep.Prefix)
	if strings.TrimSpace(ep.Endpoint) == "" {
		return 0
	}
	now := time.Now()
	ctxProbeMu.Lock()
	if e, ok := ctxProbeCache[key]; ok && now.Sub(e.at) < contextProbeTTL {
		ctxProbeMu.Unlock()
		return e.nctx
	}
	ctxProbeMu.Unlock()
	_, n := ProbeProps(ctx, ep)
	if n < 0 {
		n = 0
	}
	ctxProbeMu.Lock()
	ctxProbeCache[key] = ctxProbeEntry{nctx: n, at: now}
	ctxProbeMu.Unlock()
	return n
}

// ContextBudgetForEndpoint reads the budget of the model server at ep.
func ContextBudgetForEndpoint(ctx context.Context, ep EngineEndpoint) ContextBudget {
	return BudgetForReported(ProbeContextTokens(ctx, ep))
}

// ChatContextBudget returns the context budget for a chat bot whose model is
// served at ep. When the server does not report a context size, it falls back
// to FallbackChatContextWindow and logs that once in a while per server.
func ChatContextBudget(ctx context.Context, ep EngineEndpoint) ContextBudget {
	b := ContextBudgetForEndpoint(ctx, ep)
	if b.Known {
		return b
	}
	logContextFallback(ep.Endpoint)
	return ContextBudget{Window: FallbackChatContextWindow, OutputReservation: SplitterOutputReservation(FallbackChatContextWindow)}
}

func logSplitterFallback(workerLabel string) {
	key := "splitter|" + strings.TrimSpace(workerLabel)
	now := time.Now()
	fallbackLogMu.Lock()
	last, ok := fallbackLogged[key]
	if ok && now.Sub(last) < 10*time.Minute {
		fallbackLogMu.Unlock()
		return
	}
	fallbackLogged[key] = now
	fallbackLogMu.Unlock()
	label := strings.TrimSpace(workerLabel)
	if label == "" {
		label = "(unnamed worker)"
	}
	log.Printf("splitter context: worker %s did not report its context size; using the fallback of %d tokens", label, fallbackSplitterContextWindow)
}

func logContextFallback(endpoint string) {
	key := strings.TrimSpace(endpoint)
	now := time.Now()
	fallbackLogMu.Lock()
	last, ok := fallbackLogged[key]
	if ok && now.Sub(last) < 10*time.Minute {
		fallbackLogMu.Unlock()
		return
	}
	fallbackLogged[key] = now
	fallbackLogMu.Unlock()
	if key == "" {
		key = "(no model server)"
	}
	log.Printf("chat context: model server %s did not report its context size; using the fallback of %d tokens", key, FallbackChatContextWindow)
}

// ChatBudgetForModel resolves the model server (or remote peer fallback) that
// answers a bot pinned to model (or "auto") and returns its chat context budget.
func (l *LLM) ChatBudgetForModel(ctx context.Context, model string) ContextBudget {
	if l == nil {
		return ChatContextBudget(ctx, EngineEndpoint{})
	}
	m := strings.TrimSpace(model)
	ep, managed := l.endpointForModel(m)
	if b := ContextBudgetForEndpoint(ctx, ep); b.Known {
		return b
	}
	if !managed {
		l.mu.Lock()
		peerBudget := l.peerBudgetResolver
		l.mu.Unlock()
		if peerBudget != nil {
			if pb, ok := peerBudget(ctx, m); ok && pb.Known {
				return pb
			}
		}
	}
	logContextFallback(ep.Endpoint)
	return ContextBudget{Window: FallbackChatContextWindow, OutputReservation: SplitterOutputReservation(FallbackChatContextWindow)}
}
