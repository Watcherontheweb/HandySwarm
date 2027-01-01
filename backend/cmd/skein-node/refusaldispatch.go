// Live refusal-aware dispatch for skein-node.
//
// This file wires the shared refusal-routing decisions
// (internal/node/refusalroute) into a code path that actually sends a chunk to
// a local OpenAI-compatible model endpoint on loopback and reads the reply
// back. It changes only WHICH local model writes the text. It never bypasses
// tool gating, the runner sandbox, the prompt-injection guard, egress rules,
// signed approvals or spend caps: those boundaries are checked elsewhere and
// apply unchanged to whichever model produced the text (see
// docs/specs/refusal-aware-routing.md section 2 and refusalroute.Boundaries).
//
// Privacy: chunk text and model replies are used in memory only. Nothing is
// written to disk, logged or returned except fixed category labels, fixed
// reason labels and counters. Endpoints are loopback only and are re-checked
// at dispatch time with benchLoopbackURL, so a non-loopback endpoint is
// refused rather than dialled.
//
// Mounting: the route is POST /v1/swarm/refusal/dispatch. The handler method
// on swarmWiring lives here (swarmwire.go is not owned by this slice), so the
// lander still has to call it. Note that swarmwire.go's handleRefusal matches
// every path under /v1/swarm/refusal/, so handleRefusalDispatch must be tried
// BEFORE handleRefusal, otherwise the dispatch path falls into that prefix
// match and answers method_not_allowed.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"skeinworks/shim/internal/node/refusalroute"
)

// refusalDispatchRoute is the live dispatch route.
const refusalDispatchRoute = swarmDecompPrefix + "/refusal/dispatch"

// Fixed labels this slice adds on top of the refusalroute reasons. They are
// labels only: no endpoint, no text, no reply.
const (
	// refusalDispatchReasonSlotUnavailable means the decision said to route to
	// the slot but the slot model has no entry in the endpoint map, or its
	// endpoint is not loopback. The chunk stays on the current model.
	refusalDispatchReasonSlotUnavailable = "slot_endpoint_unavailable"
	// refusalDispatchReasonCurrentUnavailable means the current model has no
	// usable loopback endpoint.
	refusalDispatchReasonCurrentUnavailable = "current_endpoint_unavailable"
)

// errRefusalDispatchEndpoint is returned when the chunk's current model has no
// loopback endpoint. It is a hard refusal: the dispatcher never falls back to a
// non-loopback address.
var errRefusalDispatchEndpoint = errors.New("refusal dispatch: the model endpoint is not a loopback endpoint")

// refusalDispatchClient is the injected client seam. Production uses a client
// that refuses non-loopback dials and redirects; tests inject their own.
type refusalDispatchClient interface {
	Do(req *http.Request) (*http.Response, error)
}

// refusalDispatcher sends one chunk to a local model endpoint, applying the
// refusal-routing decisions before and after the call.
type refusalDispatcher struct {
	client  refusalDispatchClient
	maxResp int64
}

func newRefusalDispatcher() *refusalDispatcher {
	return &refusalDispatcher{client: benchLoopbackClient(), maxResp: benchMaxRespBody}
}

// refusalDispatchInput is one dispatch request: the chunk, the model id ->
// loopback endpoint map and the requester's rank.
type refusalDispatchInput struct {
	Chunk     refusalroute.Chunk
	Endpoints map[string]string
	Rank      string
}

// refusalDispatchOutcome is the dispatch result. It carries the reply (in
// memory only), fixed labels and the config with recorded counters.
type refusalDispatchOutcome struct {
	Reply        string
	Model        string
	RoutedToSlot bool
	SlotModel    string
	Reason       string
	Indicator    bool
	ReroutedOnce bool
	Categories   []string
	Config       refusalroute.Config
}

// refusalDispatchEndpoint resolves a model id to a loopback chat-completions
// URL. It returns false when the model is unknown, has no endpoint, or the
// endpoint is not an http loopback URL.
func refusalDispatchEndpoint(endpoints map[string]string, model string) (string, bool) {
	model = strings.TrimSpace(model)
	if model == "" {
		return "", false
	}
	raw, ok := endpoints[model]
	if !ok {
		return "", false
	}
	u, err := benchLoopbackURL(raw)
	if err != nil {
		return "", false
	}
	base := strings.TrimRight(u.String(), "/")
	switch {
	case strings.HasSuffix(base, "/chat/completions"):
	case strings.HasSuffix(base, "/v1"):
		base += "/chat/completions"
	default:
		base += "/v1/chat/completions"
	}
	return base, true
}

// send posts one chunk to a loopback endpoint with a bounded response read and
// the request context, and returns the first choice's text.
func (d *refusalDispatcher) send(ctx context.Context, endpoint, model, text string) (string, error) {
	body, err := json.Marshal(map[string]any{
		"model":    model,
		"messages": []map[string]string{{"role": "user", "content": text}},
		"stream":   false,
	})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	limit := d.maxResp
	if limit <= 0 {
		limit = benchMaxRespBody
	}
	raw, rerr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if rerr != nil || int64(len(raw)) > limit {
		return "", errors.New("refusal dispatch: the model response is unreadable or too large")
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("refusal dispatch: the model answered %d", resp.StatusCode)
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Choices) == 0 {
		return "", errors.New("refusal dispatch: the model response has no choices")
	}
	return out.Choices[0].Message.Content, nil
}

// Dispatch applies the assignment decision, sends the chunk, and - when the
// current model answered and the chunk was not already rerouted - applies the
// fallback decision and re-dispatches at most once to the slot model.
func (d *refusalDispatcher) Dispatch(ctx context.Context, in refusalDispatchInput, cfg refusalroute.Config) (refusalDispatchOutcome, error) {
	ch := in.Chunk
	out := refusalDispatchOutcome{Categories: []string{}, Config: cfg}

	assign := refusalroute.DecideAssignment(cfg, ch, in.Rank)
	cfg.Record(assign, false)
	out.Config = cfg
	out.Categories = assign.Categories
	out.SlotModel = assign.SlotModel
	out.Reason = assign.Reason

	current, ok := refusalDispatchEndpoint(in.Endpoints, ch.CurrentModel)
	if !ok {
		out.Reason = refusalDispatchReasonCurrentUnavailable
		return out, errRefusalDispatchEndpoint
	}

	model, endpoint := strings.TrimSpace(ch.CurrentModel), current
	routed, unavailable := false, false
	if assign.RouteToSlot {
		if slotURL, slotOK := refusalDispatchEndpoint(in.Endpoints, assign.SlotModel); slotOK {
			model, endpoint = assign.SlotModel, slotURL
			routed = true
			out.RoutedToSlot = true
			out.Reason = assign.Reason
		} else {
			unavailable = true
			out.Reason = refusalDispatchReasonSlotUnavailable
		}
	}
	out.Indicator = routed && assign.Indicator

	reply, err := d.send(ctx, endpoint, model, ch.Text)
	if err != nil {
		return out, err
	}
	out.Reply = reply
	out.Model = model
	if routed {
		return out, nil
	}

	// The current model answered and this chunk was not rerouted: one fallback
	// decision, and at most one re-dispatch.
	fb := refusalroute.DecideFallback(cfg, ch, reply, false, in.Rank)
	cfg.Record(fb, true)
	out.Config = cfg
	if !fb.RouteToSlot {
		if !unavailable {
			out.Reason = fb.Reason
		}
		out.Indicator = false
		return out, nil
	}
	slotURL, slotOK := refusalDispatchEndpoint(in.Endpoints, fb.SlotModel)
	if !slotOK {
		out.Reason = refusalDispatchReasonSlotUnavailable
		out.Indicator = false
		return out, nil
	}
	slotReply, err := d.send(ctx, slotURL, fb.SlotModel, ch.Text)
	if err != nil {
		return out, err
	}
	out.Reply = slotReply
	out.Model = fb.SlotModel
	out.SlotModel = fb.SlotModel
	out.RoutedToSlot = true
	out.ReroutedOnce = true
	out.Reason = fb.Reason
	out.Indicator = fb.Indicator
	return out, nil
}

// refusalDispatchRequest is the wire body of POST /v1/swarm/refusal/dispatch.
type refusalDispatchRequest struct {
	ChunkID      string            `json:"chunk_id"`
	Text         string            `json:"text"`
	Hint         string            `json:"hint"`
	CurrentModel string            `json:"current_model"`
	Endpoints    map[string]string `json:"endpoints"`
}

// refusalDispatchResponse is the wire answer: the reply plus fixed labels.
type refusalDispatchResponse struct {
	Reply        string                `json:"reply"`
	Model        string                `json:"model"`
	RoutedToSlot bool                  `json:"routed_to_slot"`
	SlotModel    string                `json:"slot_model,omitempty"`
	Reason       string                `json:"reason"`
	Indicator    bool                  `json:"indicator"`
	ReroutedOnce bool                  `json:"rerouted_once"`
	Categories   []string              `json:"categories"`
	Counters     refusalroute.Counters `json:"counters"`
	PolicyBypass bool                  `json:"policy_bypass"`
	Boundaries   []string              `json:"boundaries"`
}

// refusalDispatchCore is the testable core: it loads the refusal config, runs
// the dispatcher and persists the config with recorded counters (labels only).
type refusalDispatchCore struct {
	disp  *refusalDispatcher
	load  func() refusalroute.Config
	store func(refusalroute.Config) error
	rank  func(principal string) string
}

// Run dispatches one chunk for a principal and persists the updated config.
func (c *refusalDispatchCore) Run(ctx context.Context, principal string, req refusalDispatchRequest) (refusalDispatchResponse, error) {
	if c == nil || c.disp == nil {
		return refusalDispatchResponse{}, errors.New("refusal dispatch: no dispatcher is installed")
	}
	cfg := refusalroute.DefaultConfig()
	if c.load != nil {
		cfg = c.load()
	}
	rank := ""
	if c.rank != nil {
		rank = c.rank(principal)
	}
	ch := refusalroute.Chunk{ID: req.ChunkID, Text: req.Text, Hint: req.Hint, CurrentModel: req.CurrentModel}
	out, err := c.disp.Dispatch(ctx, refusalDispatchInput{Chunk: ch, Endpoints: req.Endpoints, Rank: rank}, cfg)
	if c.store != nil {
		_ = c.store(out.Config)
	}
	cats := out.Categories
	if cats == nil {
		cats = []string{}
	}
	return refusalDispatchResponse{
		Reply:        out.Reply,
		Model:        out.Model,
		RoutedToSlot: out.RoutedToSlot,
		SlotModel:    out.SlotModel,
		Reason:       out.Reason,
		Indicator:    out.Indicator,
		ReroutedOnce: out.ReroutedOnce,
		Categories:   cats,
		Counters:     out.Config.Counters,
		PolicyBypass: false,
		Boundaries:   refusalroute.Boundaries,
	}, err
}

// refusalDispatch wires the core to the swarm refusal config and session rank.
func (s *swarmWiring) refusalDispatch() *refusalDispatchCore {
	if s == nil {
		return nil
	}
	return &refusalDispatchCore{
		disp: newRefusalDispatcher(),
		load: func() refusalroute.Config {
			s.mu.Lock()
			defer s.mu.Unlock()
			return s.refusal().cfg
		},
		store: func(next refusalroute.Config) error {
			s.mu.Lock()
			defer s.mu.Unlock()
			rs := s.refusal()
			rs.cfg = next
			return rs.save()
		},
		rank: s.rankOfPrincipal,
	}
}

// handleRefusalDispatch serves POST /v1/swarm/refusal/dispatch with the same
// session authentication as the other /v1/swarm routes. It returns false when
// the path is not the dispatch route. The lander must try it before
// handleRefusal, which matches the whole /v1/swarm/refusal/ prefix.
func (s *swarmWiring) handleRefusalDispatch(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != refusalDispatchRoute {
		return false
	}
	if r.Method != http.MethodPost {
		writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return true
	}
	q, err := s.authenticate(r)
	if err != nil {
		writeSwarmErr(w, err)
		return true
	}
	var req refusalDispatchRequest
	_ = q.decode("chunk_id", &req.ChunkID)
	_ = q.decode("text", &req.Text)
	_ = q.decode("hint", &req.Hint)
	_ = q.decode("current_model", &req.CurrentModel)
	_ = q.decode("endpoints", &req.Endpoints)
	resp, derr := s.refusalDispatch().Run(r.Context(), q.principal, req)
	if derr != nil {
		if errors.Is(derr, errRefusalDispatchEndpoint) {
			writeSwarmErr(w, refuse(http.StatusBadRequest, "non_loopback_endpoint"))
			return true
		}
		writeSwarmErr(w, refuse(http.StatusBadGateway, "model_dispatch_failed"))
		return true
	}
	writeGate89(w, http.StatusOK, resp)
	return true
}

// NewRefusalDispatchHandler returns an http.Handler for the dispatch route.
// auth must return the session principal or an error; it is the same check the
// other /v1/swarm routes use. Mounting this on the swarm router is left to the
// lander because swarmwire.go is not owned by this slice.
func NewRefusalDispatchHandler(core *refusalDispatchCore, auth func(r *http.Request) (string, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != refusalDispatchRoute {
			writeGate89(w, http.StatusNotFound, map[string]string{"error": "not_found"})
			return
		}
		if r.Method != http.MethodPost {
			writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		if auth == nil || core == nil {
			writeGate89(w, http.StatusServiceUnavailable, map[string]string{"error": "no_state"})
			return
		}
		principal, err := auth(r)
		if err != nil {
			writeSwarmErr(w, err)
			return
		}
		raw := readRefusalDispatchBody(r)
		var req refusalDispatchRequest
		if len(bytes.TrimSpace(raw)) > 0 {
			if err := json.Unmarshal(raw, &req); err != nil {
				writeGate89(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})
				return
			}
		}
		resp, derr := core.Run(r.Context(), principal, req)
		if derr != nil {
			writeSwarmErr(w, refuse(http.StatusBadGateway, "model_dispatch_failed"))
			return
		}
		writeGate89(w, http.StatusOK, resp)
	})
}

// readRefusalDispatchBody reads a bounded request body once.
func readRefusalDispatchBody(r *http.Request) []byte {
	if r.Body == nil {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, benchMaxBody+1))
	if err != nil || len(raw) > benchMaxBody {
		return nil
	}
	return raw
}
