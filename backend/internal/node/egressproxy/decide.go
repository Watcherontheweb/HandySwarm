// Package egressproxy: G12-12 layered egress decision seam.
//
// A request covered by the task's G11-18 grant passes with no decision method
// consulted. An unlisted request goes to the configured Gate 12 decision
// method (rules only, single judge, or council including the silent council),
// which returns allow or deny plus a short reason. Verdicts are cached per
// task, keyed by task id + destination + request shape, never across tasks,
// and no timer expires, refreshes or extends an entry. Deny or no verdict is
// Held. The proxy's own refusals happen first and are never overridden by a
// verdict. No model, agent or tool can write to the cache or change the
// method: the cache write is unexported and the decider seam receives no
// cache handle.
package egressproxy

import (
	"context"
	"sort"
	"strings"
	"sync"
	"unicode"
)

// DecisionMethod is the Gate 12 decision method an unlisted request goes to.
type DecisionMethod string

const (
	// MethodRulesOnly consults a fixed rule set only.
	MethodRulesOnly DecisionMethod = "rules"
	// MethodSingleJudge sends the request to one judge model.
	MethodSingleJudge DecisionMethod = "single-judge"
	// MethodCouncil sends the request to the council.
	MethodCouncil DecisionMethod = "council"
	// MethodCouncilSilent sends the request to the silent council.
	MethodCouncilSilent DecisionMethod = "council-silent"
)

// DecisionMethods lists the known methods.
func DecisionMethods() []DecisionMethod {
	return []DecisionMethod{MethodRulesOnly, MethodSingleJudge, MethodCouncil, MethodCouncilSilent}
}

// KnownDecisionMethod reports whether m is a known method.
func KnownDecisionMethod(m DecisionMethod) bool {
	for _, k := range DecisionMethods() {
		if k == m {
			return true
		}
	}
	return false
}

// ModelAuthority says what a model or council allow may do (G12-03).
type ModelAuthority int

const (
	// ModelAuthorityTightenOnly is the proposed default: a model or council
	// allow is recorded with its reason and the request is Held for the
	// admin's task-only approval.
	ModelAuthorityTightenOnly ModelAuthority = iota
	// ModelAuthorityMayApproveLowRisk lets a model or council allow of a
	// low-risk unlisted lookup pass for that task. A model never clears a
	// hard gate.
	ModelAuthorityMayApproveLowRisk
)

// RequestShape is the part of an egress request a decision method may see:
// method, path pattern and query parameter names. No values that carry
// private data are included.
type RequestShape struct {
	Method      string
	PathPattern string
	QueryParams []string
}

// Key is the canonical cache key part for the shape.
func (s RequestShape) Key() string {
	q := append([]string(nil), s.QueryParams...)
	sort.Strings(q)
	return strings.ToUpper(strings.TrimSpace(s.Method)) + " " + s.PathPattern + " ?" + strings.Join(q, ",")
}

// LowRisk reports whether the shape is a plain read: a GET.
func (s RequestShape) LowRisk() bool {
	return strings.EqualFold(strings.TrimSpace(s.Method), "GET")
}

// UnlistedRequest is an egress request the task's grant does not cover.
type UnlistedRequest struct {
	TaskID      string
	Destination string
	Purpose     string
	Shape       RequestShape
	// HardGate marks a hard gate point. No verdict may clear it.
	HardGate bool
	// Refused marks a request the proxy already refused on its own rules
	// (non-GET, body, cookies, auth headers, outbound private data, inbound
	// injection, caps). A verdict never overrides a refusal.
	Refused bool
}

// VerdictSource says where a verdict came from.
type VerdictSource string

const (
	// VerdictRules is a fixed rule that allowed or denied the request.
	VerdictRules VerdictSource = "rules"
	// VerdictModel is a single judge model's answer.
	VerdictModel VerdictSource = "model"
	// VerdictCouncil is the council's answer.
	VerdictCouncil VerdictSource = "council"
)

// Verdict is what a decision method returns: allow or deny plus a short
// reason shown to the user.
type Verdict struct {
	Allow  bool
	Reason string
	Source VerdictSource
}

// UnlistedDecider is the seam to the configured Gate 12 decision method. It
// receives no cache handle and no way to change the method.
type UnlistedDecider interface {
	Decide(ctx context.Context, req UnlistedRequest) (Verdict, error)
}

// UnlistedDeciderFunc adapts a function to UnlistedDecider.
type UnlistedDeciderFunc func(ctx context.Context, req UnlistedRequest) (Verdict, error)

// Decide calls f.
func (f UnlistedDeciderFunc) Decide(ctx context.Context, req UnlistedRequest) (Verdict, error) {
	return f(ctx, req)
}

// TaskGrant is the seam to the task's G11-18 grant. A request it covers
// passes with no decision method consulted.
type TaskGrant interface {
	Covers(taskID, destination string, shape RequestShape) bool
}

// TaskGrantFunc adapts a function to TaskGrant.
type TaskGrantFunc func(taskID, destination string, shape RequestShape) bool

// Covers calls f.
func (f TaskGrantFunc) Covers(taskID, destination string, shape RequestShape) bool {
	return f(taskID, destination, shape)
}

type cacheKey struct {
	taskID      string
	destination string
	shape       string
}

// VerdictCache stores verdicts per task, keyed by task id, destination and
// request shape. Entries never cross tasks. No timer expires, refreshes or
// extends an entry: EndTask is the only way an entry leaves, and a cached
// allow never outlives its task or widens the G11-18 grant.
type VerdictCache struct {
	mu     sync.Mutex
	byTask map[string]map[cacheKey]Verdict
}

// NewVerdictCache returns an empty cache.
func NewVerdictCache() *VerdictCache {
	return &VerdictCache{byTask: map[string]map[cacheKey]Verdict{}}
}

// Get returns the stored verdict for the key, if any.
func (c *VerdictCache) Get(taskID, destination string, shape RequestShape) (Verdict, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.byTask[taskID][cacheKey{taskID: taskID, destination: destination, shape: shape.Key()}]
	return v, ok
}

// put stores a verdict. It is unexported on purpose: only the node's
// decision pipeline writes to the cache. No model, agent or tool can write
// to it or change the method.
func (c *VerdictCache) put(taskID, destination string, shape RequestShape, v Verdict) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := cacheKey{taskID: taskID, destination: destination, shape: shape.Key()}
	if c.byTask[taskID] == nil {
		c.byTask[taskID] = map[cacheKey]Verdict{}
	}
	c.byTask[taskID][k] = v
}

// EndTask drops every entry for the task.
func (c *VerdictCache) EndTask(taskID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.byTask, taskID)
}

// Len reports how many entries a task holds.
func (c *VerdictCache) Len(taskID string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.byTask[taskID])
}

// EgressDecision is the recorded verdict and reason a user sees, escaped as
// plain text.
type EgressDecision struct {
	TaskID      string
	Destination string
	Shape       RequestShape
	Verdict     Verdict
	Reason      string
	Held        bool
	FromCache   bool
}

// HeldApproval is the admin approval request recorded for a held request,
// for that task only, as G11-18 does.
type HeldApproval struct {
	TaskID      string
	Destination string
	Shape       RequestShape
	Reason      string
}

// UnlistedOutcome is what the gate decided for an unlisted request.
type UnlistedOutcome struct {
	Passed            bool
	Held              bool
	Reason            string
	FromCache         bool
	ApprovalRequested bool
}

// UnlistedGateConfig wires the gate.
type UnlistedGateConfig struct {
	Decider   UnlistedDecider
	Cache     *VerdictCache
	Authority ModelAuthority
	Grant     TaskGrant
}

// UnlistedGate decides unlisted egress: grant first, then the configured
// Gate 12 method, then the per-task verdict cache. Deny or no verdict is
// Held.
type UnlistedGate struct {
	decider   UnlistedDecider
	cache     *VerdictCache
	authority ModelAuthority
	grant     TaskGrant

	mu        sync.Mutex
	decisions []EgressDecision
	approvals []HeldApproval
}

// NewUnlistedGate builds a gate.
func NewUnlistedGate(cfg UnlistedGateConfig) *UnlistedGate {
	cache := cfg.Cache
	if cache == nil {
		cache = NewVerdictCache()
	}
	return &UnlistedGate{decider: cfg.Decider, cache: cache, authority: cfg.Authority, grant: cfg.Grant}
}

// Decide resolves one unlisted request.
func (g *UnlistedGate) Decide(ctx context.Context, req UnlistedRequest) (UnlistedOutcome, error) {
	if g.grant != nil && g.grant.Covers(req.TaskID, req.Destination, req.Shape) {
		return UnlistedOutcome{Passed: true}, nil
	}
	if req.Refused {
		out := UnlistedOutcome{Held: true, Reason: "the proxy already refused this request; a verdict cannot override it"}
		g.record(req, Verdict{Reason: out.Reason}, out, false)
		return out, nil
	}
	if v, ok := g.cache.Get(req.TaskID, req.Destination, req.Shape); ok {
		return g.apply(req, v, true), nil
	}
	if g.decider == nil {
		out := UnlistedOutcome{Held: true, Reason: "no verdict: the decision method is unavailable"}
		g.record(req, Verdict{Reason: out.Reason}, out, false)
		return out, nil
	}
	v, err := g.decider.Decide(ctx, req)
	if err != nil {
		out := UnlistedOutcome{Held: true, Reason: "no verdict: the decision method did not answer"}
		g.record(req, Verdict{Reason: out.Reason}, out, false)
		return out, nil
	}
	if v.Source == "" {
		out := UnlistedOutcome{Held: true, Reason: "no verdict: the decision method answer was unreadable"}
		g.record(req, Verdict{Reason: out.Reason}, out, false)
		return out, nil
	}
	g.cache.put(req.TaskID, req.Destination, req.Shape, v)
	return g.apply(req, v, false), nil
}

func (g *UnlistedGate) apply(req UnlistedRequest, v Verdict, fromCache bool) UnlistedOutcome {
	if !v.Allow {
		out := UnlistedOutcome{Held: true, Reason: plainText(v.Reason), ApprovalRequested: true, FromCache: fromCache}
		g.record(req, v, out, fromCache)
		return out
	}
	switch v.Source {
	case VerdictRules:
		out := UnlistedOutcome{Passed: true, Reason: plainText(v.Reason), FromCache: fromCache}
		g.record(req, v, out, fromCache)
		return out
	case VerdictModel, VerdictCouncil:
		if req.HardGate {
			out := UnlistedOutcome{Held: true, Reason: "a model never clears a hard gate", FromCache: fromCache}
			g.record(req, v, out, fromCache)
			return out
		}
		if g.authority == ModelAuthorityMayApproveLowRisk && req.Shape.LowRisk() {
			out := UnlistedOutcome{Passed: true, Reason: plainText(v.Reason), FromCache: fromCache}
			g.record(req, v, out, fromCache)
			return out
		}
		out := UnlistedOutcome{Held: true, Reason: plainText(v.Reason), ApprovalRequested: true, FromCache: fromCache}
		g.record(req, v, out, fromCache)
		return out
	default:
		out := UnlistedOutcome{Held: true, Reason: "no verdict: the decision method answer was unreadable", FromCache: fromCache}
		g.record(req, Verdict{Reason: out.Reason}, out, fromCache)
		return out
	}
}

func (g *UnlistedGate) record(req UnlistedRequest, v Verdict, out UnlistedOutcome, fromCache bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.decisions = append(g.decisions, EgressDecision{
		TaskID:      req.TaskID,
		Destination: req.Destination,
		Shape:       req.Shape,
		Verdict:     v,
		Reason:      out.Reason,
		Held:        out.Held,
		FromCache:   fromCache,
	})
	if out.ApprovalRequested {
		g.approvals = append(g.approvals, HeldApproval{
			TaskID:      req.TaskID,
			Destination: req.Destination,
			Shape:       req.Shape,
			Reason:      out.Reason,
		})
	}
}

// Decisions returns the recorded verdicts and reasons, in order.
func (g *UnlistedGate) Decisions() []EgressDecision {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]EgressDecision(nil), g.decisions...)
}

// Approvals returns the recorded admin approval requests, in order.
func (g *UnlistedGate) Approvals() []HeldApproval {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]HeldApproval(nil), g.approvals...)
}

// EndTask drops the task's cached verdicts.
func (g *UnlistedGate) EndTask(taskID string) { g.cache.EndTask(taskID) }

// plainText escapes a reason as plain text for the user: control characters
// and bidi controls are dropped and the text is truncated.
func plainText(s string) string {
	const maxRunes = 240
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= maxRunes {
			break
		}
		if unicode.IsControl(r) || isBidiControl(r) {
			continue
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

func isBidiControl(r rune) bool {
	switch {
	case r >= 0x200E && r <= 0x200F,
		r >= 0x202A && r <= 0x202E,
		r == 0x2066, r == 0x2067, r == 0x2068, r == 0x2069:
		return true
	}
	return false
}
