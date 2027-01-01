package toolpolicy

import (
	"errors"
	"sync"
)

// G5-04: the one decision point every tool call passes before anything runs.
// Decide is pure: it reads no clock, opens no file, starts no process and holds
// no state, so the same Request, ToolSet and grants always give the same
// Outcome (CONTRACT R5). Reasons are fixed codes only: no argument text, path,
// agent name or secret ever reaches an Outcome (CONTRACT 6, 11). Nothing here
// approves anything: a card is a question for the human, and only a signed
// action lifts a restriction.
//
// The order of the rules is the order of the checks:
//
//  1. the session or lease must be fresh, a fact the caller already computed;
//  2. the tool must be in the effective ToolSet for this agent in this room;
//  3. the raw argv is canonicalised by G5-02, and any canonicalisation refusal
//     is a refuse;
//  4. the call is classified by G5-01, and a refuse there is a refuse;
//  5. low is allowed;
//  6. medium is allowed only against a live grant that matches tool, canonical
//     argv, agent and root, and is otherwise a card;
//  7. high is always a card.
//
// Default deny everywhere: an empty ToolSet, an empty grant list, an unknown
// agent and a missing freshness fact all refuse or card.

// Verdicts of Decide.
const (
	VerdictAllow  = "allow"
	VerdictRefuse = "refuse"
	VerdictCard   = "card"
)

// Fixed reason codes Decide adds itself. The classifier's codes live in risk.go
// and are passed through unchanged.
const (
	ReasonStaleSession   = "stale_session"
	ReasonLiveGrant      = "live_grant"
	ReasonRootBusy       = "root_busy"
	ReasonCanonicalize   = "canonicalization_refused"
	ReasonShellTool      = "shell_tool_refused"
	ReasonEmptyArgv      = "empty_argv"
	ReasonNotArgv        = "not_an_argv"
	ReasonUnknownFlag    = "unknown_flag"
	ReasonDuplicateFlag  = "duplicate_flag"
	ReasonMissingFlagVal = "missing_flag_value"
	ReasonBadFlagValue   = "bad_flag_value"
	ReasonEmptyPath      = "empty_path"
	ReasonPathEscape     = "path_escape"
	ReasonPathURL        = "path_url"
	ReasonPipeline       = "pipeline_refused"
	ReasonNULByte        = "nul_byte"
	ReasonTooLongArg     = "argument_too_long"
	ReasonTooManyArgs    = "too_many_arguments"
)

// Request is one tool call as it arrived, before any decision. Raw is the argv
// array exactly as the agent sent it. Agent is the member id of the calling
// agent member, empty for a call made on a person's own turn; no agent is
// special, so the agent only ever narrows what may run. Root is the workspace
// root every path is kept under. Context is the taint context G5-03 built for
// this turn. Fresh is the session or lease freshness fact the caller already
// computed: Decide never reads a clock and never asks.
type Request struct {
	Raw     []string
	Tool    string
	Agent   string
	Root    string
	Context Context
	Fresh   bool
}

// ToolEntry is one tool of one agent's set: whether it may be called at all and
// what it declares about its own argv.
type ToolEntry struct {
	Spec   ToolSpec
	Schema ToolSchema
}

// ToolSet is the effective tool set of one room: which tools each agent member
// may call there, and which tools a person's own turn may call under the empty
// agent id. The caller builds it for the room it is serving; Decide reads no
// room of its own. A tool that is absent, or present with Allowed false, is
// refused: default deny.
type ToolSet struct {
	Room    string
	ByAgent map[string]map[string]ToolEntry
}

// Effective returns the tool specs of one agent member in this room.
func (ts ToolSet) Effective(agent string) map[string]ToolSpec {
	out := map[string]ToolSpec{}
	for name, e := range ts.ByAgent[agent] {
		out[name] = e.Spec
	}
	return out
}

// entry returns one tool of one agent's set.
func (ts ToolSet) entry(agent, tool string) (ToolEntry, bool) {
	e, ok := ts.ByAgent[agent][tool]
	return e, ok
}

// Grant is one signed approval that lifts a restriction for exactly one call
// shape. It matches on tool, canonical argv, agent and root together: a grant
// for one agent never covers another agent's call, and a grant for one argv
// never covers a different argv. Live is the caller's own revocation and
// expiry fact, computed the same way Fresh is: Decide reads no clock, and a
// grant that is not live does not match.
type Grant struct {
	Tool  string
	Argv  []string
	Agent string
	Root  string
	Live  bool
}

// Outcome is the decision. Verdict is "allow", "refuse" or "card". Class is the
// classifier's class, or "refuse" when the call never reached the classifier.
// Reasons are fixed codes only.
type Outcome struct {
	Verdict string
	Class   string
	Reasons []string
}

// canonicalReason maps a canonicalisation refusal to a fixed code. The error
// text itself is never used: it can carry argument text (CONTRACT 6).
func canonicalReason(err error) string {
	switch {
	case errors.Is(err, ErrShellTool):
		return ReasonShellTool
	case errors.Is(err, ErrEmptyArgv):
		return ReasonEmptyArgv
	case errors.Is(err, ErrNotArgv):
		return ReasonNotArgv
	case errors.Is(err, ErrUnknownFlag):
		return ReasonUnknownFlag
	case errors.Is(err, ErrDuplicateFlag):
		return ReasonDuplicateFlag
	case errors.Is(err, ErrMissingFlagValue):
		return ReasonMissingFlagVal
	case errors.Is(err, ErrBadFlagValue):
		return ReasonBadFlagValue
	case errors.Is(err, ErrEmptyPath):
		return ReasonEmptyPath
	case errors.Is(err, ErrPathEscape):
		return ReasonPathEscape
	case errors.Is(err, ErrPathURL):
		return ReasonPathURL
	case errors.Is(err, ErrPipeline):
		return ReasonPipeline
	case errors.Is(err, ErrNUL):
		return ReasonNULByte
	case errors.Is(err, ErrTooLongArg):
		return ReasonTooLongArg
	case errors.Is(err, ErrTooManyArgs):
		return ReasonTooManyArgs
	default:
		return ReasonCanonicalize
	}
}

// grantMatches reports whether one grant covers this exact call. Every field
// must match: tool, canonical argv, agent and root. An agent id never widens a
// grant, so a grant held by agent-1 does not cover a call by agent-2 and a
// grant held by agent-1 does not cover a person's own turn.
func grantMatches(g Grant, tool string, argv []string, agent, root string) bool {
	if !g.Live {
		return false
	}
	if g.Tool != tool || g.Agent != agent || g.Root != root {
		return false
	}
	return sameArgv(g.Argv, argv)
}

// Decide is the one decision point. It is pure and holds no state.
func Decide(in Request, ts ToolSet, grants []Grant) Outcome {
	if !in.Fresh {
		return Outcome{Verdict: VerdictRefuse, Class: VerdictRefuse, Reasons: []string{ReasonStaleSession}}
	}
	schema, ok := ts.entry(in.Agent, in.Tool)
	if !ok {
		return Outcome{Verdict: VerdictRefuse, Class: VerdictRefuse, Reasons: []string{ReasonToolNotInEffectiveSet}}
	}
	call, argv, err := CanonicalizeArgv(schema.Schema, in.Raw, in.Root)
	if err != nil {
		return Outcome{Verdict: VerdictRefuse, Class: VerdictRefuse, Reasons: []string{canonicalReason(err)}}
	}
	call.Agent = in.Agent
	ctx := in.Context
	ctx.Root = in.Root
	ctx.Tools = ts.Effective(in.Agent)
	dec := Classify(call, ctx)
	if dec.Class == "refuse" {
		return Outcome{Verdict: VerdictRefuse, Class: VerdictRefuse, Reasons: append([]string(nil), dec.Reasons...)}
	}
	switch dec.Class {
	case "low":
		return Outcome{Verdict: VerdictAllow, Class: dec.Class, Reasons: append([]string(nil), dec.Reasons...)}
	case "medium":
		for _, g := range grants {
			if grantMatches(g, call.Tool, argv, in.Agent, in.Root) {
				return Outcome{
					Verdict: VerdictAllow,
					Class:   dec.Class,
					Reasons: append(append([]string(nil), dec.Reasons...), ReasonLiveGrant),
				}
			}
		}
		return Outcome{Verdict: VerdictCard, Class: dec.Class, Reasons: append([]string(nil), dec.Reasons...)}
	default:
		// High is always a card. The classifier's own refusals were handled
		// above, so nothing here can be approved by a timer, an agent or the
		// server.
		return Outcome{Verdict: VerdictCard, Class: dec.Class, Reasons: append([]string(nil), dec.Reasons...)}
	}
}

func sameArgv(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ErrRootBusy refuses a second task on a root that is already busy.
var ErrRootBusy = errors.New("toolpolicy: the workspace root is busy")

// RootLock keeps one task at a time per workspace root. It is an in-memory map
// with no timer and no clock: a root stays busy until its holder releases it,
// and a node restart simply starts with nothing held (CONTRACT R5).
type RootLock struct {
	mu   sync.Mutex
	held map[string]bool
}

// NewRootLock builds an empty lock.
func NewRootLock() *RootLock { return &RootLock{held: map[string]bool{}} }

// Acquire takes the root. A second Acquire for the same root refuses with
// ErrRootBusy until the holder releases it.
func (l *RootLock) Acquire(root string) error {
	if l == nil {
		return ErrRootBusy
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.held == nil {
		l.held = map[string]bool{}
	}
	if l.held[root] {
		return ErrRootBusy
	}
	l.held[root] = true
	return nil
}

// Release gives the root back. Releasing a root that is not held is not an
// error: it only ever moves toward free.
func (l *RootLock) Release(root string) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.held, root)
	return nil
}

// Held reports whether a root is currently held.
func (l *RootLock) Held(root string) bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.held[root]
}
