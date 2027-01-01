// G5-20: the node's tool check route. POST /v1/tool/check is the one place an
// agent's proposed call is answered before anything runs: the route canonicalises
// and classifies the call through toolpolicy.Decide and answers
// {verdict, class, reasons}. Nothing here executes a tool, starts a process or
// opens a file (plan 10: Gate 5 dispatch is a later slice).
//
// G5-23: when the answer is a card, the route also builds the approval card
// record and keeps it in the node's open-proposal table, and the answer carries
// that record's proposal id so the page can read it back over
// /v1/tool/proposals. Nothing is approved here and nothing expires by itself.
//
// The caller proves possession of its session key over the method and the target
// in the body, exactly as the turn and pending routes do, and the node computes
// freshness itself from its own session table: a caller can never claim a fresh
// session in the body. Default deny (CONTRACT R1, R3): a session the node does
// not know, a tool no agent holds and a medium call with no live grant all
// refuse or card, and only a signed action lifts a restriction.
//
// No timers, sleeps or wall-clock reads live in this file (CONTRACT R5). No
// error string, log line or answer carries an argument, a path, an agent name or
// any secret (CONTRACT 6, 11).
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/toolpolicy"
)

// toolCheckPrefix is the family this slice mounts, and toolCheckPath is its one
// route. serve.go adds exactly one line: registerTool(p).
const (
	toolCheckPrefix = "/v1/tool/check"
	toolCheckPath   = "/v1/tool/check"
)

// toolCheckMaxBody caps the request body. A tool check carries an argv, not a
// payload.
const toolCheckMaxBody = 1 << 16

// Refusals of the route itself, before any decision. They carry no argument text.
var (
	ErrToolCheckBody   = errors.New("skein-node: the tool check body is not valid")
	ErrToolCheckPoP    = errors.New("skein-node: the session proof of possession was refused")
	ErrToolCheckNoPoP  = errors.New("skein-node: the tool check carries no session proof of possession")
	ErrToolCheckMethod = errors.New("skein-node: the tool check is not a POST")
)

// toolCheckRequest is one proposed call as it arrived. Session, Nonce, Method,
// Target and Sig are the session proof of possession: the signature is over the
// preimage of the nonce, the method and the target, so a proof lifted from
// another route does not work here. Tool, Argv, Agent and Root are the call.
// There is no freshness field and no trust field: the node computes both itself.
type toolCheckRequest struct {
	Session string   `json:"session"`
	Nonce   string   `json:"nonce"`
	Method  string   `json:"method"`
	Target  string   `json:"target"`
	Sig     string   `json:"sig"`
	Tool    string   `json:"tool"`
	Argv    []string `json:"argv"`
	Agent   string   `json:"agent"`
	Root    string   `json:"root"`
}

// toolCheckAnswer is the whole answer: the verdict, the classifier's class and
// the fixed reason codes. ProposalID is set only when the verdict is a card, and
// it names the record the node keeps for the approval card page. Nothing else
// leaves the node, and nothing runs.
type toolCheckAnswer struct {
	Verdict    string   `json:"verdict"`
	Class      string   `json:"class"`
	Reasons    []string `json:"reasons"`
	ProposalID string   `json:"proposal_id,omitempty"`
}

// toolPoP is the slice of the node's session registry the route needs: the
// proof of possession check over the session id, the nonce, the method and the
// target. *session.SignIns satisfies it.
type toolPoP interface {
	VerifyPoP(sessionID, nonce, method, target string, sig []byte) error
}

// toolFresh is the node's freshness fact for one session. It is a function, not
// a field of the request, because only the node may take a session's power away
// (CONTRACT R1).
type toolFresh func(sessionID string) bool

// toolCtx is the node's workspace policy context for one call. It is a function
// and never a field of the request, because a caller may not claim a trusted or
// clean workspace. With no context installed the zero Context is used, which the
// classifier rates high: default deny until the workspace state lands with
// dispatch.
type toolCtx func() toolpolicy.Context

// toolStore keeps the card record of one call and returns its proposal id, or
// the empty string when nothing was kept. It is a function so the route holds no
// table of its own; the production store is the node's open-proposal table.
type toolStore func(sessionID string, out toolpolicy.Outcome, req toolpolicy.Request) string

// toolCheckConfig is everything the route runs on. Every field is a stand-in a
// test can replace; registerTool fills them from the node.
type toolCheckConfig struct {
	PoP     toolPoP
	Fresh   toolFresh
	Context toolCtx
	// ContextFor, when set, builds the context from the call's root (G5-26)
	// and is used instead of Context.
	ContextFor func(root string) toolpolicy.Context
	Sets       func() toolpolicy.ToolSet
	Grants     func() []toolpolicy.Grant
	Decide     func(toolpolicy.Request, toolpolicy.ToolSet, []toolpolicy.Grant) toolpolicy.Outcome
	Store      toolStore
}

// toolCheckAPI answers one proposed call. It holds no state and starts nothing.
type toolCheckAPI struct{ cfg toolCheckConfig }

// NewToolCheckHandler builds the route's handler.
func NewToolCheckHandler(cfg toolCheckConfig) http.Handler { return &toolCheckAPI{cfg: cfg} }

func (a *toolCheckAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeToolCheckError(w, http.StatusMethodNotAllowed, ErrToolCheckMethod)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, toolCheckMaxBody))
	if err != nil {
		writeToolCheckError(w, http.StatusBadRequest, ErrToolCheckBody)
		return
	}
	var in toolCheckRequest
	if err := json.Unmarshal(body, &in); err != nil {
		writeToolCheckError(w, http.StatusBadRequest, ErrToolCheckBody)
		return
	}
	if in.Session == "" || in.Nonce == "" || in.Sig == "" {
		writeToolCheckError(w, http.StatusUnauthorized, ErrToolCheckNoPoP)
		return
	}
	// The proof is bound to the method and the target it was taken for, so a
	// proof for another route is refused here too.
	if in.Method != r.Method || in.Target != r.URL.Path {
		writeToolCheckError(w, http.StatusUnauthorized, ErrToolCheckPoP)
		return
	}
	if a.cfg.PoP == nil {
		writeToolCheckError(w, http.StatusUnauthorized, ErrToolCheckPoP)
		return
	}
	if err := a.cfg.PoP.VerifyPoP(in.Session, in.Nonce, in.Method, in.Target, popSigBytes(in.Sig)); err != nil {
		writeToolCheckError(w, http.StatusUnauthorized, ErrToolCheckPoP)
		return
	}
	decide := a.cfg.Decide
	if decide == nil {
		decide = toolpolicy.Decide
	}
	var set toolpolicy.ToolSet
	if a.cfg.Sets != nil {
		set = a.cfg.Sets()
	}
	var grants []toolpolicy.Grant
	if a.cfg.Grants != nil {
		grants = a.cfg.Grants()
	}
	var ctx toolpolicy.Context
	if a.cfg.ContextFor != nil {
		ctx = a.cfg.ContextFor(in.Root)
	} else if a.cfg.Context != nil {
		ctx = a.cfg.Context()
	}
	fresh := false
	if a.cfg.Fresh != nil {
		fresh = a.cfg.Fresh(in.Session)
	}
	req := toolpolicy.Request{
		Raw:     in.Argv,
		Tool:    in.Tool,
		Agent:   in.Agent,
		Root:    in.Root,
		Context: ctx,
		Fresh:   fresh,
	}
	out := decide(req, set, grants)
	// G5-23: only a card is a question for the human, so only a card is kept.
	proposalID := ""
	if out.Verdict == toolpolicy.VerdictCard && a.cfg.Store != nil {
		proposalID = a.cfg.Store(in.Session, out, req)
	}
	writeToolCheckAnswer(w, out, proposalID)
}

// writeToolCheckAnswer writes the decision. The verdict is the answer, so a
// refuse or a card is still a 200 with its reasons: the caller reads the verdict
// and never a status code that could be read as an approval.
func writeToolCheckAnswer(w http.ResponseWriter, out toolpolicy.Outcome, proposalID string) {
	reasons := out.Reasons
	if reasons == nil {
		reasons = []string{}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(toolCheckAnswer{
		Verdict:    out.Verdict,
		Class:      out.Class,
		Reasons:    reasons,
		ProposalID: proposalID,
	})
}

// writeToolCheckError writes a refusal of the route itself. The message is a
// fixed code and never carries the body, an argument or a session id.
func writeToolCheckError(w http.ResponseWriter, code int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}

// nodeToolCheck is the production config: the node's session registry for the
// proof of possession, the node's idle locks for freshness, and the room tool
// table and the signed grants. Gate 5 dispatch has not landed the room table, the
// grant store or the workspace state yet, so the tool table is empty, no grant is
// held and no context is installed: an empty tool set refuses every call and a
// zero context rates every call high, which is the default deny. The next slice
// that lands those replaces sets, grants and context and nothing else changes.
type nodeToolCheck struct {
	pop    toolPoP
	fresh  toolFresh
	ctx    toolCtx
	sets   func() toolpolicy.ToolSet
	grants func() []toolpolicy.Grant
	store  toolStore
}

// Config builds the production config from the node.
func (n *nodeToolCheck) Config() toolCheckConfig {
	return toolCheckConfig{
		PoP:     n.pop,
		Fresh:   n.fresh,
		Context: n.ctx,
		Sets:    n.sets,
		Grants:  n.grants,
		Store:   n.store,
	}
}

// registerTool mounts POST /v1/tool/check on the node socket, and with it the
// open-proposal routes of G5-23. It is the one call serve.go adds, next to
// registerPending.
func registerTool(p *nodeProc) error {
	if p == nil || p.api == nil {
		return errors.New("skein-node: no node API to mount the tool check on")
	}
	if p.signIns == nil {
		return errors.New("skein-node: no session registry to prove possession against")
	}
	var state func() *fold.State
	if p.committer != nil {
		state = p.committer.State
	}
	src := nodeGrantSource{state: state, clock: defaultToolGrantClock(), use: nodeGrantUse}
	svc := &nodeToolCheck{
		pop:   p.signIns,
		fresh: nodeToolFresh(p.locks),
		ctx:   nil,
		// G5-26 (D127): a person's own turn gets the built-in tools.
		sets: func() toolpolicy.ToolSet {
			return toolpolicy.ToolSet{ByAgent: map[string]map[string]toolpolicy.ToolEntry{"": toolpolicy.BuiltinTools()}}
		},
		// G5-25: the live tool grants folded from signed grant.issue entries.
		grants: src.Grants,
		// G5-23: a card answer keeps its record in the node's open-proposal
		// table, which the proposals routes and G5-07's prepare read.
		store: storeToolProposal,
	}
	cfg := svc.Config()
	cfg.Decide = src.Decide
	cfg.ContextFor = workspaceContext(state)
	if err := api.Mount(p.api, toolCheckPrefix, NewToolCheckHandler(cfg)); err != nil {
		return err
	}
	return registerToolProposals(p)
}

// nodeToolFresh is the node's freshness fact: a session is fresh only while the
// node's own idle locks still admit it. The locks hold the node's injected
// clock, so nothing here reads the wall clock (CONTRACT R5).
func nodeToolFresh(locks *session.Locks) toolFresh {
	return func(sessionID string) bool {
		if locks == nil {
			return false
		}
		// Check answers whether the session is locked (G5-19 found this read
		// the other way round): fresh means known, not ended and not locked.
		locked, err := locks.Check(sessionID)
		return err == nil && !locked
	}
}

// workspaceContext is the node's workspace policy context (G5-26, D127): a
// root is trusted only by a signed workspace_root.set, and trusted counts as
// clean until the runner's own dirty check lands. Nothing here taints.
func workspaceContext(state func() *fold.State) func(root string) toolpolicy.Context {
	return func(root string) toolpolicy.Context {
		var st *fold.State
		if state != nil {
			st = state()
		}
		t := fold.WorkspaceRootTrusted(st, root)
		return toolpolicy.Context{WorkspaceTrusted: t, WorkspaceClean: t}
	}
}

// popSigBytes is the proof signature as bytes. The browser and the GUI relay
// send it base64url-encoded, as every other node route reads it (G5-19 found
// the tool routes comparing the encoded text itself, which refused every real
// session). Any other encoding is passed through and fails verification.
func popSigBytes(s string) []byte {
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.StdEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == ed25519.SignatureSize {
			return b
		}
	}
	return []byte(s)
}
