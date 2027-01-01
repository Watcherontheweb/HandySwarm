// G5-18: the agent tool check route. POST /v1/tool/agent/check is the one place
// an agent member's proposed call is answered before anything runs. The caller
// proves possession of its own agent key: the request carries {agent, nonce,
// sig} and sig is an Ed25519 signature by fold.ActiveAgentKey(st, agent) over
// the skein-pop-v1 preimage of the nonce, the method and the path. The node's
// key, a host's key and any person's session are never accepted as an agent's
// identity, nonces are single use per agent, and a call naming a room is
// refused "agent_not_in_room" unless fold.AgentInChannel is true.
//
// After authentication the route builds the effective ToolSet keyed by the agent
// id and passes it to G5-04 Decide. Nothing here executes a tool, starts a
// process or opens a file (plan 10: Gate 5 dispatch is a later slice).
//
// No timers, sleeps or wall-clock reads live in this file (CONTRACT R5). No
// error string, log line or answer carries an argument, a path, an agent name
// or any secret (CONTRACT 6, 11). Default deny: an empty tool set refuses every
// call and only a signed action lifts a restriction.
package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/toolpolicy"
)

// agentToolPrefix is the family this slice mounts, and agentToolPath is its one
// route. serve.go adds exactly one line: registerAgentTool(p).
const (
	agentToolPrefix = "/v1/tool/agent"
	agentToolPath   = "/v1/tool/agent/check"
)

// agentCheckMaxBody caps the request body. An agent check carries an argv, not
// a payload.
const agentCheckMaxBody = 1 << 16

// Refusals of the route itself, before any decision. They carry no argument text.
var (
	ErrAgentCheckBody   = errors.New("skein-node: the agent tool check body is not valid")
	ErrAgentCheckMethod = errors.New("skein-node: the agent tool check is not a POST")
)

// Fixed refusal codes the route answers with. They are wire codes, never
// sentences, and never carry an argument, a path or an agent name (CONTRACT 6).
const (
	agentCodeNotInRoom = "agent_not_in_room"
	agentCodeNonceUsed = "agent_nonce_used"
	agentCodeAuth      = "agent_auth_refused"
	agentCodeBody      = "agent_check_body"
	agentCodeMethod    = "agent_check_method"
	agentCodeRefused   = "agent_check_refused"
)

// agentCheckRequest is one proposed call as it arrived. Agent, Nonce and Sig are
// the agent proof: the signature is over the preimage of the nonce, the method
// and the path, so a proof lifted from another route does not work here.
// Channel names the room the call is for, empty when the call names no room.
// Tool, Argv and Root are the call. There is no freshness field and no trust
// field: the node computes both itself.
type agentCheckRequest struct {
	Agent   string   `json:"agent"`
	Nonce   string   `json:"nonce"`
	Sig     string   `json:"sig"`
	Channel string   `json:"channel"`
	Tool    string   `json:"tool"`
	Argv    []string `json:"argv"`
	Root    string   `json:"root"`
}

// agentCheckAnswer is the whole answer: the verdict, the classifier's class and
// the fixed reason codes. Nothing else leaves the node, and nothing runs.
type agentCheckAnswer struct {
	Verdict string   `json:"verdict"`
	Class   string   `json:"class"`
	Reasons []string `json:"reasons"`
	// ProposalID names the stored card a person approves through the
	// tool-grant routes. Empty unless the verdict is a card (G5-25).
	ProposalID string `json:"proposal_id,omitempty"`
}

// agentCheckConfig is everything the route runs on. Every field is a stand-in a
// test can replace; registerAgentTool fills them from the node.
type agentCheckConfig struct {
	State  func() *fold.State
	Auth   *api.AgentAuth
	Sets   func(agent, room string) toolpolicy.ToolSet
	Decide func(toolpolicy.Request, toolpolicy.ToolSet, []toolpolicy.Grant) toolpolicy.Outcome
	// G5-25: the live grants Decide matches, and where a card is kept. Nil
	// Grants is no grant; nil Store keeps nothing and answers no proposal id.
	Grants func() []toolpolicy.Grant
	// ContextFor builds the workspace context from the call's root (G5-26).
	ContextFor func(root string) toolpolicy.Context
	Store      func(agent, room string, req toolpolicy.Request, out toolpolicy.Outcome, canon []string) string
}

// agentCheckAPI answers one agent-proposed call. It holds no state and starts
// nothing.
type agentCheckAPI struct{ cfg agentCheckConfig }

// NewAgentCheckHandler builds the route's handler.
func NewAgentCheckHandler(cfg agentCheckConfig) http.Handler {
	return &agentCheckAPI{cfg: cfg}
}

func (a *agentCheckAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAgentCheckError(w, http.StatusMethodNotAllowed, ErrAgentCheckMethod)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, agentCheckMaxBody))
	if err != nil {
		writeAgentCheckError(w, http.StatusBadRequest, ErrAgentCheckBody)
		return
	}
	var in agentCheckRequest
	if err := json.Unmarshal(body, &in); err != nil {
		writeAgentCheckError(w, http.StatusBadRequest, ErrAgentCheckBody)
		return
	}
	if a.cfg.Auth == nil {
		writeAgentCheckError(w, http.StatusUnauthorized, api.ErrAgentAuth)
		return
	}
	// The proof is bound to the method and the path it was taken for, so a
	// proof for another route is refused here too. The nonce is spent by the
	// first attempt whether or not the signature checks.
	if err := a.cfg.Auth.VerifyAgent(in.Agent, in.Nonce, r.Method, r.URL.Path, in.Sig); err != nil {
		writeAgentCheckError(w, http.StatusUnauthorized, err)
		return
	}
	var st *fold.State
	if a.cfg.State != nil {
		st = a.cfg.State()
	}
	if !api.AgentRoomAllowed(st, in.Channel, in.Agent) {
		writeAgentCheckError(w, http.StatusForbidden, api.ErrAgentNotInRoom)
		return
	}
	sets := a.cfg.Sets
	if sets == nil {
		sets = func(agent, room string) toolpolicy.ToolSet { return api.AgentToolSet(st, agent, room) }
	}
	decide := a.cfg.Decide
	if decide == nil {
		decide = toolpolicy.Decide
	}
	// Fresh is true because the agent's own key was just verified against the
	// fold and its nonce spent: the fold's active key is the freshness fact, and
	// only a signed revocation takes it away (CONTRACT R1).
	var grants []toolpolicy.Grant
	if a.cfg.Grants != nil {
		grants = a.cfg.Grants()
	}
	req := toolpolicy.Request{
		Raw:   in.Argv,
		Tool:  in.Tool,
		Agent: in.Agent,
		Root:  in.Root,
		Fresh: true,
	}
	if a.cfg.ContextFor != nil {
		req.Context = a.cfg.ContextFor(in.Root)
	}
	set := sets(in.Agent, in.Channel)
	out := decide(req, set, grants)
	proposalID := ""
	if out.Verdict == toolpolicy.VerdictCard && a.cfg.Store != nil {
		var canon []string
		if e, ok := set.ByAgent[in.Agent][in.Tool]; ok {
			if _, c, err := toolpolicy.CanonicalizeArgv(e.Schema, in.Argv, in.Root); err == nil {
				canon = c
			}
		}
		proposalID = a.cfg.Store(in.Agent, in.Channel, req, out, canon)
	}
	writeAgentCheckAnswer(w, out, proposalID)
}

// writeAgentCheckAnswer writes the decision. The verdict is the answer, so a
// refuse or a card is still a 200 with its reasons: the caller reads the verdict
// and never a status code that could be read as an approval.
func writeAgentCheckAnswer(w http.ResponseWriter, out toolpolicy.Outcome, proposalID ...string) {
	pid := ""
	if len(proposalID) > 0 {
		pid = proposalID[0]
	}
	reasons := out.Reasons
	if reasons == nil {
		reasons = []string{}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(agentCheckAnswer{Verdict: out.Verdict, Class: out.Class, Reasons: reasons, ProposalID: pid})
}

// agentCheckCode maps a refusal to its fixed wire code. The error text itself is
// never written out: only these codes leave the node.
func agentCheckCode(err error) string {
	switch {
	case err == nil:
		return agentCodeRefused
	case errors.Is(err, api.ErrAgentNotInRoom):
		return agentCodeNotInRoom
	case errors.Is(err, api.ErrAgentNonceUsed):
		return agentCodeNonceUsed
	case errors.Is(err, api.ErrAgentAuth):
		return agentCodeAuth
	case errors.Is(err, ErrAgentCheckBody):
		return agentCodeBody
	case errors.Is(err, ErrAgentCheckMethod):
		return agentCodeMethod
	default:
		return agentCodeRefused
	}
}

// writeAgentCheckError writes a refusal of the route itself. The body carries a
// fixed code and never the request body, an argument or an agent name.
func writeAgentCheckError(w http.ResponseWriter, code int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": agentCheckCode(err)})
}

// registerAgentTool mounts POST /v1/tool/agent/check on the node socket. It is
// the one call serve.go adds, next to registerTool. Gate 5 dispatch has not
// landed the room tool table yet, so the set builder returns an empty set keyed
// by the agent id and every call refuses: default deny. The next slice that
// lands the room table replaces the set builder and nothing else changes.
func registerAgentTool(p *nodeProc) error {
	if p == nil || p.api == nil {
		return errors.New("skein-node: no node API to mount the agent tool check on")
	}
	if p.committer == nil {
		return errors.New("skein-node: no fold state to authenticate agents against")
	}
	cfg := agentCheckConfig{
		State: p.committer.State,
		Auth:  api.NewAgentAuth(p.committer.State),
		Sets: func(agent, room string) toolpolicy.ToolSet {
			return api.AgentToolSet(p.committer.State(), agent, room)
		},
	}
	// G5-25: live grants lift a medium call; a card is kept for the person to
	// answer through the tool-grant routes.
	src := nodeGrantSource{state: p.committer.State, clock: defaultToolGrantClock(), use: nodeGrantUse}
	cfg.Grants = src.Grants
	cfg.Decide = src.Decide
	cfg.Store = storeAgentToolProposal
	cfg.ContextFor = workspaceContext(p.committer.State)
	return api.Mount(p.api, agentToolPrefix, NewAgentCheckHandler(cfg))
}

// storeAgentToolProposal keeps an agent member's card in the node's open
// proposals under the agent's own session key, with the room it was made in.
func storeAgentToolProposal(agent, room string, req toolpolicy.Request, out toolpolicy.Outcome, canon []string) string {
	return nodeProposals.AddIn("agent:"+agent, "", room, req, out, "", nil, canon)
}
