// G5-23: the node's open tool-proposal table and the two routes the approval
// card page reads.
//
// G5-20 answers a card and nothing kept the proposal, so the page had nothing to
// read. This file keeps it: when /v1/tool/check answers "card", the caller stores
// a toolpolicy.NewProposal record in an in-memory per-node table keyed by the
// proposal id, and the card answer carries that id. POST /v1/tool/proposals lists
// the open proposals the caller may approve in the shape the landed page expects,
// and POST /v1/tool/proposals/deny drops one.
//
// Single use, no timer (CONTRACT R5): a record leaves the table when it is
// decided, when it is denied, when its task ends or when its session ends, and
// the table is capped by count per session. Nothing here expires a record by
// itself, reads a clock, starts a goroutine or opens a file. Nothing here
// approves anything either: a record is a question put to the human, only a
// signed action lifts a restriction, and "deny" needs no passkey at all.
//
// Default deny (CONTRACT R1, R3): a request with no session proof of possession
// is refused, a proof taken for another route or under another method is
// refused, a caller that is not the solo owner sees only the proposals of its
// own session, an unknown or empty proposal id is a 404, and a table that is not
// installed answers 503 rather than an empty list that could be read as "nothing
// is waiting".
//
// Privacy (CONTRACT 6, 11): the list carries the argv the human is being asked
// about, the fixed reason codes and the fixed option codes, and nothing else. No
// error string, log line or answer carries an argument, a path, an agent name, a
// session id or any secret.
package main

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/toolpolicy"
)

// toolProposalsPrefix is the family this slice mounts under the tool prefix,
// toolProposalsPath is the list route and toolProposalsDenyPath is the deny
// route. toolProposalsPoPMethod is the method the proof of possession is taken
// over, so a proof lifted from another route or from another method does not
// work here.
const (
	toolProposalsPrefix    = "/v1/tool/proposals"
	toolProposalsPath      = "/v1/tool/proposals"
	toolProposalsDenyPath  = "/v1/tool/proposals/deny"
	toolProposalsPoPMethod = "proposals"
)

// toolProposalsMaxBody caps the request body. A proposals request carries a
// proof of possession and, for the deny route, one proposal id.
const toolProposalsMaxBody = 1 << 16

// defaultProposalCap is how many open proposals one session may hold. The oldest
// for that session is dropped when the cap is passed, so the table is bounded by
// count and never by a clock.
const defaultProposalCap = 16

// Refusals of the routes themselves. They carry no argument text, no id and no
// session id.
var (
	ErrToolProposalsBody     = errors.New("skein-node: the tool proposals body is not valid")
	ErrToolProposalsNoPoP    = errors.New("skein-node: the tool proposals request carries no session proof of possession")
	ErrToolProposalsPoP      = errors.New("skein-node: the session proof of possession was refused")
	ErrToolProposalsMethod   = errors.New("skein-node: the tool proposals route is not a POST")
	ErrToolProposalsNoTable  = errors.New("skein-node: the node holds no open proposal table")
	ErrToolProposalIDMissing = errors.New("skein-node: the request carries no proposal id")
	ErrToolProposalUnknown   = errors.New("skein-node: no open proposal carries that id")
)

// toolProposalRequest is one request to either route. Session, Nonce, Method,
// Target and Sig are the session proof of possession, bound to the method
// "proposals" and the target path they were taken for. ProposalID is only read
// by the deny route. There is no freshness field and no trust field: the node
// computes both itself.
type toolProposalRequest struct {
	Session    string `json:"session"`
	Nonce      string `json:"nonce"`
	Method     string `json:"method"`
	Target     string `json:"target"`
	Sig        string `json:"sig"`
	ProposalID string `json:"proposal_id"`
}

// proposalDiffItem is one difference as the page reads it. The policy record's
// Kind is dropped and its Before and After become was and now.
type proposalDiffItem struct {
	Index int    `json:"index"`
	Was   string `json:"was"`
	Now   string `json:"now"`
}

// proposalView is one proposal in the shape the approval card page expects.
// Marks is the list of argument indexes shown red, not the policy record's marks,
// and Kind never appears.
type proposalView struct {
	ProposalID string             `json:"proposal_id"`
	Agent      string             `json:"agent"`
	Tool       string             `json:"tool"`
	Argv       []string           `json:"argv"`
	Class      string             `json:"class"`
	Reasons    []string           `json:"reasons"`
	Diff       []proposalDiffItem `json:"diff"`
	Marks      []int              `json:"marks"`
	Options    []string           `json:"options"`

	// Chat bot tool proposals (S7). Empty for command proposals.
	Chat           bool   `json:"chat,omitempty"`
	ConversationID string `json:"conversation_id,omitempty"`
	RequesterID    string `json:"requester_id,omitempty"`
	BotID          string `json:"bot_id,omitempty"`
	ApproverID     string `json:"approver_id,omitempty"`
	ForMinor       bool   `json:"for_minor,omitempty"`
	OutsideText    bool   `json:"outside_influence,omitempty"`
	Preview        string `json:"action_preview,omitempty"`
	Canonical      string `json:"canonical,omitempty"`
	Digest         string `json:"digest,omitempty"`
	ExpiresAtMs    int64  `json:"expires_at_ms,omitempty"`
}

// toolProposalListAnswer is the list answer. It is always an object with a list,
// never a bare null, so the page never has to guess.
type toolProposalListAnswer struct {
	Proposals []proposalView `json:"proposals"`
	// SigningHost is the node's configured signing hostname (D130): the page
	// takes the card's signing host from here, never from its own location.
	SigningHost string `json:"signing_host,omitempty"`
}

// toolProposalDenyAnswer is the deny answer. Denying is always available and
// needs no passkey, so the answer carries no signature and no option.
type toolProposalDenyAnswer struct {
	Dropped bool `json:"dropped"`
}

// proposalEntry is one open record and the two facts that decide when it leaves
// the table: the session that asked and the task it belongs to.
type proposalEntry struct {
	proposal toolpolicy.Proposal
	session  string
	task     string
	// G5-25: what the tool-grant prepare route reads back. root is the call's
	// workspace root, room the room an agent member called from (empty for a
	// person's own turn), and canon the canonical argv a grant must match.
	root  string
	room  string
	canon []string
	chat  *chatProposal
}

// ProposalTable is the node's in-memory table of open proposals, keyed by
// proposal id. It is a map with a mutex and nothing else: no timer, no clock, no
// goroutine and no file, so a node restart simply starts with nothing open
// (CONTRACT R5).
//
// Lookup is the handle G5-07's prepare route uses to find the proposal a human
// is about to approve: prepare reads the record by id and never rebuilds it from
// a request, so an approval can never be carried across to another call shape.
type persistedProposalEntry struct {
	Proposal toolpolicy.Proposal `json:"proposal"`
	Session  string              `json:"session"`
	Task     string              `json:"task,omitempty"`
	Root     string              `json:"root,omitempty"`
	Room     string              `json:"room,omitempty"`
	Canon    []string            `json:"canon,omitempty"`
	Chat     *chatProposal       `json:"chat,omitempty"`
}

type persistedProposalTable struct {
	Order   []string                 `json:"order"`
	Entries []persistedProposalEntry `json:"entries"`
	// Outcomes records how chat proposals ended (S7). Older files have none.
	Outcomes []chatOutcome `json:"outcomes,omitempty"`
}

type ProposalTable struct {
	mu       sync.Mutex
	path     string
	cap      int
	order    []string
	byID     map[string]proposalEntry
	bySess   map[string][]string
	byTask   map[string][]string
	sessions map[string]bool

	// Chat proposal decisions (S7): recorded outcomes and the waiters that
	// are told directly when a decision is recorded.
	outcomes   []chatOutcome
	outcomeIDs map[string]int
	waiters    map[string][]chan chatOutcome
	spentChat  map[string]*chatProposal
	spending   bool
}

// NewProposalTable builds an empty table. A cap of zero or less takes the
// default.
func NewProposalTable(capPerSession int) *ProposalTable {
	if capPerSession <= 0 {
		capPerSession = defaultProposalCap
	}
	return &ProposalTable{
		cap:      capPerSession,
		byID:     map[string]proposalEntry{},
		bySess:   map[string][]string{},
		byTask:   map[string][]string{},
		sessions: map[string]bool{},
	}
}

// Add builds the card record for one call and keeps it. It returns the proposal
// id, or the empty string when the table is not installed, the session is
// unknown or the record has no id: default deny, and a caller never stores a
// record it cannot name.
//
// initiating is the human message the turn started from and last is that agent
// member's last approved call for this tool; both are empty and nil until the
// dispatch slice carries them, so every argument is shown red and no diff is
// built. That is the default-deny posture, not an oversight.
func (t *ProposalTable) Add(sessionID, task string, req toolpolicy.Request, out toolpolicy.Outcome, initiating string, last *toolpolicy.Approved) string {
	return t.AddIn(sessionID, task, "", req, out, initiating, last, nil)
}

// AddIn is Add for a call made in a room (G5-25). room is the room an agent
// member called from; canon is the canonical argv Decide matched against, which
// a grant built from this proposal must carry. A nil canon keeps the raw argv.
func (t *ProposalTable) AddIn(sessionID, task, room string, req toolpolicy.Request, out toolpolicy.Outcome, initiating string, last *toolpolicy.Approved, canon []string) string {
	if t == nil || sessionID == "" {
		return ""
	}
	p := toolpolicy.NewProposal(out, req, initiating, last)
	if p.ID == "" {
		return ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, open := t.byID[p.ID]; open {
		// Single use: an id that is already open is replaced, never kept twice.
		t.removeLocked(p.ID)
	}
	if canon == nil {
		canon = append([]string(nil), p.Argv...)
	} else {
		canon = append([]string(nil), canon...)
	}
	t.byID[p.ID] = proposalEntry{proposal: p, session: sessionID, task: task, root: req.Root, room: room, canon: canon}
	t.order = append(t.order, p.ID)
	t.bySess[sessionID] = append(t.bySess[sessionID], p.ID)
	t.sessions[sessionID] = true
	if task != "" {
		t.byTask[task] = append(t.byTask[task], p.ID)
	}
	// The cap is a count, not a clock: the oldest for this session goes first
	// until the session is back inside its cap.
	for len(t.bySess[sessionID]) > t.cap {
		oldest := t.bySess[sessionID][0]
		before := len(t.bySess[sessionID])
		t.removeLocked(oldest)
		if len(t.bySess[sessionID]) >= before {
			// Nothing was dropped: stop rather than spin.
			break
		}
	}
	t.saveLocked()
	return p.ID
}

// Lookup returns one open proposal by id. It is the handle the prepare route
// reads, and it reports false for an id that is not open: an approval is only
// ever built against a record the node still holds.
func (t *ProposalTable) Lookup(id string) (toolpolicy.Proposal, bool) {
	if t == nil || id == "" {
		return toolpolicy.Proposal{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.byID[id]
	if !ok {
		return toolpolicy.Proposal{}, false
	}
	return e.proposal, true
}

// Drop removes one proposal, as a decision or a denial does. It reports whether
// the id was open, so a second drop of the same id is a 404 and not a silent
// success.
func (t *ProposalTable) Drop(id string) bool {
	if t == nil || id == "" {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	e0, ok := t.byID[id]
	if !ok {
		return false
	}
	if e0.chat != nil && !t.spending {
		// A chat proposal dropped by the deny route is a recorded denial.
		t.recordOutcomeLocked(id, ChatOutcomeDenied, "", e0.chat.Digest, "")
	}
	if e0.chat != nil && t.spending {
		if t.spentChat == nil {
			t.spentChat = map[string]*chatProposal{}
		}
		t.spentChat[id] = e0.chat
	}
	t.removeLocked(id)
	t.saveLocked()
	return true
}

// DropVisible removes one proposal only when the caller could see it on the list.
// The solo owner sees every open proposal. Anyone else sees only the proposals
// of their own session. A proposal the caller cannot see is left open and
// reported as unknown, the same answer as an id that is not open.
func (t *ProposalTable) DropVisible(id, sessionID string, solo bool) bool {
	if t == nil || id == "" {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.byID[id]
	if !ok {
		return false
	}
	if !solo && e.session != sessionID && !(e.chat != nil && sessionID != "" && e.session == sessionID) {
		return false
	}
	if e.chat != nil {
		t.recordOutcomeLocked(id, ChatOutcomeDenied, "", e.chat.Digest, "")
	}
	t.removeLocked(id)
	t.saveLocked()
	return true
}

// DropSession removes every open proposal of one session. The session registry
// calls it when a session ends, so a proposal never outlives the session that
// asked for it.
func (t *ProposalTable) DropSession(sessionID string) int {
	if t == nil || sessionID == "" {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	ids := append([]string(nil), t.bySess[sessionID]...)
	n := 0
	for _, id := range ids {
		if _, ok := t.byID[id]; ok {
			t.removeLocked(id)
			n++
		}
	}
	delete(t.bySess, sessionID)
	delete(t.sessions, sessionID)
	return n
}

// DropTask removes every open proposal of one task. The dispatch slice calls it
// when a task ends. An empty task id drops nothing: default deny.
func (t *ProposalTable) DropTask(task string) int {
	if t == nil || task == "" {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	ids := append([]string(nil), t.byTask[task]...)
	n := 0
	for _, id := range ids {
		if _, ok := t.byID[id]; ok {
			t.removeLocked(id)
			n++
		}
	}
	delete(t.byTask, task)
	return n
}

// ForSession returns the open proposals of one session, oldest first.
func (t *ProposalTable) ForSession(sessionID string) []toolpolicy.Proposal {
	if t == nil || sessionID == "" {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []toolpolicy.Proposal
	for _, id := range t.bySess[sessionID] {
		if e, ok := t.byID[id]; ok {
			out = append(out, e.proposal)
		}
	}
	return out
}

// All returns every open proposal, oldest first. Only the solo owner's list
// route reads it.
func (t *ProposalTable) All() []toolpolicy.Proposal {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []toolpolicy.Proposal
	for _, id := range t.order {
		if e, ok := t.byID[id]; ok {
			out = append(out, e.proposal)
		}
	}
	return out
}

// Len reports how many proposals are open.
func (t *ProposalTable) Len() int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.byID)
}

// OpenFor reports how many proposals one session holds.
func (t *ProposalTable) OpenFor(sessionID string) int {
	if t == nil || sessionID == "" {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for _, id := range t.bySess[sessionID] {
		if _, ok := t.byID[id]; ok {
			n++
		}
	}
	return n
}

// removeLocked drops one id from every index. The caller holds the lock.
func (t *ProposalTable) removeLocked(id string) {
	e, ok := t.byID[id]
	if !ok {
		return
	}
	delete(t.byID, id)
	kept := t.order[:0]
	for _, other := range t.order {
		if other != id {
			kept = append(kept, other)
		}
	}
	t.order = kept
	if ids, ok := t.bySess[e.session]; ok {
		t.bySess[e.session] = withoutID(ids, id)
		if len(t.bySess[e.session]) == 0 {
			delete(t.bySess, e.session)
			delete(t.sessions, e.session)
		}
	}
	if e.task != "" {
		if ids, ok := t.byTask[e.task]; ok {
			t.byTask[e.task] = withoutID(ids, id)
			if len(t.byTask[e.task]) == 0 {
				delete(t.byTask, e.task)
			}
		}
	}
}

func withoutID(ids []string, id string) []string {
	out := ids[:0]
	for _, other := range ids {
		if other != id {
			out = append(out, other)
		}
	}
	return out
}

// nodeProposals is the node's one open-proposal table. It is a package value
// because the node process struct belongs to another slice: serve.go already
// calls registerTool, and registerTool now mounts this family next to it.
var nodeProposals = NewProposalTable(defaultProposalCap)

// NodeToolProposals returns the node's open-proposal table. G5-07's prepare
// route looks the proposal a human is approving up through it.
func NodeToolProposals() *ProposalTable { return nodeProposals }

// toolProposalConfig is everything the two routes run on. Every field is a
// stand-in a test can replace; registerToolProposals fills them from the node.
type toolProposalConfig struct {
	PoP   toolPoP
	Table *ProposalTable
	// Solo reports whether the caller's session is the solo owner's. The solo
	// owner sees every open proposal; anyone else sees only their own session's.
	// With no fact installed the caller is not solo, which is the narrower list.
	Solo func(sessionID string) bool
	// SigningHost is the configured signing hostname, answered with the list (D130).
	SigningHost string
	// Principal names the person signed in on a session (S7), so a chat
	// proposal is listed for the person it is routed to.
	Principal func(sessionID string) (string, bool)
}

// toolProposalAPI answers the two routes. It holds no state of its own: the
// table it reads is the node's.
type toolProposalAPI struct{ cfg toolProposalConfig }

// NewToolProposalHandler builds the routes' handler.
func NewToolProposalHandler(cfg toolProposalConfig) http.Handler {
	return &toolProposalAPI{cfg: cfg}
}

func (a *toolProposalAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeToolProposalError(w, http.StatusMethodNotAllowed, ErrToolProposalsMethod)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, toolProposalsMaxBody))
	if err != nil {
		writeToolProposalError(w, http.StatusBadRequest, ErrToolProposalsBody)
		return
	}
	var in toolProposalRequest
	if err := json.Unmarshal(body, &in); err != nil {
		writeToolProposalError(w, http.StatusBadRequest, ErrToolProposalsBody)
		return
	}
	// A password sign-in has no session key, so it cannot prove possession.
	// The GUI bridge authenticates that cookie session and calls this handler
	// in process, marking the request with the signed-in principal. Listing
	// and denying are allowed that way. Approving is a different route and
	// still requires the passkey proof.
	if who, ok := guiBridgePrincipal(r); ok && who != "" && in.Nonce == "" && in.Sig == "" {
		switch r.URL.Path {
		case toolProposalsPath:
			a.listForPrincipal(w, who)
		case toolProposalsDenyPath:
			a.denyForPrincipal(w, who, in.ProposalID)
		default:
			writeToolProposalError(w, http.StatusNotFound, ErrToolProposalUnknown)
		}
		return
	}
	if in.Session == "" || in.Nonce == "" || in.Sig == "" {
		writeToolProposalError(w, http.StatusUnauthorized, ErrToolProposalsNoPoP)
		return
	}
	// The proof is bound to the method "proposals" and to the target path it was
	// taken for, so a proof for another route, or taken under the HTTP verb
	// instead of the route method, is refused here too.
	if in.Method != toolProposalsPoPMethod || in.Target != r.URL.Path {
		writeToolProposalError(w, http.StatusUnauthorized, ErrToolProposalsPoP)
		return
	}
	if a.cfg.PoP == nil {
		writeToolProposalError(w, http.StatusUnauthorized, ErrToolProposalsPoP)
		return
	}
	if err := a.cfg.PoP.VerifyPoP(in.Session, in.Nonce, in.Method, in.Target, popSigBytes(in.Sig)); err != nil {
		writeToolProposalError(w, http.StatusUnauthorized, ErrToolProposalsPoP)
		return
	}
	switch r.URL.Path {
	case toolProposalsPath:
		a.list(w, in.Session)
	case toolProposalsDenyPath:
		a.deny(w, in.Session, in.ProposalID)
	default:
		writeToolProposalError(w, http.StatusNotFound, ErrToolProposalUnknown)
	}
}

// list answers the open proposals the caller may approve. The solo owner sees
// every open proposal; anyone else sees only the ones their own session asked
// for, so one agent's proposals are never shown to another.
func (a *toolProposalAPI) list(w http.ResponseWriter, sessionID string) {
	if a.cfg.Table == nil {
		writeToolProposalError(w, http.StatusServiceUnavailable, ErrToolProposalsNoTable)
		return
	}
	var open []toolpolicy.Proposal
	if a.cfg.Solo != nil && a.cfg.Solo(sessionID) {
		open = a.cfg.Table.All()
	} else {
		open = a.cfg.Table.ForSession(sessionID)
	}
	if a.cfg.Principal != nil {
		if who, ok := a.cfg.Principal(sessionID); ok && who != "" {
			seen := map[string]bool{}
			for _, p := range open {
				seen[p.ID] = true
			}
			for _, p := range a.cfg.Table.ForSession("chat:" + who) {
				if !seen[p.ID] {
					open = append(open, p)
				}
			}
		}
	}
	views := make([]proposalView, 0, len(open))
	for _, p := range open {
		v := proposalViewOf(p)
		if c := a.cfg.Table.chatMeta(p.ID); c != nil {
			v.Chat, v.ConversationID, v.RequesterID, v.BotID = true, c.ConversationID, c.RequesterID, c.BotID
			v.ApproverID, v.ForMinor, v.OutsideText = c.ApproverID, c.Minor, c.Tainted
			v.Preview, v.Canonical, v.Digest, v.ExpiresAtMs = c.Preview, c.Canonical, c.Digest, c.ExpiresAtMs
			v.Argv = chatBinding(c)
		}
		views = append(views, v)
	}
	writeToolProposalJSON(w, http.StatusOK, toolProposalListAnswer{Proposals: views, SigningHost: a.cfg.SigningHost})
}

// deny drops one open proposal. It needs no passkey: refusing is always
// available without a signature, and the node never approves anything by itself.
func (a *toolProposalAPI) deny(w http.ResponseWriter, sessionID, id string) {
	if id == "" {
		writeToolProposalError(w, http.StatusBadRequest, ErrToolProposalIDMissing)
		return
	}
	if a.cfg.Table == nil {
		writeToolProposalError(w, http.StatusServiceUnavailable, ErrToolProposalsNoTable)
		return
	}
	// Same visibility as the list: the solo owner may deny any open proposal;
	// anyone else may deny only a proposal their own session asked for.
	solo := a.cfg.Solo != nil && a.cfg.Solo(sessionID)
	denyKey := sessionID
	if a.cfg.Principal != nil {
		if who, ok := a.cfg.Principal(sessionID); ok && who != "" {
			denyKey = "chat:" + who
		}
	}
	if !a.cfg.Table.dropVisibleChat(id, sessionID, denyKey, solo) {
		writeToolProposalError(w, http.StatusNotFound, ErrToolProposalUnknown)
		return
	}
	writeToolProposalJSON(w, http.StatusOK, toolProposalDenyAnswer{Dropped: true})
}


// listForPrincipal lists proposals for a password-signed-in GUI principal.
// The solo owner sees every open proposal. Anyone else sees the chat proposals
// routed to that person.
func (a *toolProposalAPI) listForPrincipal(w http.ResponseWriter, who string) {
	if a.cfg.Table == nil {
		writeToolProposalError(w, http.StatusServiceUnavailable, ErrToolProposalsNoTable)
		return
	}
	var open []toolpolicy.Proposal
	solo := false
	if a.cfg.Solo != nil && a.cfg.Solo("") {
		solo = true
		open = a.cfg.Table.All()
	}
	seen := map[string]bool{}
	for _, p := range open {
		seen[p.ID] = true
	}
	for _, p := range a.cfg.Table.ForSession("chat:" + who) {
		if !seen[p.ID] {
			open = append(open, p)
			seen[p.ID] = true
		}
	}
	_ = solo
	views := make([]proposalView, 0, len(open))
	for _, p := range open {
		v := proposalViewOf(p)
		if c := a.cfg.Table.chatMeta(p.ID); c != nil {
			v.Chat, v.ConversationID, v.RequesterID, v.BotID = true, c.ConversationID, c.RequesterID, c.BotID
			v.ApproverID, v.ForMinor, v.OutsideText = c.ApproverID, c.Minor, c.Tainted
			v.Preview, v.Canonical, v.Digest, v.ExpiresAtMs = c.Preview, c.Canonical, c.Digest, c.ExpiresAtMs
			v.Argv = chatBinding(c)
		}
		views = append(views, v)
	}
	writeToolProposalJSON(w, http.StatusOK, toolProposalListAnswer{Proposals: views, SigningHost: a.cfg.SigningHost})
}

func (a *toolProposalAPI) denyForPrincipal(w http.ResponseWriter, who, id string) {
	if id == "" {
		writeToolProposalError(w, http.StatusBadRequest, ErrToolProposalIDMissing)
		return
	}
	if a.cfg.Table == nil {
		writeToolProposalError(w, http.StatusServiceUnavailable, ErrToolProposalsNoTable)
		return
	}
	solo := a.cfg.Solo != nil && a.cfg.Solo("")
	if !a.cfg.Table.dropVisibleChat(id, "", "chat:"+who, solo) {
		writeToolProposalError(w, http.StatusNotFound, ErrToolProposalUnknown)
		return
	}
	writeToolProposalJSON(w, http.StatusOK, toolProposalDenyAnswer{Dropped: true})
}

// proposalViewOf maps one policy record onto the page's shape: Before and After
// become was and now, the red arguments become a list of indexes and Kind is
// dropped. Every list is empty rather than null.
func proposalViewOf(p toolpolicy.Proposal) proposalView {
	argv := append([]string(nil), p.Argv...)
	if argv == nil {
		argv = []string{}
	}
	reasons := append([]string(nil), p.Reasons...)
	if reasons == nil {
		reasons = []string{}
	}
	options := append([]string(nil), p.Options...)
	if options == nil {
		options = []string{}
	}
	diff := make([]proposalDiffItem, 0, len(p.Diff))
	for _, d := range p.Diff {
		diff = append(diff, proposalDiffItem{Index: d.Index, Was: d.Before, Now: d.After})
	}
	marks := make([]int, 0, len(p.Marks))
	for _, m := range p.Marks {
		if m.Red {
			marks = append(marks, m.Index)
		}
	}
	return proposalView{
		ProposalID: p.ID,
		Agent:      p.Agent,
		Tool:       p.Tool,
		Argv:       argv,
		Class:      p.Class,
		Reasons:    reasons,
		Diff:       diff,
		Marks:      marks,
		Options:    options,
	}
}

// writeToolProposalJSON writes an answer.
func writeToolProposalJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// writeToolProposalError writes a refusal of the route itself. The message is a
// fixed code and never carries the body, an argument, an id or a session id.
func writeToolProposalError(w http.ResponseWriter, code int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}

// registerToolProposals mounts the two proposal routes on the node socket.
// registerTool calls it, so serve.go keeps the one line it already has.
func registerToolProposals(p *nodeProc) error {
	if p == nil || p.api == nil {
		return errors.New("skein-node: no node API to mount the tool proposals on")
	}
	if p.signIns == nil {
		return errors.New("skein-node: no session registry to prove possession against")
	}
	var state func() *fold.State
	if p.committer != nil {
		state = p.committer.State
	}
	cfg := toolProposalConfig{
		PoP:   p.signIns,
		Table: nodeProposals,
		// Only the solo owner sees every open proposal. With no state installed
		// the caller is not solo, which is the narrower list: default deny.
		SigningHost: func() string {
			if localOnlyActive {
				h := localOnlySigningHost(p.signingHost)
				if host, _, err := net.SplitHostPort(h); err == nil {
					return host
				}
				return h
			}
			return p.signingHost
		}(),
		Principal: func(sessionID string) (string, bool) {
			if state == nil {
				return "", false
			}
			return (&nodePending{state: state, signIns: p.signIns}).PendingPrincipal(sessionID)
		},
		Solo: func(sessionID string) bool {
			if state == nil {
				return false
			}
			st := state()
			if st == nil {
				return false
			}
			return !fold.Multi(st)
		},
	}
	return api.Mount(p.api, toolProposalsPrefix, NewToolProposalHandler(cfg))
}

// storeToolProposal is the production store the check route calls when it
// answers a card. The initiating human message and the agent's last approved
// call are not carried by the check body yet: they land with the dispatch slice,
// so until then every argument is shown red and no diff is built.
func storeToolProposal(sessionID string, out toolpolicy.Outcome, req toolpolicy.Request) string {
	// G5-30: keep the canonical argv a grant must match. A person's own turn
	// runs on the built-in tool set (D127), so its schema canonicalizes here.
	var canon []string
	if e, ok := toolpolicy.BuiltinTools()[req.Tool]; ok {
		if _, c, err := toolpolicy.CanonicalizeArgv(e.Schema, req.Raw, req.Root); err == nil {
			canon = c
		}
	}
	id := nodeProposals.AddIn(sessionID, "", "", req, out, "", nil, canon)
	// G5-27b: tell the session's open turn streams that a new card is waiting.
	if id != "" {
		notifyToolCard(sessionID)
	}
	return id
}

// Record returns what the tool-grant prepare route needs about one open
// proposal: the call shape a grant would cover and the room it came from. It
// does not remove the proposal; Drop does that once a grant is built.
func (t *ProposalTable) Record(id string) (api.ToolGrantProposalRecord, bool) {
	if t == nil || id == "" {
		return api.ToolGrantProposalRecord{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.byID[id]
	if !ok {
		return api.ToolGrantProposalRecord{}, false
	}
	return api.ToolGrantProposalRecord{
		ID:    e.proposal.ID,
		Tool:  e.proposal.Tool,
		Agent: e.proposal.Agent,
		Root:  e.root,
		Argv:  append([]string(nil), e.canon...),
		Room:  e.room,
	}, true
}

// openProposalTable builds a ProposalTable backed by an atomic 0600 JSON file.
func openProposalTable(capPerSession int, path string) *ProposalTable {
	t := NewProposalTable(capPerSession)
	t.AttachFile(path)
	return t
}

// AttachFile binds the table to path and reloads any persisted open proposals.
func (t *ProposalTable) AttachFile(path string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.path = path
	t.order = nil
	t.byID = map[string]proposalEntry{}
	t.bySess = map[string][]string{}
	t.byTask = map[string][]string{}
	t.sessions = map[string]bool{}
	if path == "" {
		return
	}
	var pf persistedProposalTable
	if !benchReadJSON(path, &pf) {
		return
	}
	t.outcomes = nil
	t.outcomeIDs = map[string]int{}
	for _, o := range pf.Outcomes {
		if o.ID != "" {
			t.outcomeIDs[o.ID] = len(t.outcomes)
			t.outcomes = append(t.outcomes, o)
		}
	}
	byID := map[string]persistedProposalEntry{}
	for _, e := range pf.Entries {
		if e.Proposal.ID != "" && e.Session != "" {
			byID[e.Proposal.ID] = e
		}
	}
	for _, id := range pf.Order {
		e, ok := byID[id]
		if !ok {
			continue
		}
		t.byID[id] = proposalEntry{
			proposal: e.Proposal,
			session:  e.Session,
			task:     e.Task,
			root:     e.Root,
			room:     e.Room,
			canon:    append([]string(nil), e.Canon...),
			chat:     e.Chat,
		}
		t.order = append(t.order, id)
		t.bySess[e.Session] = append(t.bySess[e.Session], id)
		t.sessions[e.Session] = true
		if e.Task != "" {
			t.byTask[e.Task] = append(t.byTask[e.Task], id)
		}
	}
}

// DetachFile stops persisting mutations to disk without altering in-memory entries.
func (t *ProposalTable) DetachFile() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.path = ""
	t.mu.Unlock()
}

func (t *ProposalTable) saveLocked() {
	if t.path == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(t.path), 0o700)
	entries := make([]persistedProposalEntry, 0, len(t.order))
	for _, id := range t.order {
		e, ok := t.byID[id]
		if !ok {
			continue
		}
		entries = append(entries, persistedProposalEntry{
			Proposal: e.proposal,
			Session:  e.session,
			Task:     e.task,
			Root:     e.root,
			Room:     e.room,
			Canon:    append([]string(nil), e.canon...),
			Chat:     e.chat,
		})
	}
	outcomes := append([]chatOutcome(nil), t.outcomes...)
	if len(outcomes) == 0 {
		outcomes = nil
	}
	raw, err := json.Marshal(persistedProposalTable{Order: append([]string(nil), t.order...), Entries: entries, Outcomes: outcomes})
	if err != nil {
		return
	}
	_ = benchWriteAtomic(t.path, append(raw, '\n'))
}
