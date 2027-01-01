package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/toolpolicy"
)

// Chat bot tool proposals in the node's proposal table (S7).
//
// A chat proposal is an ordinary open proposal, so the existing list, deny,
// prepare and decide routes work on it unchanged. It also carries the chat
// it belongs to, who asked and which bot asked, the exact canonical
// arguments and their digest, and a plain preview. How it ended is recorded
// as one of approved, denied, expired, changed or withdrawn, and the turn
// waiting on it is told directly through a channel, without polling.

const (
	ChatOutcomeApproved  = "approved"
	ChatOutcomeDenied    = "denied"
	ChatOutcomeExpired   = "expired"
	ChatOutcomeChanged   = "changed"
	ChatOutcomeWithdrawn = "withdrawn"
)

type chatProposal struct {
	ConversationID string `json:"conversation_id"`
	TurnID         string `json:"turn_id"`
	BotID          string `json:"bot_id"`
	RequesterID    string `json:"requester_id"`
	ApproverID     string `json:"approver_id"`
	Minor          bool   `json:"minor,omitempty"`
	Tainted        bool   `json:"tainted,omitempty"`
	Tool           string `json:"tool"`
	Canonical      string `json:"canonical"`
	Digest         string `json:"digest"`
	Preview        string `json:"preview,omitempty"`
	ExpiresAtMs    int64  `json:"expires_at_ms"`
}

type chatOutcome struct {
	ID         string `json:"id"`
	Outcome    string `json:"outcome"`
	ApproverID string `json:"approver_id,omitempty"`
	Digest     string `json:"digest,omitempty"`
	GrantKind  string `json:"grant_kind,omitempty"`
	AtMs       int64  `json:"at_ms"`
}

func chatNowMs() int64 { return time.Now().UnixMilli() }

// chatBinding is what the passkey signs for a chat proposal: the tool, the
// bot, and for a write the path, mode and a digest of the full content; for
// a command the exact argv and cwd. It is stored as the proposal's canonical
// argv, which the grant scope carries, so approving one content can never
// allow another.
func chatBinding(c *chatProposal) []string {
	out := []string{"chat", c.Tool, "bot:" + c.BotID}
	var a struct {
		Path    string   `json:"path"`
		Content string   `json:"content"`
		Mode    string   `json:"mode"`
		Argv    []string `json:"argv"`
		Cwd     string   `json:"cwd"`
	}
	_ = json.Unmarshal([]byte(c.Canonical), &a)
	switch c.Tool {
	case "write_file":
		sum := sha256.Sum256([]byte(a.Content))
		mode := a.Mode
		if mode == "" {
			mode = "overwrite"
		}
		out = append(out, "path:"+a.Path, "mode:"+mode, "content-sha256:"+hex.EncodeToString(sum[:]))
	}
	out = append(out, "args-digest:"+c.Digest)
	return out
}

// AddChat stores a chat proposal. sessionID is the approver's session key
// used for listing; the chat server uses the approver id.
func (t *ProposalTable) AddChat(id string, c chatProposal) error {
	if t == nil || id == "" || c.BotID == "" || c.Digest == "" {
		return errors.New("chat proposal is incomplete")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, done := t.outcomeIDs[id]; done {
		return errors.New("chat proposal already decided")
	}
	if _, open := t.byID[id]; open {
		return errors.New("chat proposal already open")
	}
	cp := c
	sess := "chat:" + c.ApproverID
	binding := chatBinding(&cp)
	t.byID[id] = proposalEntry{
		// The approval card only shows a proposal whose class is medium or high.
		// A chat write or command always asks, so it is medium.
		proposal: toolpolicy.Proposal{ID: id, Agent: "", Tool: c.Tool, Argv: binding, Class: "medium", Options: []string{"once"}},
		session:  sess,
		root:     "bot-workspace:" + c.BotID,
		room:     c.ConversationID,
		canon:    binding,
		chat:     &cp,
	}
	t.order = append(t.order, id)
	t.bySess[sess] = append(t.bySess[sess], id)
	t.sessions[sess] = true
	t.saveLocked()
	return nil
}

func (t *ProposalTable) recordOutcomeLocked(id, outcome, approver, digest, kind string) chatOutcome {
	if t.outcomeIDs == nil {
		t.outcomeIDs = map[string]int{}
	}
	if i, ok := t.outcomeIDs[id]; ok {
		return t.outcomes[i] // first outcome wins
	}
	o := chatOutcome{ID: id, Outcome: outcome, ApproverID: approver, Digest: digest, GrantKind: kind, AtMs: chatNowMs()}
	t.outcomeIDs[id] = len(t.outcomes)
	t.outcomes = append(t.outcomes, o)
	for _, w := range t.waiters[id] {
		w <- o
	}
	delete(t.waiters, id)
	return o
}

// ResolveChat records an outcome for an open chat proposal and removes it.
// It reports false when the id is not an open chat proposal.
func (t *ProposalTable) ResolveChat(id, outcome, approver, kind string) bool {
	if t == nil || id == "" {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.byID[id]
	if !ok || e.chat == nil {
		return false
	}
	if outcome == ChatOutcomeApproved && e.chat.ExpiresAtMs > 0 && chatNowMs() > e.chat.ExpiresAtMs {
		outcome = ChatOutcomeExpired
	}
	t.recordOutcomeLocked(id, outcome, approver, e.chat.Digest, kind)
	t.removeLocked(id)
	t.saveLocked()
	return true
}

// chatSpent notes that a chat proposal was spent by a verified approval.
func (t *ProposalTable) chatSpent(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if e, ok := t.spentChat[id]; ok {
		delete(t.spentChat, id)
		t.recordOutcomeLocked(id, ChatOutcomeApproved, "", e.Digest, "once")
		t.saveLocked()
	}
}

// WaitChat blocks until the proposal is decided, ctx ends, or it expires.
func (t *ProposalTable) WaitChat(ctx context.Context, id string) (chatOutcome, error) {
	t.mu.Lock()
	if i, ok := t.outcomeIDs[id]; ok {
		o := t.outcomes[i]
		t.mu.Unlock()
		return o, nil
	}
	e, open := t.byID[id]
	if !open || e.chat == nil {
		t.mu.Unlock()
		return chatOutcome{ID: id, Outcome: ChatOutcomeWithdrawn}, nil
	}
	if t.waiters == nil {
		t.waiters = map[string][]chan chatOutcome{}
	}
	ch := make(chan chatOutcome, 1)
	t.waiters[id] = append(t.waiters[id], ch)
	var expires time.Duration
	if e.chat.ExpiresAtMs > 0 {
		expires = time.Duration(e.chat.ExpiresAtMs-chatNowMs()) * time.Millisecond
	}
	t.mu.Unlock()
	var timer <-chan time.Time
	if e.chat.ExpiresAtMs > 0 {
		if expires < 0 {
			expires = 0
		}
		tm := time.NewTimer(expires)
		defer tm.Stop()
		timer = tm.C
	}
	select {
	case o := <-ch:
		return o, nil
	case <-timer:
		t.ResolveChat(id, ChatOutcomeExpired, "", "")
		t.mu.Lock()
		defer t.mu.Unlock()
		if i, ok := t.outcomeIDs[id]; ok {
			return t.outcomes[i], nil
		}
		return chatOutcome{ID: id, Outcome: ChatOutcomeExpired}, nil
	case <-ctx.Done():
		return chatOutcome{}, ctx.Err()
	}
}

// ChatOpen lists open chat proposals, optionally for one conversation.
func (t *ProposalTable) ChatOpen(conversationID string) []map[string]any {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := []map[string]any{}
	for _, id := range t.order {
		e := t.byID[id]
		if e.chat == nil || (conversationID != "" && e.chat.ConversationID != conversationID) {
			continue
		}
		out = append(out, chatView(id, e.chat))
	}
	return out
}

func chatView(id string, c *chatProposal) map[string]any {
	return map[string]any{
		"proposal_id": id, "conversation_id": c.ConversationID, "turn_id": c.TurnID, "bot_id": c.BotID,
		"requester_id": c.RequesterID, "approver_id": c.ApproverID, "for_minor": c.Minor, "outside_influence": c.Tainted,
		"tool": c.Tool, "canonical": c.Canonical, "digest": c.Digest, "preview": c.Preview, "expires_at_ms": c.ExpiresAtMs,
		"binding": chatBinding(c),
	}
}

// WithdrawChatTurns marks every open chat proposal withdrawn. Called at node
// start: the turns that waited on them did not survive the restart.
func (t *ProposalTable) WithdrawChatTurns() int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for _, id := range append([]string(nil), t.order...) {
		if e := t.byID[id]; e.chat != nil {
			t.recordOutcomeLocked(id, ChatOutcomeWithdrawn, "", e.chat.Digest, "")
			t.removeLocked(id)
			n++
		}
	}
	if n > 0 {
		t.saveLocked()
	}
	return n
}

var _ = api.ToolGrantPreparePath

// chatSpentAs records a spent chat proposal as approved by approver.
func (t *ProposalTable) chatSpentAs(id, approver string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if c, ok := t.spentChat[id]; ok {
		delete(t.spentChat, id)
		outcome := ChatOutcomeApproved
		if c.ExpiresAtMs > 0 && chatNowMs() > c.ExpiresAtMs {
			outcome = ChatOutcomeExpired
		}
		t.recordOutcomeLocked(id, outcome, approver, c.Digest, "once")
		t.saveLocked()
	}
}

func (t *ProposalTable) chatMeta(id string) *chatProposal {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if e, ok := t.byID[id]; ok {
		return e.chat
	}
	return nil
}

// dropVisibleChat is DropVisible, also letting the person a chat proposal is
// routed to deny it.
func (t *ProposalTable) dropVisibleChat(id, sessionID, chatKey string, solo bool) bool {
	if t == nil || id == "" {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.byID[id]
	if !ok {
		return false
	}
	if !solo && e.session != sessionID && !(e.chat != nil && e.session == chatKey) {
		return false
	}
	if e.chat != nil {
		t.recordOutcomeLocked(id, ChatOutcomeDenied, "", e.chat.Digest, "")
	}
	t.removeLocked(id)
	t.saveLocked()
	return true
}
