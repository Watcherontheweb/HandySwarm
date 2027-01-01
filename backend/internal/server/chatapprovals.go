package server

import (
	"context"
	"encoding/json"
	"errors"

	"skeinworks/shim/internal/node/chatloop"
)

// nodeChatApprovals connects the chat turn loop to the node's proposal table
// (S7). The node records every outcome and tells a waiting turn directly:
// the wait call is one request that the node answers only when the proposal
// is decided or expires.
type nodeChatApprovals struct {
	s    *Server
	node ToolGrantNode
}

// ErrApprovalsUnavailable is returned when the approval part is not installed.
var ErrApprovalsUnavailable = errors.New("approvals are not available on this install")

func (a *nodeChatApprovals) Propose(ctx context.Context, p chatloop.Proposal) error {
	if a.node == nil {
		return ErrApprovalsUnavailable
	}
	body := map[string]any{
		"id": p.ID,
		"proposal": map[string]any{
			"conversation_id": p.ConversationID, "turn_id": p.TurnID, "bot_id": p.BotID,
			"requester_id": p.RequesterID, "approver_id": p.ApproverID, "minor": p.Minor, "tainted": p.Tainted,
			"tool": p.Tool, "canonical": p.Canonical, "digest": p.Digest, "preview": p.Preview,
			"expires_at_ms": p.ExpiresAt.UnixMilli(),
		},
	}
	_, err := a.node.Relay(ctx, "/v1/chat-proposals/add", body)
	if err == nil {
		a.s.chatProposalChanged(p.ConversationID, p.ID, "waiting")
	}
	return err
}

func (a *nodeChatApprovals) Wait(ctx context.Context, id string) (chatloop.ApprovalDecision, error) {
	if a.node == nil {
		return chatloop.ApprovalDecision{}, ErrApprovalsUnavailable
	}
	got, err := a.node.Relay(ctx, "/v1/chat-proposals/wait", map[string]any{"id": id})
	if err != nil {
		return chatloop.ApprovalDecision{}, err
	}
	var o struct {
		Outcome    string `json:"outcome"`
		ApproverID string `json:"approver_id"`
		Digest     string `json:"digest"`
		GrantKind  string `json:"grant_kind"`
	}
	if err := json.Unmarshal(got, &o); err != nil {
		return chatloop.ApprovalDecision{}, err
	}
	outcome := o.Outcome
	if outcome == "withdrawn" {
		outcome = chatloop.DecisionDenied
	}
	return chatloop.ApprovalDecision{Outcome: outcome, ApproverID: o.ApproverID, Digest: o.Digest, GrantKind: o.GrantKind}, nil
}

func (a *nodeChatApprovals) Close(id string) {
	if a.node == nil {
		return
	}
	_, _ = a.node.Relay(context.Background(), "/v1/chat-proposals/withdraw", map[string]any{"id": id})
}

func (a *nodeChatApprovals) Open(conversationID string) []chatloop.Proposal {
	if a.node == nil {
		return nil
	}
	got, err := a.node.Relay(context.Background(), "/v1/chat-proposals/list", map[string]any{"conversation_id": conversationID})
	if err != nil {
		return nil
	}
	var ans struct {
		Proposals []struct {
			ID             string `json:"proposal_id"`
			ConversationID string `json:"conversation_id"`
			BotID          string `json:"bot_id"`
			Tool           string `json:"tool"`
			Canonical      string `json:"canonical"`
			Digest         string `json:"digest"`
		} `json:"proposals"`
	}
	if json.Unmarshal(got, &ans) != nil {
		return nil
	}
	var out []chatloop.Proposal
	for _, p := range ans.Proposals {
		out = append(out, chatloop.Proposal{ID: p.ID, ConversationID: p.ConversationID, BotID: p.BotID, Tool: p.Tool, Canonical: p.Canonical, Digest: p.Digest})
	}
	return out
}

// chatProposalChanged tells open screens that a chat proposal changed state.
func (s *Server) chatProposalChanged(conversationID, proposalID, status string) {
	s.chatProposalMu.Lock()
	fn := s.chatProposalHook
	s.chatProposalMu.Unlock()
	if fn != nil {
		fn(conversationID, proposalID, status)
	}
}

// SetChatApprovalNode gives the chat tools the node that keeps proposals.
func (s *Server) SetChatApprovalNode(n ToolGrantNode) {
	s.chatProposalMu.Lock()
	s.chatApprovalNode = n
	s.chatProposalMu.Unlock()
}

// unavailableApprovals refuses every proposal when the approval part is not
// installed, so writes and commands stay refused.
type unavailableApprovals struct{}

func (unavailableApprovals) Propose(context.Context, chatloop.Proposal) error {
	return ErrApprovalsUnavailable
}
func (unavailableApprovals) Wait(context.Context, string) (chatloop.ApprovalDecision, error) {
	return chatloop.ApprovalDecision{Outcome: chatloop.DecisionDenied}, nil
}
func (unavailableApprovals) Close(string)                        {}
func (unavailableApprovals) Open(string) []chatloop.Proposal     { return nil }

// chatApprovals picks the approvals implementation for this install.
func (s *Server) chatApprovals() chatloop.Approvals {
	s.chatProposalMu.Lock()
	n := s.chatApprovalNode
	s.chatProposalMu.Unlock()
	if n == nil {
		return unavailableApprovals{}
	}
	return &nodeChatApprovals{s: s, node: n}
}
