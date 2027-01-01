package chatwire

import (
	"context"
	"errors"
	"sync"
	"time"

	"skeinworks/shim/internal/node/chatloop"
)

// Approvals adapter for the passkey approval work on branch v17-approvals
// (commit 6ab9265). That branch is not merged, so this adapter is written
// against a narrow view of its committed types and is NOT wired into the
// server. Until it is merged and connected, the server uses
// BlockedApprovals, which refuses every proposal.
//
// The committed types it maps onto:
//   - cmd/skein-node ProposalTable: Add/AddIn stores an open proposal,
//     Record(id) returns api.ToolGrantProposalRecord, Drop(id) removes it.
//   - api.ToolGrantProposalRecord{ID, Tool, Agent, Root, Argv, Room}.
//   - api.ToolGrantProposals{Proposal(id), Use(id)}.
//   - the deny route drops a proposal; the decide route commits a signed
//     grant.issue entry.

// ProposalSink stores a loop proposal where the approval card can find it
// and removes it again. Implemented by the node proposal table once merged.
type ProposalSink interface {
	Store(p chatloop.Proposal) error
	Drop(proposalID string)
}

// PasskeyApprovals turns loop proposals into approval cards and waits for
// the decision without polling. Decisions arrive through Deliver, which the
// decide and deny routes must call once they are connected.
type PasskeyApprovals struct {
	Sink ProposalSink
	Now  func() time.Time

	mu      sync.Mutex
	pending map[string]*pendingProposal
}

type pendingProposal struct {
	p       chatloop.Proposal
	decided chan chatloop.ApprovalDecision
	done    bool
}

func (a *PasskeyApprovals) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *PasskeyApprovals) Propose(ctx context.Context, p chatloop.Proposal) error {
	if a.Sink == nil {
		return errors.New("chatwire: no approval store")
	}
	if err := a.Sink.Store(p); err != nil {
		return err
	}
	a.mu.Lock()
	if a.pending == nil {
		a.pending = map[string]*pendingProposal{}
	}
	a.pending[p.ID] = &pendingProposal{p: p, decided: make(chan chatloop.ApprovalDecision, 1)}
	a.mu.Unlock()
	return nil
}

// Deliver records a decision for a waiting proposal. The first decision
// wins; later ones are ignored. approver is the person whose passkey signed
// (or who denied). digest is the argument digest the card showed.
func (a *PasskeyApprovals) Deliver(proposalID, outcome, approver, digest, grantKind string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	pp := a.pending[proposalID]
	if pp == nil || pp.done {
		return false
	}
	pp.done = true
	pp.decided <- chatloop.ApprovalDecision{Outcome: outcome, ApproverID: approver, Digest: digest, GrantKind: grantKind}
	return true
}

func (a *PasskeyApprovals) Wait(ctx context.Context, id string) (chatloop.ApprovalDecision, error) {
	a.mu.Lock()
	pp := a.pending[id]
	a.mu.Unlock()
	if pp == nil {
		return chatloop.ApprovalDecision{Outcome: chatloop.DecisionDenied}, nil
	}
	var timeout <-chan time.Time
	if !pp.p.ExpiresAt.IsZero() {
		t := time.NewTimer(pp.p.ExpiresAt.Sub(a.now()))
		defer t.Stop()
		timeout = t.C
	}
	select {
	case d := <-pp.decided:
		return d, nil
	case <-timeout:
		return chatloop.ApprovalDecision{Outcome: chatloop.DecisionExpired}, nil
	case <-ctx.Done():
		return chatloop.ApprovalDecision{}, ctx.Err()
	}
}

func (a *PasskeyApprovals) Close(id string) {
	a.mu.Lock()
	delete(a.pending, id)
	a.mu.Unlock()
	if a.Sink != nil {
		a.Sink.Drop(id)
	}
}

func (a *PasskeyApprovals) Open(conversationID string) []chatloop.Proposal {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []chatloop.Proposal
	for _, pp := range a.pending {
		if !pp.done {
			out = append(out, pp.p)
		}
	}
	return out
}

var _ chatloop.Approvals = (*PasskeyApprovals)(nil)
