// G5-25: the adapter that joins the node's open-proposal table to the
// tool-grant routes of G5-07. Prepare reads a proposal with Proposal; a built
// grant spends it with Use, so one card yields at most one grant.
package main

import "skeinworks/shim/internal/node/api"

// proposalGrantAdapter serves api.ToolGrantProposals from a ProposalTable.
type proposalGrantAdapter struct{ t *ProposalTable }

var _ api.ToolGrantProposals = proposalGrantAdapter{}

// Proposal returns the open proposal's record.
func (a proposalGrantAdapter) Proposal(id string) (api.ToolGrantProposalRecord, bool) {
	return a.t.Record(id)
}

// Use removes the proposal; false when it was already gone.
func (a proposalGrantAdapter) Use(id string) bool {
	a.t.mu.Lock()
	a.t.spending = true
	a.t.mu.Unlock()
	ok := a.t.Drop(id)
	a.t.mu.Lock()
	a.t.spending = false
	a.t.mu.Unlock()
	return ok
}

// Approved records a chat proposal as approved once its signed grant was
// committed. Command proposals are unaffected.
func (a proposalGrantAdapter) Approved(id, approver string) {
	a.t.chatSpentAs(id, approver)
}
