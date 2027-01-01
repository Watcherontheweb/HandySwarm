// Package planner builds proposals for the node. A proposal describes a
// change; it never applies one. Applying a model change is a signed profile
// edit performed elsewhere (plan 6.4), so nothing in this file writes a
// profile, a store or a file.
package planner

import (
	"errors"
	"fmt"
	"strings"
)

// Refusal reasons. Each rule has its own sentinel so callers can tell them
// apart without matching on text.
var (
	// ErrUnknownAgent refuses a proposal for an agent the node does not hold.
	ErrUnknownAgent = errors.New("planner: unknown agent")
	// ErrSameModel refuses a proposal whose target equals the current model.
	ErrSameModel = errors.New("planner: target model equals the current model")
	// ErrNotApproved refuses a target that is not an approved catalog model.
	ErrNotApproved = errors.New("planner: target model is not an approved catalog model")
	// ErrEmptyReason refuses a proposal with no reason.
	ErrEmptyReason = errors.New("planner: a reason is required")
)

// approveAlwaysNotice is the sentence every proposal text carries (plan 6.4).
const approveAlwaysNotice = "Applying this proposal ends agent %s's approve-always rules."

// Proposal is a description of a model change for one agent. It is inert:
// ProfileEdit is the field change a signed profile edit would carry, and
// EndsApproveAlways records that applying it ends the agent's approve-always
// rules. Nothing here applies it.
type Proposal struct {
	Agent  string
	From   string
	To     string
	Reason string

	// EndsApproveAlways is always true for a proposal built by Propose.
	EndsApproveAlways bool

	// ProfileEdit holds only the field change {"model": to}.
	ProfileEdit map[string]string
}

// Propose builds a proposal to move agent to model to. profiles maps agent
// names to their current model. catalogApproved reports whether a model is on
// the approved catalog. It refuses an unknown agent, a target equal to the
// current model, a target that is not an approved catalog model, and an empty
// reason. It never writes anything.
func Propose(profiles map[string]string, agent, to, reason string, catalogApproved func(string) bool) (Proposal, error) {
	from, ok := profiles[agent]
	if !ok {
		return Proposal{}, fmt.Errorf("%w: %s", ErrUnknownAgent, agent)
	}
	if to == from {
		return Proposal{}, fmt.Errorf("%w: %s already runs %s", ErrSameModel, agent, to)
	}
	if catalogApproved == nil || !catalogApproved(to) {
		return Proposal{}, fmt.Errorf("%w: %s", ErrNotApproved, to)
	}
	if strings.TrimSpace(reason) == "" {
		return Proposal{}, ErrEmptyReason
	}
	return Proposal{
		Agent:             agent,
		From:              from,
		To:                to,
		Reason:            reason,
		EndsApproveAlways: true,
		ProfileEdit:       map[string]string{"model": to},
	}, nil
}

// Text is the human-readable form of the proposal. It always states that
// applying it ends the agent's approve-always rules.
func (p Proposal) Text() string {
	return fmt.Sprintf("Change agent %s from model %s to model %s. Reason: %s. %s",
		p.Agent, p.From, p.To, p.Reason, fmt.Sprintf(approveAlwaysNotice, p.Agent))
}
