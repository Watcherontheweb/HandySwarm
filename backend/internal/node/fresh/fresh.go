package fresh

import (
	"crypto/rand"
	"errors"
	"sort"

	"skeinworks/shim/internal/node/authlog"
)

// Risk levels of a dispatch action.
const (
	RiskHigh          = "high"
	RiskMedium        = "medium"
	RiskMediumProcess = "medium_process"
	RiskAboveChat     = "above_chat"
)

// Refusal reasons. Compare with ==.
const (
	// ReasonNoQuorum reports that no quorum member answered usably.
	ReasonNoQuorum = "fresh: no quorum member answered usably"
	// ReasonNoMajority reports that fewer than a majority of the quorum set
	// answered usably.
	ReasonNoMajority = "fresh: no majority of the quorum set answered usably"
	// ReasonUnfetchableHead reports that a head named by a checkpoint could
	// not be fetched, so the answer is unusable.
	ReasonUnfetchableHead = "fresh: a head named by the checkpoint cannot be fetched"
	// ReasonRevoked reports an applied revocation-class entry naming the
	// requester, the agent or its role over the checkpoint's causal past or
	// the node's own applied heads.
	ReasonRevoked = "fresh: an applied revocation names the requester, agent or role"
	// ReasonWithheldHead reports a head cited by a majority of quorum members
	// that is missing locally.
	ReasonWithheldHead = "fresh: a head cited by a majority of members is missing locally"
)

// RevocationSource reports applied revocation-class entries for the
// medium-risk process check.
type RevocationSource interface {
	// RevocationsNaming returns the hashes of applied revocation-class
	// entries that name any of the given subjects.
	RevocationsNaming(subjects ...string) []string
	// CausalPast returns the entry hashes in the causal past of head.
	CausalPast(head string) []string
	// AppliedHeads returns the node's own applied heads.
	AppliedHeads() []string
}

// Action describes one dispatch action the freshness checks run for.
type Action struct {
	// ID is the action id the nonce is bound to.
	ID string
	// Household is the household id checkpoints must name.
	Household string
	// Self is the local node id. With more than one member in the set, a
	// checkpoint from Self is never counted: a node never answers its own
	// challenge for these checks.
	Self string
	// Quorum is the full active quorum set.
	Quorum []string
	// Joint holds both sets during a joint-consensus window (G3-09). Empty
	// outside such a window.
	Joint [][]string
	// Members maps a member id to its challenge endpoint.
	Members map[string]Member
	// Fetcher is the node's own copy.
	Fetcher Fetcher
	// Revocations is the revocation source for MediumProcess.
	Revocations RevocationSource
	// Requester, Agent and Role name the subjects of a medium-risk process.
	Requester string
	Agent     string
	Role      string
	// Rnd supplies nonce randomness; nil means crypto/rand.Reader.
	Rnd interface {
		Read([]byte) (int, error)
	}
}

// quorumSet returns the sorted, deduplicated set the checks run over: the
// full active set, plus both sets during a joint-consensus window.
func (ctx Action) quorumSet() []string {
	seen := map[string]bool{}
	var out []string
	add := func(ids []string) {
		for _, id := range ids {
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			out = append(out, id)
		}
	}
	add(ctx.Quorum)
	for _, s := range ctx.Joint {
		add(s)
	}
	sort.Strings(out)
	return out
}

// majorityOf returns the majority threshold for a set of n members.
func majorityOf(n int) int { return n/2 + 1 }

func (ctx Action) issueNonce() (Nonce, error) {
	rnd := ctx.Rnd
	if rnd == nil {
		rnd = rand.Reader
	}
	return Issue(ctx.ID, rnd)
}

// challengeAll challenges every member of set once with the same nonce and
// returns the answers that are nonce-bound and from the right node. A member
// that errors, answers with another nonce, or is the local node's own answer
// in a set of more than one member, is left out.
func (ctx Action) challengeAll(n Nonce, set []string) map[string]authlog.Checkpoint {
	out := map[string]authlog.Checkpoint{}
	for _, m := range set {
		mem := ctx.Members[m]
		if mem == nil {
			continue
		}
		c, err := mem.Challenge(n.Value)
		if err != nil {
			continue
		}
		if !n.Bound(c) {
			continue
		}
		if ctx.Household != "" && c.Household != ctx.Household {
			continue
		}
		if c.Node != "" && c.Node != m {
			continue
		}
		if ctx.Self != "" && c.Node == ctx.Self && len(set) > 1 {
			continue
		}
		out[m] = c
	}
	return out
}

// holdsAll reports whether the node's copy holds every head c names.
func (ctx Action) holdsAll(c authlog.Checkpoint) bool {
	if ctx.Fetcher == nil {
		return false
	}
	for _, h := range c.Heads {
		if _, err := ctx.Fetcher.Fetch(h); err != nil {
			return false
		}
	}
	return true
}

// High reports whether a majority of the full active quorum set (both sets
// during a joint-consensus window) answered the action's nonce with a
// checkpoint whose every head the executing node holds.
func High(ctx Action) (ok bool, reason string) {
	set := ctx.quorumSet()
	if len(set) == 0 {
		return false, ReasonNoQuorum
	}
	n, err := ctx.issueNonce()
	if err != nil {
		return false, ReasonNoQuorum
	}
	answers := ctx.challengeAll(n, set)
	usable := 0
	for _, m := range set {
		c, ok := answers[m]
		if !ok {
			continue
		}
		if !ctx.holdsAll(c) {
			continue
		}
		usable++
	}
	if usable < majorityOf(len(set)) {
		return false, ReasonNoMajority
	}
	return true, ""
}

// Medium reports whether any quorum member answered the action's nonce with a
// usable checkpoint. Members are tried in deterministic order; a member whose
// answer names an unfetchable head is skipped.
func Medium(ctx Action) (ok bool, reason string) {
	_, ok = mediumCheckpoint(ctx)
	if !ok {
		return false, ReasonNoQuorum
	}
	return true, ""
}

// mediumCheckpoint returns the first usable checkpoint in deterministic member
// order.
func mediumCheckpoint(ctx Action) (authlog.Checkpoint, bool) {
	set := ctx.quorumSet()
	if len(set) == 0 {
		return authlog.Checkpoint{}, false
	}
	n, err := ctx.issueNonce()
	if err != nil {
		return authlog.Checkpoint{}, false
	}
	answers := ctx.challengeAll(n, set)
	for _, m := range set {
		c, ok := answers[m]
		if !ok {
			continue
		}
		if !ctx.holdsAll(c) {
			continue
		}
		return c, true
	}
	return authlog.Checkpoint{}, false
}

// MediumProcess is Medium plus the revocation check: no applied
// revocation-class entry naming the requester, the agent or its role may sit
// over the checkpoint's causal past or the node's own applied heads.
func MediumProcess(ctx Action) (ok bool, reason string) {
	c, ok := mediumCheckpoint(ctx)
	if !ok {
		return false, ReasonNoQuorum
	}
	if ctx.Revocations == nil {
		return true, ""
	}
	subjects := []string{}
	for _, s := range []string{ctx.Requester, ctx.Agent, ctx.Role} {
		if s != "" {
			subjects = append(subjects, s)
		}
	}
	if len(subjects) == 0 {
		return true, ""
	}
	revoked := ctx.Revocations.RevocationsNaming(subjects...)
	if len(revoked) == 0 {
		return true, ""
	}
	covered := map[string]bool{}
	for _, h := range c.Heads {
		for _, p := range ctx.Revocations.CausalPast(h) {
			covered[p] = true
		}
	}
	for _, h := range ctx.Revocations.AppliedHeads() {
		covered[h] = true
	}
	for _, h := range revoked {
		if covered[h] {
			return false, ReasonRevoked
		}
	}
	return true, ""
}

// AboveChat reports whether every head cited by a majority of quorum members'
// latest checkpoints is present locally. A head cited by one member alone
// never refuses.
func AboveChat(ctx Action) (ok bool, reason string) {
	set := ctx.quorumSet()
	if len(set) == 0 {
		return false, ReasonNoQuorum
	}
	n, err := ctx.issueNonce()
	if err != nil {
		return false, ReasonNoQuorum
	}
	answers := ctx.challengeAll(n, set)
	cites := map[string]int{}
	for _, m := range set {
		c, ok := answers[m]
		if !ok {
			continue
		}
		for _, h := range c.Heads {
			cites[h]++
		}
	}
	need := majorityOf(len(set))
	keys := make([]string, 0, len(cites))
	for h := range cites {
		keys = append(keys, h)
	}
	sort.Strings(keys)
	for _, h := range keys {
		if cites[h] < need {
			continue
		}
		if ctx.Fetcher == nil {
			return false, ReasonWithheldHead
		}
		if _, err := ctx.Fetcher.Fetch(h); err != nil {
			return false, ReasonWithheldHead
		}
	}
	return true, ""
}

// errUnused keeps errors imported for future sentinel wrapping without
// changing behaviour.
var _ = errors.Is
