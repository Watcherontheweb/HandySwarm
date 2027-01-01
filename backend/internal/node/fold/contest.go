package fold

import (
	"fmt"
	"sort"

	"skeinworks/shim/internal/node/entry"
)

// G3-34: equal-rank revocation and contests (spec 3.3 rules 3, 5 and 7).
//
// Acting on another person's credential: a higher rank wins outright; an
// equal rank becomes a pending change that an independent third person of
// that rank or higher approves (peer.approve), except between exactly two
// independent top-rank peers, where the senior acts alone and the junior's
// change waits for the senior's consent. A pending change completes only
// while its author's credential is still active, so in concurrent mutual
// revocations the senior's applies and the junior's is void. Equal-rank
// demotion (rank.change) takes the same path through the ranks.go hook.
//
// Concurrent equal-rank changes on one person by different authors contest
// that person: the changes and the person's credentials are locked until an
// ownership.resolve picks the winner. The resolver is, in order of
// preference: the sheet, when its holder is the sole top admin and
// uninvolved; else an uninvolved independent person of higher rank than
// everyone involved; else all remaining uninvolved independent top-rank
// peers jointly (never an empty set); else seniority (the senior author's
// change wins, named by any author). An agent-host field contest
// (misc_kinds.go) is resolved by the same kind.

// OwnerCardFlipFlop is the informational owner card of rule 8.
const OwnerCardFlipFlop = "flip_flop"

// ContestOwnership is the contest kind of concurrent changes on one person.
const ContestOwnership = "ownership"

const (
	EventOwnershipContested = "ownership.contested"
	EventOwnershipResolved  = "ownership.resolved"
)

// ErrContested refuses an entry that touches a contested, locked person.
var ErrContested = fmt.Errorf("%w: contested and locked until ownership.resolve", ErrConflict)

// OwnershipResolveBody names the contested subject (a person, or an agent
// for an agent-host contest) and the winning entry.
type OwnershipResolveBody struct {
	Target string `json:"target"`
	Winner string `json:"winner"`
}

func init() {
	RegisterMultiRule(MultiOtherPerson, applyOtherRevoke)
	RegisterPendingCompleter(KindCredentialRevoke, completeOtherRevoke)
	RegisterAdmissionCheck(contestCheck)
	registerKind(KindOwnershipResolve, applyOwnershipResolve)
	equalRankDemotion = applyEqualRankDemotion
	grantRevokeHook = flipFlop
}

// applyOtherRevoke is the multi-user rule for revoking another person's
// credential.
func applyOtherRevoke(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b TargetBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	author, cred, err := st.author(e)
	if err != nil {
		return nil, err
	}
	c := st.Credentials[b.Target]
	if c == nil || c.Status != CredActive {
		return nil, fmt.Errorf("%w: only an active credential is revoked", ErrConflict)
	}
	target := st.Principals[c.Principal]
	if target == nil {
		return nil, fmt.Errorf("%w: credential has no owner", ErrConflict)
	}
	if !st.CanApprove(author.ID) {
		return nil, fmt.Errorf("%w: acting on another person needs an adult or higher", ErrNotAuthorized)
	}
	v := AtParents(st, e)
	if !RankAtLeast(author.Rank, target.Rank) || !CapabilitySuperset(v, author.ID, target.ID) {
		return nil, fmt.Errorf("%w: acting on another user needs equal or higher rank and a capability superset", ErrNotAuthorized)
	}
	now := func() ([]Event, error) {
		if !ownerLeftWithout(st, c.ID) {
			return nil, fmt.Errorf("%w: the group would end with no owner", ErrConflict)
		}
		c.Status = CredRevoked
		return []Event{{Kind: EventCredentialRevoked, Principal: author.ID, Subject: c.ID, Device: c.Device}}, nil
	}
	if rankLevel[author.Rank] > rankLevel[target.Rank] {
		return now()
	}
	return equalRank(st, e, hash, author, cred, target, KindCredentialRevoke, c.ID, now)
}

// applyEqualRankDemotion is the ranks.go hook for demoting a principal of
// the author's own rank.
func applyEqualRankDemotion(st *State, e entry.Entry, hash string, author *Principal, cred *Credential, target *Principal, rank string) ([]Event, error) {
	return equalRank(st, e, hash, author, cred, target, KindRankChange, target.ID, func() ([]Event, error) {
		st.setRank(target, rank, hash)
		return []Event{{Kind: EventRankChanged, Principal: author.ID, Subject: target.ID}}, nil
	})
}

// equalRank applies an equal-rank change: at once by the senior of exactly
// two top-rank peers, else as a pending change (contesting the target when
// another author's change on it is concurrent).
func equalRank(st *State, e entry.Entry, hash string, author *Principal, cred *Credential, target *Principal, kind, subject string, now func() ([]Event, error)) ([]Event, error) {
	v := AtParents(st, e)
	if pair := TwoTopPeers(v); pair != nil && contains(pair, author.ID) && contains(pair, target.ID) && Senior(v, author.ID, target.ID) {
		return now()
	}
	st.Pending[hash] = &PendingChange{
		Entry: hash, Kind: kind, Author: author.ID, AuthorCredential: cred.ID,
		Subject: subject, Status: PendingOpen,
	}
	events := []Event{{Kind: EventChangePending, Principal: author.ID, Subject: subject}}
	deps := depsOf(e)
	var rivals []string
	for h, q := range st.Pending {
		if h == hash || q.Status != PendingOpen || q.Author == author.ID || pendingTarget(st, q) != target.ID {
			continue
		}
		if !st.isAncestor(h, deps) {
			rivals = append(rivals, h)
		}
	}
	if len(rivals) == 0 {
		return events, nil
	}
	entries := append(rivals, hash)
	sort.Strings(entries)
	var locked []string
	for id, c := range st.Credentials {
		if c.Principal == target.ID && c.Status == CredActive {
			locked = append(locked, id)
		}
	}
	sort.Strings(locked)
	st.Contested[target.ID] = &ContestRecord{Kind: ContestOwnership, Entries: entries, Locked: locked}
	return append(events, Event{Kind: EventOwnershipContested, Principal: author.ID, Subject: target.ID}), nil
}

// completeOtherRevoke completes an approved equal-rank revocation. It is
// void once its author's credential is no longer active. Concurrent entries
// of the revoked credential are voided now, causally from the approval
// (G3-FX7), not when the revoke was made.
func completeOtherRevoke(st *State, p *PendingChange, by string) ([]Event, error) {
	pending, cred := p.Entry, p.Subject
	return RevokeCompleted(st, by, cred, func() ([]Event, error) {
		q, c := st.Pending[pending], st.Credentials[cred]
		if q == nil || q.Status != PendingOpen {
			return nil, fmt.Errorf("%w: change is not pending", ErrConflict)
		}
		if c == nil || c.Status != CredActive {
			return nil, fmt.Errorf("%w: credential is no longer active", ErrConflict)
		}
		if a := st.Credentials[q.AuthorCredential]; a == nil || a.Status != CredActive {
			return nil, fmt.Errorf("%w: the author's credential is no longer active; the change is void", ErrConflict)
		}
		if !ownerLeftWithout(st, c.ID) {
			return nil, fmt.Errorf("%w: the group would end with no owner", ErrConflict)
		}
		st.endPending(q, PendingApproved, by)
		c.Status = CredRevoked
		track(st).revokedBy[c.ID] = rvRevocation{Entry: by, By: q.AuthorCredential}
		return []Event{{Kind: EventCredentialRevoked, Principal: q.Author, Subject: c.ID, Device: c.Device}}, nil
	})
}

// TwoTopPeers returns the two top-rank people, sorted, when exactly two hold
// an active credential and each is independent of the other; else nil.
func TwoTopPeers(v *View) []string {
	tops := activeTops(v)
	if len(tops) != 2 || !Independent(v, tops[0], tops[1]) || !Independent(v, tops[1], tops[0]) {
		return nil
	}
	return tops
}

// activeTops lists, sorted, the top-rank humans at the view that hold an
// active credential.
func activeTops(v *View) []string {
	return activeAbove(v, func(r string) bool { return topRank(r) })
}

func activeAbove(v *View, ok func(rank string) bool) []string {
	st := v.State()
	held := map[string]bool{}
	for _, c := range st.Credentials {
		if c.Status == CredActive {
			held[c.Principal] = true
		}
	}
	var out []string
	for id := range held {
		p, in := v.Principal(id)
		if in && p.AccountType == AccountHuman && ok(RankOf(v, id)) {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// ownerLeftWithout reports whether some top-rank human keeps an active
// credential once cred is gone.
func ownerLeftWithout(st *State, cred string) bool {
	for id, c := range st.Credentials {
		if id == cred || c.Status != CredActive {
			continue
		}
		if p := st.Principals[c.Principal]; p != nil && p.AccountType == AccountHuman && topRank(p.Rank) {
			return true
		}
	}
	return false
}

// pendingTarget is the person a pending revocation or rank change acts on.
func pendingTarget(st *State, p *PendingChange) string {
	switch p.Kind {
	case KindCredentialRevoke:
		if c := st.Credentials[p.Subject]; c != nil {
			return c.Principal
		}
	case KindRankChange:
		return p.Subject
	}
	return ""
}

// contestCheck refuses, while a person is contested, entries signed by the
// person's locked credentials, approvals of the contested changes and new
// revocations or rank changes of the person.
//
// It also refuses a revocation of another person's credential signed by a
// revoked credential. Since G3-FX7 a refused revoke voids nothing anyway;
// this stays as defence in depth (ruling, Dec 14 2026).
func contestCheck(_ *View, st *State, e entry.Entry) error {
	if e.Kind == KindCredentialRevoke && e.Signer.Kind == entry.SignerCredential {
		var b TargetBody
		signer := st.Credentials[e.Signer.ID]
		if decodeStrict(e.Body, &b) == nil && signer != nil && signer.Status == CredRevoked {
			if c := st.Credentials[b.Target]; c != nil && c.Principal != signer.Principal {
				return fmt.Errorf("%w: the signer's credential is revoked", ErrNotAuthorized)
			}
		}
	}
	if len(st.Contested) == 0 {
		return nil
	}
	contested := func(person string) bool {
		rec := st.Contested[person]
		return rec != nil && rec.Kind == ContestOwnership
	}
	for _, rec := range st.Contested {
		if rec.Kind != ContestOwnership {
			continue
		}
		if e.Signer.Kind == entry.SignerCredential && contains(rec.Locked, e.Signer.ID) {
			return ErrContested
		}
		if e.Kind == KindPeerApprove {
			var b PeerApproveBody
			if decodeStrict(e.Body, &b) == nil && contains(rec.Entries, b.Pending) {
				return ErrContested
			}
		}
	}
	switch e.Kind {
	case KindCredentialRevoke:
		var b TargetBody
		if decodeStrict(e.Body, &b) == nil {
			if c := st.Credentials[b.Target]; c != nil && contested(c.Principal) {
				return ErrContested
			}
		}
	case KindRankChange:
		var b RankChangeBody
		if decodeStrict(e.Body, &b) == nil && contested(b.Principal) {
			return ErrContested
		}
	}
	return nil
}

// applyOwnershipResolve resolves a contest: the resolver of highest
// preference that exists must sign; the winner stands and the other
// contested changes are superseded (or, for an agent host, the winner's
// host is set).
func applyOwnershipResolve(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b OwnershipResolveBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	rec := st.Contested[b.Target]
	if rec == nil {
		return nil, fmt.Errorf("%w: %s is not contested", ErrConflict, b.Target)
	}
	if !contains(rec.Entries, b.Winner) {
		return nil, fmt.Errorf("%w: the winner is not one of the contested entries", ErrInvalidBody)
	}
	deps := depsOf(e)
	tr := track(st)
	involved := map[string]bool{}
	var authors []string
	authorOf := map[string]string{}
	for _, h := range rec.Entries {
		if !st.isAncestor(h, deps) {
			return nil, fmt.Errorf("%w: a contested entry is not in the resolve's causal past", ErrConflict)
		}
		x := tr.byHash[h]
		if c := st.Credentials[x.Signer.ID]; c != nil && x.Signer.Kind == entry.SignerCredential {
			authorOf[h] = c.Principal
			if !involved[c.Principal] {
				authors = append(authors, c.Principal)
			}
			involved[c.Principal] = true
		}
	}
	if rec.Kind == ContestOwnership {
		involved[b.Target] = true
	}
	v := AtParents(st, e)
	resolver, err := resolveSigner(st, v, e, involved, authors)
	if err != nil {
		return nil, err
	}
	if resolver == "" {
		// Seniority: the senior author's change wins.
		for _, a := range authors {
			if a != authorOf[b.Winner] && !Senior(v, authorOf[b.Winner], a) {
				return nil, fmt.Errorf("%w: with no uninvolved resolver, only the senior author's change wins", ErrNotAuthorized)
			}
		}
	}
	switch rec.Kind {
	case ContestOwnership:
		for _, h := range rec.Entries {
			if p := st.Pending[h]; h != b.Winner && p != nil && p.Status == PendingOpen {
				st.endPending(p, PendingSuperseded, hash)
			}
		}
	case ContestGuardian: // G3-38c
		if err := ResolveGuardianContest(st, tr.byHash[b.Winner], b.Winner); err != nil {
			return nil, err
		}
	case "agent_host":
		var hb AgentHostSetBody
		if err := decodeStrict(tr.byHash[b.Winner].Body, &hb); err != nil {
			return nil, err
		}
		st.AgentHosts[b.Target] = &AgentHostRecord{Agent: b.Target, Host: hb.Node, SetIn: b.Winner}
	default:
		return nil, fmt.Errorf("%w: contest kind %s", ErrInvalidBody, rec.Kind)
	}
	delete(st.Contested, b.Target)
	return []Event{{Kind: EventOwnershipResolved, Principal: resolver, Subject: b.Target}}, nil
}

// resolveSigner checks the resolve's signer against the preference chain.
// It returns the resolver, "sheet" for the sheet, or "" when only seniority
// applies (the signer is then one of the authors).
func resolveSigner(st *State, v *View, e entry.Entry, involved map[string]bool, authors []string) (string, error) {
	tops := activeTops(v)
	if len(tops) == 1 && tops[0] == st.Owner && !involved[st.Owner] && st.activeSheet() != nil {
		if !st.activeSheetSigned(e) {
			return "", fmt.Errorf("%w: the sheet resolves while its holder is the sole top admin", ErrNotAuthorized)
		}
		return "sheet", nil
	}
	if e.Signer.Kind != entry.SignerCredential {
		return "", fmt.Errorf("%w: a person resolves this contest", ErrNotAuthorized)
	}
	author, _, err := st.author(e)
	if err != nil {
		return "", err
	}
	free := func(id string) bool {
		if involved[id] {
			return false
		}
		for _, a := range authors {
			if !Independent(v, id, a) {
				return false
			}
		}
		return true
	}
	top := 0
	for id := range involved {
		if l := rankLevel[RankOf(v, id)]; l > top {
			top = l
		}
	}
	var higher, joint []string
	for _, id := range activeAbove(v, func(r string) bool { return rankLevel[r] > top }) {
		if free(id) {
			higher = append(higher, id)
		}
	}
	if len(higher) > 0 {
		if !contains(higher, author.ID) {
			return "", fmt.Errorf("%w: an uninvolved person of higher rank resolves", ErrNotAuthorized)
		}
		return author.ID, nil
	}
	for _, id := range tops {
		if free(id) {
			joint = append(joint, id)
		}
	}
	if len(joint) > 0 {
		if !contains(joint, author.ID) {
			return "", fmt.Errorf("%w: the uninvolved top-rank peers resolve jointly", ErrNotAuthorized)
		}
		signed := map[string]bool{author.ID: true}
		for _, s := range e.Signatures {
			if c := st.Credentials[s.Signer.ID]; s.Signer.Kind == entry.SignerCredential && c != nil && c.Status == CredActive && len(s.Sig) > 0 {
				signed[c.Principal] = true
			}
		}
		for _, id := range joint {
			if !signed[id] {
				return "", fmt.Errorf("%w: every uninvolved top-rank peer signs a joint resolve", ErrNotAuthorized)
			}
		}
		return author.ID, nil
	}
	if !contains(authors, author.ID) {
		return "", fmt.Errorf("%w: with no uninvolved resolver, an author resolves by seniority", ErrNotAuthorized)
	}
	return "", nil
}

// EventFlipFlop announces the flip-flop owner card.
const EventFlipFlop = "owner_card.flip_flop"

// flipFlop raises the rule 8 owner card when the revoke at hash completes a
// third grant-and-revoke flip-flop in a row on one subject (the person the
// grants act for) between the same two users: each flip-flop is an issue by
// one of them followed by a revoke by the other. Informational only.
func flipFlop(st *State, g *GrantRecord, revoker, hash string) []Event {
	type act struct {
		pos   uint64
		issue bool
		who   string
	}
	tr := track(st)
	at := func(h string) uint64 {
		if h == hash {
			return ^uint64(0)
		}
		return st.pos[h]
	}
	var acts []act
	seen := map[string]bool{}
	for _, x := range st.Grants {
		if x.ActingFor != g.ActingFor {
			continue
		}
		if who, ok := grantIssuerOf(st, x.ID); ok && x.IssuedIn != "" {
			acts = append(acts, act{at(x.IssuedIn), true, who})
		}
		if x.RevokedIn == "" || seen[x.RevokedIn] {
			continue
		}
		seen[x.RevokedIn] = true
		who := revoker
		if x.RevokedIn != hash {
			who = ""
			if c := st.Credentials[tr.byHash[x.RevokedIn].Signer.ID]; c != nil {
				who = c.Principal
			}
		}
		acts = append(acts, act{at(x.RevokedIn), false, who})
	}
	sort.Slice(acts, func(i, j int) bool { return acts[i].pos < acts[j].pos })
	n, pair := 0, ""
	for i := len(acts) - 1; i >= 1; i -= 2 {
		rv, is := acts[i], acts[i-1]
		if rv.issue || !is.issue || rv.who == "" || is.who == rv.who {
			break
		}
		a, b := is.who, rv.who
		if b < a {
			a, b = b, a
		}
		if n > 0 && a+"\x00"+b != pair {
			break
		}
		pair = a + "\x00" + b
		n++
	}
	if n == 0 || n%3 != 0 {
		return nil
	}
	st.OwnerCards = append(st.OwnerCards, OwnerCardRecord{Kind: OwnerCardFlipFlop, Subject: g.ActingFor, Entry: hash})
	return []Event{{Kind: EventFlipFlop, Principal: revoker, Subject: g.ActingFor}}
}
