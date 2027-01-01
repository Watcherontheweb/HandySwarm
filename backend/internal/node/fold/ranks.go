package fold

import (
	"fmt"
	"sort"

	"skeinworks/shim/internal/node/entry"
)

// G3-29: ranks, rank changes, the capability superset and seniority by
// tenure (plan 4.5 rule 3). rank.change is the Gate 2 multi-user kind: in
// solo mode credentials.go refuses it with ErrNotInSoloMode, in multi-user
// mode it reaches the rule registered here. No date or clock ever moves a
// rank: only a signed rank.change does, a promotion through a pending change
// (3.4) and a demotion of a lower-ranked principal at once.

// EventRankChanged reports an applied rank change (a demotion, or a promotion
// once approved).
const EventRankChanged = "rank.changed"

// RankChangeBody is the body of rank.change.
type RankChangeBody struct {
	Principal string `json:"principal"`
	Rank      string `json:"rank"`
}

// Authority capabilities compared for owners and co-owners.
const (
	capApprove = "authority:approve"
	capRecover = "authority:recover"
)

func init() {
	RegisterMultiRule(KindRankChange, applyRankChange)
}

// changeableRank reports the ranks rank.change may set: never owner (the
// ownership kinds) and never agent (an agent's rank is fixed).
func changeableRank(r string) bool {
	switch r {
	case RankCoOwner, RankAdmin, RankAdult, RankConverted, RankMinor:
		return true
	}
	return false
}

func householdRank(r string) bool { return r == RankConverted || r == RankMinor }

func applyRankChange(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b RankChangeBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	author, cred, err := st.author(e)
	if err != nil {
		return nil, err
	}
	if !st.CanApprove(author.ID) {
		return nil, fmt.Errorf("%w: rank authority needs an adult or higher", ErrNotAuthorized)
	}
	target := st.Principals[b.Principal]
	if target == nil || (target.CreatedIn != st.Genesis && !st.isAncestor(target.CreatedIn, depsOf(e))) {
		return nil, fmt.Errorf("%w: unknown principal", ErrNotAuthorized)
	}
	if target.AccountType != AccountHuman {
		return nil, fmt.Errorf("%w: an agent's rank does not change", ErrNotAuthorized)
	}
	if target.ID == author.ID {
		return nil, fmt.Errorf("%w: nobody changes their own rank", ErrNotAuthorized)
	}
	if !changeableRank(b.Rank) {
		return nil, fmt.Errorf("%w: rank", ErrInvalidBody)
	}
	if householdRank(b.Rank) && !Household(st) {
		return nil, fmt.Errorf("%w: rank %s", ErrNotInTemplate, b.Rank)
	}
	cur := target.Rank
	if cur == b.Rank {
		return nil, fmt.Errorf("%w: already at that rank", ErrConflict)
	}
	v := AtParents(st, e)
	if !RankAtLeast(author.Rank, cur) || !CapabilitySuperset(v, author.ID, target.ID) {
		return nil, fmt.Errorf("%w: acting on another user needs equal or higher rank and a capability superset", ErrNotAuthorized)
	}
	if RankAtLeast(b.Rank, cur) {
		// Promotion: never above the author, and pending (3.4).
		if !RankAtLeast(author.Rank, b.Rank) {
			return nil, fmt.Errorf("%w: promotion above the author's rank", ErrNotAuthorized)
		}
		st.Pending[hash] = &PendingChange{
			Entry: hash, Kind: KindRankChange, Author: author.ID, AuthorCredential: cred.ID,
			Subject: target.ID, Status: PendingOpen,
		}
		return []Event{{Kind: EventChangePending, Principal: author.ID, Subject: target.ID}}, nil
	}
	// Demotion.
	if rankLevel[author.Rank] == rankLevel[cur] {
		return equalRankDemotion(st, e, hash, author, cred, target, b.Rank)
	}
	st.setRank(target, b.Rank, hash)
	return []Event{{Kind: EventRankChanged, Principal: author.ID, Subject: target.ID}}, nil
}

// equalRankDemotion decides the demotion of an equal-rank principal; G3-34
// (contest.go) registers it.
var equalRankDemotion = func(st *State, e entry.Entry, hash string, author *Principal, cred *Credential, target *Principal, rank string) ([]Event, error) {
	return nil, fmt.Errorf("%w: demotion of an equal-rank principal", ErrNotYet)
}

// setRank moves p to rank and starts its tenure at hash. Only a demotion or
// an approved promotion calls it.
func (st *State) setRank(p *Principal, rank, hash string) {
	p.Rank = rank
	st.Ranks[p.ID] = rank
	st.Tenure[p.ID] = hash
}

// CompleteRankChange applies an open rank.change promotion once it is
// approved (G3-31 decides approval); by is the approving entry, where the new
// tenure starts.
func CompleteRankChange(st *State, p *PendingChange, by string) ([]Event, error) {
	if p == nil || p.Kind != KindRankChange {
		return nil, fmt.Errorf("%w: not a rank change", ErrInvalidBody)
	}
	if p.Status != PendingOpen {
		return nil, fmt.Errorf("%w: rank change is %s", ErrConflict, p.Status)
	}
	e, ok := track(st).byHash[p.Entry]
	if !ok {
		return nil, fmt.Errorf("%w: rank change entry not on record", ErrConflict)
	}
	var b RankChangeBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	target := st.Principals[b.Principal]
	if target == nil {
		return nil, fmt.Errorf("%w: unknown principal", ErrConflict)
	}
	st.endPending(p, PendingApproved, by)
	st.setRank(target, b.Rank, by)
	return []Event{{Kind: EventRankChanged, Principal: p.Author, Subject: target.ID}}, nil
}

// RankOf returns the principal's rank at the view, or empty when it did not
// exist there.
func RankOf(v *View, p string) string {
	if v == nil {
		return ""
	}
	if r, ok := v.Rank(p); ok && r != "" {
		return r
	}
	if pr, ok := v.Principal(p); ok {
		return pr.Rank
	}
	return ""
}

// TenureOf returns the entry that started the principal's current continuous
// tenure: genesis for the owner, the rank entry that last moved it, or else
// the entry that created it. Credential changes, recoveries and role edits
// never start one.
func TenureOf(v *View, p string) string {
	st := v.State()
	if st == nil {
		return ""
	}
	if h, ok := st.Tenure[p]; ok && v.InPast(h) {
		return h
	}
	if p == st.Owner {
		return st.Genesis
	}
	if pr, ok := v.Principal(p); ok {
		return pr.CreatedIn
	}
	return ""
}

// Senior reports whether a is senior to b at the view: the tenure in the
// other's causal past is senior; concurrent tenures are ordered by entry
// hash, and one tenure entry by principal id. Never a date.
func Senior(v *View, a, b string) bool {
	st := v.State()
	if st == nil || a == b {
		return false
	}
	ta, tb := TenureOf(v, a), TenureOf(v, b)
	if ta == "" || tb == "" {
		return ta != "" && tb == ""
	}
	if ta == tb {
		return a < b
	}
	if tb == st.Genesis || st.isAncestor(tb, []string{ta}) {
		return false
	}
	if ta == st.Genesis || st.isAncestor(ta, []string{tb}) {
		return true
	}
	return ta < tb
}

// CanRecover reports whether p may act as a recoverer: a human of adult rank
// or above (a converted account cannot, until promoted).
func CanRecover(v *View, p string) bool {
	pr, ok := v.Principal(p)
	if !ok || pr.AccountType != AccountHuman {
		return false
	}
	return RankAtLeast(RankOf(v, p), RankAdult)
}

// capabilities is p's capability set at the view: for owners and co-owners
// the authority capabilities; for others the data roles. Guardian links and
// acting-for count for everyone.
func capabilities(v *View, p string) (map[string]bool, bool) {
	st := v.State()
	pr, ok := v.Principal(p)
	if st == nil || !ok {
		return nil, false
	}
	caps := map[string]bool{}
	rank := RankOf(v, p)
	if rank == RankOwner || rank == RankCoOwner || p == st.Owner {
		if st.CanApprove(p) {
			caps[capApprove] = true
		}
		if CanRecover(v, p) {
			caps[capRecover] = true
		}
	} else if st.SetB != nil {
		for _, m := range st.SetB.Members {
			if m["principal"] != pr.ID {
				continue
			}
			for _, mr := range st.SetB.MemberRoles {
				if mr["member"] == m["id"] {
					caps["role:"+m["workspace"]+"/"+mr["role"]] = true
				}
			}
		}
	}
	for minor, gs := range st.GuardianLinks {
		for _, g := range gs {
			if g == p {
				caps["guardian:"+minor] = true
			}
		}
	}
	for id, g := range st.Grants {
		if g.RevokedIn != "" {
			continue
		}
		if issuer, ok := grantIssuerOf(st, id); ok && issuer == p {
			caps["acting_for:"+g.ActingFor] = true
		}
	}
	return caps, true
}

// CapabilitySuperset reports whether actor holds every capability target
// holds at the view (plan 4.5 rule 3).
func CapabilitySuperset(v *View, actor, target string) bool {
	a, ok := capabilities(v, actor)
	if !ok {
		return false
	}
	t, ok := capabilities(v, target)
	if !ok {
		return false
	}
	missing := []string{}
	for c := range t {
		if !a[c] {
			missing = append(missing, c)
		}
	}
	sort.Strings(missing)
	return len(missing) == 0
}
