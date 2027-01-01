package fold

import (
	"fmt"
	"sort"

	"skeinworks/shim/internal/node/entry"
)

// G3-37: concurrent peer recoveries (plan 4.5 rule 6).
//
// Two recovery.bind entries for one target, neither in the other's causal
// past, are both applied and then lock: the target and every candidate
// credential are locked (Contested[target], kind "recovery") until a
// recovery.resolve or recovery.withdraw clears them. There is no earliest
// wins, so every arrival order folds to the same state. The same recoverer
// binding both voids both.
//
// recovery.resolve {target, winner, signers}: winner is a candidate
// credential or "" (none). Accepted resolvers, in preference order:
//  1. an uninvolved independent user of higher rank than every involved one;
//  2. with none, every uninvolved independent peer of the target's rank,
//     jointly (never an empty set);
//  3. with no uninvolved resolver, every involved recoverer jointly;
//  4. the sheet, where the target holds one.
//
// The senior involved recoverer may also resolve alone at any time.
// recovery.withdraw {recovery_id} by an involved recoverer, only while the
// recovery is contested, revokes its candidate and lets the others stand.

const (
	ContestRecovery = "recovery"

	EventRecoveryContested = "peer_recovery.contested"
	EventRecoveryResolved  = "peer_recovery.resolved"
	EventRecoveryWithdrawn = "peer_recovery.withdrawn"
	EventRecoveryVoided    = "peer_recovery.voided"
)

// RecoveryResolveBody is the body of recovery.resolve.
type RecoveryResolveBody struct {
	Target  string   `json:"target"`
	Winner  string   `json:"winner,omitempty"`
	Signers []string `json:"signers"`
}

// RecoveryWithdrawBody is the body of recovery.withdraw.
type RecoveryWithdrawBody struct {
	RecoveryID string `json:"recovery_id"`
}

func init() {
	wrapKind(KindRecoveryBind, rcBind)
	registerKind(KindRecoveryResolve, applyRecoveryResolve)
	registerKind(KindRecoveryWithdraw, applyRecoveryWithdraw)
	RegisterAdmissionCheck(rcAdmission)
}

// rcBindInfo is what a bind entry on record names.
type rcBindInfo struct {
	hash, rid, target, cred, recoverer string
}

func rcBindOf(st *State, hash string) (rcBindInfo, bool) {
	x, ok := track(st).byHash[hash]
	if !ok || x.Kind != KindRecoveryBind {
		return rcBindInfo{}, false
	}
	var b RecoveryBindBody
	if decodeStrict(x.Body, &b) != nil {
		return rcBindInfo{}, false
	}
	info := rcBindInfo{hash: hash, rid: b.RecoveryID, target: b.Target, cred: b.CredentialID}
	if c := st.Credentials[x.Signer.ID]; c != nil && x.Signer.Kind == entry.SignerCredential {
		info.recoverer = c.Principal
	}
	return info, true
}

// rcBinds lists the applied binds of target, sorted by hash.
func rcBinds(st *State, target string) []rcBindInfo {
	var out []rcBindInfo
	for _, a := range st.Annotations {
		if a.Kind != AnnotationRecoveryBind {
			continue
		}
		if info, ok := rcBindOf(st, a.Entry); ok && info.target == target {
			out = append(out, info)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].hash < out[j].hash })
	return out
}

// rcBind applies the bind, then locks it against any concurrent bind of
// the same target that is still standing.
func rcBind(orig kindFunc) kindFunc {
	return func(st *State, e entry.Entry, hash string) ([]Event, error) {
		events, err := orig(st, e, hash)
		if err != nil {
			return nil, err
		}
		me, ok := rcBindOf(st, hash)
		if !ok {
			return events, nil
		}
		deps := depsOf(e)
		rec := st.Contested[me.target]
		if rec != nil && rec.Kind != ContestRecovery {
			rec = nil
		}
		var rivals []rcBindInfo
		for _, o := range rcBinds(st, me.target) {
			if o.hash == hash || st.isAncestor(o.hash, deps) {
				continue
			}
			c := st.Credentials[o.cred]
			if c == nil || c.Status != CredActive {
				continue
			}
			rivals = append(rivals, o)
		}
		if len(rivals) == 0 && rec == nil {
			return events, nil
		}
		// The same recoverer bound twice concurrently: both are void.
		var others []rcBindInfo
		for _, o := range rivals {
			if o.recoverer == me.recoverer {
				st.Credentials[o.cred].Status = CredRevoked
				st.Credentials[me.cred].Status = CredRevoked
				if rec != nil {
					rcDrop(st, rec, o)
				}
				events = append(events, Event{Kind: EventRecoveryVoided, Principal: me.recoverer, Subject: o.cred},
					Event{Kind: EventRecoveryVoided, Principal: me.recoverer, Subject: me.cred})
				continue
			}
			others = append(others, o)
		}
		if st.Credentials[me.cred].Status != CredActive || (len(others) == 0 && rec == nil) {
			if rec != nil && len(rec.Entries) < 2 {
				delete(st.Contested, me.target)
			}
			return events, nil
		}
		if rec == nil {
			rec = &ContestRecord{Kind: ContestRecovery}
			st.Contested[me.target] = rec
		}
		add := func(s *[]string, v string) {
			if !contains(*s, v) {
				*s = append(*s, v)
			}
		}
		for _, o := range append(others, me) {
			add(&rec.Entries, o.hash)
			add(&rec.Locked, o.cred)
		}
		for id, c := range st.Credentials {
			if c.Principal == me.target && c.Status == CredActive {
				add(&rec.Locked, id)
			}
		}
		sort.Strings(rec.Entries)
		sort.Strings(rec.Locked)
		return append(events, Event{Kind: EventRecoveryContested, Principal: me.recoverer, Subject: me.target}), nil
	}
}

// rcDrop removes a bind and its candidate from a recovery contest.
func rcDrop(st *State, rec *ContestRecord, b rcBindInfo) {
	rec.Entries = without(rec.Entries, b.hash)
	rec.Locked = without(rec.Locked, b.cred)
}

func without(s []string, v string) []string {
	out := make([]string, 0, len(s))
	for _, x := range s {
		if x != v {
			out = append(out, x)
		}
	}
	return out
}

// rcAdmission refuses, while a recovery is contested, entries signed by a
// locked credential and changes to the target's rank or credentials.
func rcAdmission(_ *View, st *State, e entry.Entry) error {
	for target, rec := range st.Contested {
		if rec.Kind != ContestRecovery {
			continue
		}
		if e.Signer.Kind == entry.SignerCredential && contains(rec.Locked, e.Signer.ID) {
			return ErrContested
		}
		switch e.Kind {
		case KindCredentialRevoke:
			var b TargetBody
			if decodeStrict(e.Body, &b) == nil && contains(rec.Locked, b.Target) {
				return ErrContested
			}
		case KindRankChange:
			var b RankChangeBody
			if decodeStrict(e.Body, &b) == nil && b.Principal == target {
				return ErrContested
			}
		}
	}
	return nil
}

// rcContest returns the target's recovery contest with its binds, all of
// which must be in the entry's causal past.
func rcContest(st *State, e entry.Entry, target string) (*ContestRecord, []rcBindInfo, error) {
	rec := st.Contested[target]
	if rec == nil || rec.Kind != ContestRecovery {
		return nil, nil, fmt.Errorf("%w: the recovery of %s is not contested", ErrConflict, target)
	}
	deps := depsOf(e)
	var binds []rcBindInfo
	for _, h := range rec.Entries {
		if !st.isAncestor(h, deps) {
			return nil, nil, fmt.Errorf("%w: a contested bind is not in the entry's causal past", ErrConflict)
		}
		b, ok := rcBindOf(st, h)
		if !ok {
			return nil, nil, fmt.Errorf("%w: contested bind not on record", ErrConflict)
		}
		binds = append(binds, b)
	}
	return rec, binds, nil
}

func applyRecoveryResolve(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b RecoveryResolveBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.Target == "" || len(b.Signers) == 0 {
		return nil, fmt.Errorf("%w: a resolve names its target and a non-empty signer set", ErrInvalidBody)
	}
	rec, binds, err := rcContest(st, e, b.Target)
	if err != nil {
		return nil, err
	}
	winnerOK := b.Winner == ""
	var recoverers []string
	for _, x := range binds {
		winnerOK = winnerOK || x.cred == b.Winner
		if !contains(recoverers, x.recoverer) {
			recoverers = append(recoverers, x.recoverer)
		}
	}
	if !winnerOK {
		return nil, fmt.Errorf("%w: the winner is not a contested credential", ErrInvalidBody)
	}
	resolver, err := rcResolver(st, e, b, recoverers)
	if err != nil {
		return nil, err
	}
	for _, x := range binds {
		if c := st.Credentials[x.cred]; c != nil && x.cred != b.Winner {
			c.Status = CredRevoked
		}
	}
	delete(st.Contested, b.Target)
	_ = rec
	return []Event{{Kind: EventRecoveryResolved, Principal: resolver, Subject: b.Target}}, nil
}

// rcResolver checks the resolve's signers against rule 6.
func rcResolver(st *State, e entry.Entry, b RecoveryResolveBody, recoverers []string) (string, error) {
	if b.Target == st.Owner && st.activeSheet() != nil && st.activeSheetSigned(e) {
		return "sheet", nil
	}
	if e.Signer.Kind != entry.SignerCredential {
		return "", fmt.Errorf("%w: a person or the target's sheet resolves", ErrNotAuthorized)
	}
	author, _, err := st.author(e)
	if err != nil {
		return "", err
	}
	signed := map[string]bool{author.ID: true}
	for _, s := range e.Signatures {
		if c := st.Credentials[s.Signer.ID]; s.Signer.Kind == entry.SignerCredential && c != nil && c.Status == CredActive && len(s.Sig) > 0 {
			signed[c.Principal] = true
		}
	}
	if !contains(b.Signers, author.ID) {
		return "", fmt.Errorf("%w: the signer set does not include the entry's signer", ErrNotAuthorized)
	}
	for _, s := range b.Signers {
		if !signed[s] {
			return "", fmt.Errorf("%w: %s is listed but did not sign", ErrNotAuthorized, s)
		}
	}
	v := AtParents(st, e)
	involved := map[string]bool{b.Target: true}
	for _, r := range recoverers {
		involved[r] = true
	}
	// The senior involved recoverer resolves alone at any time.
	if contains(recoverers, author.ID) {
		senior := true
		for _, r := range recoverers {
			if r != author.ID && !Senior(v, author.ID, r) {
				senior = false
			}
		}
		if senior {
			return author.ID, nil
		}
	}
	free := func(id string) bool {
		if involved[id] {
			return false
		}
		for _, r := range recoverers {
			if !Independent(v, id, r) {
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
	var higher []string
	for _, id := range activeAbove(v, func(r string) bool { return rankLevel[r] > top }) {
		if free(id) {
			higher = append(higher, id)
		}
	}
	if len(higher) > 0 {
		if !contains(higher, author.ID) {
			return "", fmt.Errorf("%w: an uninvolved independent user of higher rank resolves", ErrNotAuthorized)
		}
		return author.ID, nil
	}
	tr := RankOf(v, b.Target)
	var peers []string
	for _, id := range activeAbove(v, func(r string) bool { return r == tr }) {
		if free(id) {
			peers = append(peers, id)
		}
	}
	if len(peers) > 0 {
		for _, id := range peers {
			if !signed[id] || !contains(b.Signers, id) {
				return "", fmt.Errorf("%w: every uninvolved independent peer of the target's rank signs jointly", ErrNotAuthorized)
			}
		}
		return author.ID, nil
	}
	for _, r := range recoverers {
		if !signed[r] || !contains(b.Signers, r) {
			return "", fmt.Errorf("%w: with no uninvolved resolver, every involved recoverer signs jointly", ErrNotAuthorized)
		}
	}
	return author.ID, nil
}

func applyRecoveryWithdraw(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b RecoveryWithdrawBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.RecoveryID == "" {
		return nil, fmt.Errorf("%w: a withdrawal names its recovery id", ErrInvalidBody)
	}
	ra, ok := st.recoveryRecord(AnnotationRecoveryBind, b.RecoveryID, depsOf(e))
	if !ok {
		return nil, fmt.Errorf("%w: no bind for this recovery id in the entry's causal past", ErrConflict)
	}
	me, ok := rcBindOf(st, ra.Entry)
	if !ok {
		return nil, fmt.Errorf("%w: bind not on record", ErrConflict)
	}
	rec, _, err := rcContest(st, e, me.target)
	if err != nil {
		return nil, err
	}
	if !contains(rec.Entries, me.hash) {
		return nil, fmt.Errorf("%w: this recovery is not contested", ErrConflict)
	}
	author, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	if author.ID != me.recoverer {
		return nil, fmt.Errorf("%w: only the recoverer withdraws its recovery", ErrNotAuthorized)
	}
	if c := st.Credentials[me.cred]; c != nil {
		c.Status = CredRevoked
	}
	rcDrop(st, rec, me)
	if len(rec.Entries) < 2 {
		delete(st.Contested, me.target)
	}
	return []Event{{Kind: EventRecoveryWithdrawn, Principal: author.ID, Subject: me.cred}}, nil
}
