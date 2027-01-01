package fold

// The sole-again rules (plan 4.2, G3-33): no fold state ever has a top-rank
// user with neither a sheet nor an independent peer.
//
// (a) The holder's own entry that removes the last peer or revokes its last
// credential is valid with one active credential (the two-credential rule
// stays for rotating the sheet only) and must carry the new sheet
// generation's public key and wraps; the fold only checks that the entry
// carries new_sheet.
// (b) Any entry by another author that would leave a top-rank user without an
// independent peer, including a peer's own departure, is pending until that
// user's approval entry carries a new generation; its author may withdraw it.
// (c) Concurrent entries that together remove the last peer without a
// generation: the one with the higher entry_hash is void for that effect. An
// entry with a single effect is voided whole.

import (
	"fmt"
	"sort"

	"skeinworks/shim/internal/node/entry"
)

// Entry kinds of this file.
const (
	KindPeerRemove  = "peer.remove"
	KindPeerDepart  = "peer.depart"
	KindSoleApprove = "sole.approve"
)

// Events raised by this file. None carries key material.
const (
	EventPeerRemoved  = "peer.removed"
	EventPeerDeparted = "peer.departed"
	EventSoleApproved = "sole.approved"
)

// Annotation kinds recorded by this file.
const (
	AnnotationPeerRemoved  = "peer_removed"
	AnnotationPeerDeparted = "peer_departed"
)

// Refusals of the sole-again rules.
var (
	// ErrSoleAgainNeedsGeneration refuses a removal that would leave a
	// top-rank user without an independent peer and carries no new sheet.
	ErrSoleAgainNeedsGeneration = fmt.Errorf("%w: removing the last peer needs the new sheet generation", ErrConflict)
	// ErrSoleAgainNotHolder refuses an approval by someone other than the
	// affected user.
	ErrSoleAgainNotHolder = fmt.Errorf("%w: only the affected user may approve", ErrNotAuthorized)
	// ErrSoleAgainNoPeer refuses a removal of a principal that is not a peer.
	ErrSoleAgainNoPeer = fmt.Errorf("%w: the target is not a peer", ErrConflict)
)

// PeerRemoveBody is the body of peer.remove: the peer the holder removes and,
// when the removal leaves the holder without an independent peer, the new
// sheet generation the holder carries.
type PeerRemoveBody struct {
	Peer     string     `json:"peer"`
	NewSheet *SheetSpec `json:"new_sheet,omitempty"`
}

// PeerDepartBody is the body of peer.depart: a peer's own departure.
type PeerDepartBody struct {
	Note string `json:"note,omitempty"`
}

// SoleApproveBody is the body of sole.approve: the pending change the affected
// user approves and the new sheet generation the approval carries.
type SoleApproveBody struct {
	Target   string     `json:"target"`
	NewSheet *SheetSpec `json:"new_sheet"`
}

func init() {
	registerKind(KindPeerRemove, applyPeerRemove)
	registerKind(KindPeerDepart, applyPeerDepart)
	registerKind(KindSoleApprove, applySoleApprove)
}

// soleTopRank reports whether p is a top-rank user: owner or co-owner. It is
// named apart from the topRank helper of coowner.go, which answers the same
// question for a principal id.
func soleTopRank(p *Principal) bool {
	return p != nil && p.AccountType == AccountHuman &&
		(p.Rank == RankOwner || p.Rank == RankCoOwner)
}

// activeCredentials counts the active credentials of a principal.
func activeCredentials(st *State, principal string) int {
	n := 0
	for _, c := range st.Credentials {
		if c.Principal == principal && c.Status == CredActive {
			n++
		}
	}
	return n
}

// AnnotationSoleSheet records that a user holds the sheet generation issued by a sole-again entry, so that user needs
// no independent peer.
const AnnotationSoleSheet = "sole_sheet"

// hasIndependentPeer reports whether p has another top-rank co-owner that is an independent peer of p: not created by
// p, not the sheet holder, with an active credential. A principal named in gone is treated as already removed.
func hasIndependentPeer(st *State, p string, gone string) bool {
	for id, u := range st.Principals {
		if id == p || id == gone || !soleTopRank(u) {
			continue
		}
		if u.CreatedBy == p || id == st.Owner {
			continue
		}
		if activeCredentials(st, id) > 0 {
			return true
		}
	}
	return false
}

// holdsSheet reports whether p holds the recovery sheet: the owner, or a user a sole-again entry issued a generation to.
func holdsSheet(st *State, p string) bool {
	if st.activeCoSheet(p) != nil {
		return true
	}
	if p == st.Owner && st.activeSheet() != nil {
		return true
	}
	if st.holdsSheet(p) {
		return true
	}
	for _, a := range st.Annotations {
		if a.Kind == AnnotationSoleSheet && a.Subject == p {
			return true
		}
	}
	return false
}

// affectedBy lists, sorted, every top-rank user that removing gone would leave with neither the sheet nor an
// independent peer. The owner is affected when gone is the last active co-owner: the holder is left with no peer.
func affectedBy(st *State, gone string) []string {
	var out []string
	others := 0
	for id, u := range st.Principals {
		if id == gone || !soleTopRank(u) || id == st.Owner || activeCredentials(st, id) == 0 {
			continue
		}
		others++
		if !holdsSheet(st, id) && !hasIndependentPeer(st, id, gone) {
			out = append(out, id)
		}
	}
	if others == 0 && gone != st.Owner {
		if g := st.Principals[gone]; g != nil && soleTopRank(g) {
			out = append(out, st.Owner)
		}
	}
	sort.Strings(out)
	return out
}

// issueSheet records that the users in who now hold the new generation.
func issueSheet(st *State, who []string, hash string) {
	for _, u := range who {
		if u == st.Owner {
			continue
		}
		st.Annotations = append(st.Annotations, AnnotationRecord{Kind: AnnotationSoleSheet, Subject: u, Entry: hash})
	}
}

// NeitherSheetNorPeer lists, sorted, every active top-rank user of st that has neither the sheet nor an independent
// peer. It is the invariant check helper of this slice: it must return nothing after every applied entry.
func NeitherSheetNorPeer(st *State) []string {
	var out []string
	for id, p := range st.Principals {
		if !soleTopRank(p) || activeCredentials(st, id) == 0 || holdsSheet(st, id) {
			continue
		}
		if !hasIndependentPeer(st, id, "") {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// WouldLeaveWithoutPeer lists, sorted, every top-rank user that applying e would leave with neither the sheet nor an
// independent peer. The view is the causal view at the entry's admitted parents.
func WouldLeaveWithoutPeer(view *View, e entry.Entry) []string {
	st := view.State()
	switch e.Kind {
	case KindPeerRemove:
		var b PeerRemoveBody
		if err := decodeStrict(e.Body, &b); err != nil {
			return nil
		}
		return affectedBy(st, b.Peer)
	case KindPeerDepart:
		var b PeerDepartBody
		if err := decodeStrict(e.Body, &b); err != nil {
			return nil
		}
		author, _, err := st.author(e)
		if err != nil {
			return nil
		}
		return affectedBy(st, author.ID)
	}
	return nil
}

// revokeAll marks every active credential of principal revoked, by entry in.
func revokeAll(st *State, principal, in string) {
	st.endCoSheets(principal, in)
	for _, c := range st.Credentials {
		if c.Principal == principal && c.Status == CredActive {
			c.Status = CredRevoked
		}
	}
}

// applyPeerRemove is rule (a): the holder's own removal of a peer. It is valid
// with one active credential and, when it leaves the holder without an
// independent peer, must carry the new sheet generation.
func applyPeerRemove(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b PeerRemoveBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	author, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	target := st.Principals[b.Peer]
	if target == nil || !soleTopRank(target) {
		return nil, ErrSoleAgainNoPeer
	}
	if b.Peer == author.ID {
		return nil, fmt.Errorf("%w: a holder does not remove itself", ErrInvalidBody)
	}
	// G3-FX15: only a human top-rank user at or above the target's rank may remove a peer, and nobody removes the
	// owner (the owner leaves only by peer.depart).
	if !soleTopRank(author) || !RankAtLeast(author.Rank, target.Rank) || target.ID == st.Owner {
		return nil, fmt.Errorf("%w: peer.remove needs a human owner or co-owner at or above the target's rank", ErrNotAuthorized)
	}
	affected := affectedBy(st, b.Peer)
	if len(affected) > 1 {
		return nil, fmt.Errorf("%w: the removal would need a backupKey for more than one user; remove them in separate entries", ErrInvalidBody)
	}
	needsGeneration := len(affected) > 0
	if needsGeneration {
		if b.NewSheet == nil {
			return nil, ErrSoleAgainNeedsGeneration
		}
		if err := st.validNextSheet(b.NewSheet); err != nil {
			return nil, err
		}
	}
	revokeAll(st, b.Peer, hash)
	st.Annotations = append(st.Annotations, AnnotationRecord{
		Kind: AnnotationPeerRemoved, Subject: b.Peer, Entry: hash,
	})
	if b.NewSheet != nil {
		st.advanceSheet(b.NewSheet, SheetRevoked, hash)
		issueSheet(st, affected, hash)
		if len(affected) == 1 {
			st.setSheetHolder(b.NewSheet.Generation, affected[0])
		}
	}
	return []Event{{Kind: EventPeerRemoved, Principal: author.ID, Subject: b.Peer}}, nil
}

// applyPeerDepart is rule (b): a peer's own departure. When it would leave a
// top-rank user without an independent peer, it is pending until that user's
// approval entry carries a new generation; otherwise it applies at once.
func applyPeerDepart(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b PeerDepartBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	author, cred, err := st.author(e)
	if err != nil {
		return nil, err
	}
	if !soleTopRank(author) {
		return nil, fmt.Errorf("%w: only a top-rank peer may depart", ErrNotAuthorized)
	}
	affected := affectedBy(st, author.ID)
	if len(affected) == 0 {
		revokeAll(st, author.ID, hash)
		st.Annotations = append(st.Annotations, AnnotationRecord{
			Kind: AnnotationPeerDeparted, Subject: author.ID, Entry: hash,
		})
		return []Event{{Kind: EventPeerDeparted, Principal: author.ID, Subject: author.ID}}, nil
	}
	// Pending until the affected user approves with a new generation.
	st.Pending[hash] = &PendingChange{
		Entry: hash, Kind: KindPeerDepart, Author: author.ID,
		AuthorCredential: cred.ID, Subject: affected[0], Status: PendingOpen,
	}
	return []Event{{Kind: EventChangePending, Principal: author.ID, Subject: affected[0]}}, nil
}

// applySoleApprove completes a pending departure: the affected user's approval
// entry must carry the new sheet generation.
func applySoleApprove(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b SoleApproveBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	author, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	p := st.Pending[b.Target]
	if p == nil || p.Kind != KindPeerDepart {
		return nil, fmt.Errorf("%w: no such pending departure", ErrConflict)
	}
	if p.Status != PendingOpen {
		return nil, fmt.Errorf("%w: change is not pending", ErrConflict)
	}
	if author.ID != p.Subject || !soleTopRank(author) {
		return nil, ErrSoleAgainNotHolder
	}
	if b.NewSheet == nil {
		return nil, ErrSoleAgainNeedsGeneration
	}
	if err := st.validNextSheet(b.NewSheet); err != nil {
		return nil, err
	}
	if !st.isAncestor(p.Entry, depsOf(e)) {
		return nil, fmt.Errorf("%w: the pending change is not in the approval's causal past", ErrConflict)
	}
	revokeAll(st, p.Author, hash)
	st.Annotations = append(st.Annotations, AnnotationRecord{
		Kind: AnnotationPeerDeparted, Subject: p.Author, Entry: hash,
	})
	st.advanceSheet(b.NewSheet, SheetRevoked, hash)
	issueSheet(st, []string{author.ID}, hash)
	st.setSheetHolder(b.NewSheet.Generation, author.ID)
	p.Status = PendingApproved
	p.ResolvedBy = hash
	return []Event{{Kind: EventSoleApproved, Principal: author.ID, Subject: p.Author}}, nil
}
