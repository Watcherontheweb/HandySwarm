package fold

import (
	"errors"
	"fmt"
	"sort"

	"skeinworks/shim/internal/node/entry"
)

// Credential and pending-change kinds (plan 3.4, Gate 2 solo mode).
const (
	KindCredentialAdd     = "credential.add"
	KindCredentialApprove = "credential.approve"
	KindCredentialDecline = "credential.decline"
	KindCredentialRevoke  = "credential.revoke"
	KindPendingWithdraw   = "pending.withdraw"
	KindPendingSupersede  = "pending.supersede"
	KindPendingCleanup    = "pending.cleanup"

	// Power-reducing grant kinds, reserved here (Gate 5); a pending credential
	// may sign them.
	KindGrantReduce = "grant.reduce"
	KindGrantRevoke = "grant.revoke"

	// Non-entry capabilities checked with CanSign.
	CapSignIn       = "sign_in"
	CapContentWrite = "content.write"
	CapSessionCert  = "session.certificate"
)

// multiUserKinds are refused in solo mode with ErrNotInSoloMode (Gate 2's
// ErrNotInGate2) and handed to their registered rule in multi-user mode
// (G3-28). mode.switch is registered in modes.go.
var multiUserKinds = []string{"rank.change", "peer.approve"}

// Events raised by this file. None carries key material.
const (
	EventCredentialAdded   = "credential.added"
	EventCredentialRevoked = "credential.revoked"
	EventChangePending     = "change.pending"
	EventChangeApproved    = "change.approved"
	EventChangeObjected    = "change.objected"
	EventChangeWithdrawn   = "change.withdrawn"
	EventChangeSuperseded  = "change.superseded"
	EventChangeCleaned     = "change.cleaned"
	EventChangeDropped     = "change.dropped"
)

// ErrLastCredential refuses a revocation that would leave a principal with no
// active credential and no sheet.
var ErrLastCredential = errors.New("fold: would leave the principal with no active credential and no sheet")

// defaultPendingCap applies when the genesis policy carries no cap.
const defaultPendingCap = 20

// CredentialAddBody is the body of credential.add. The entry is signed by the
// new credential's own key (the registration ceremony) and by nothing else.
type CredentialAddBody struct {
	Principal        string `json:"principal"`
	CredentialID     string `json:"credential_id"`
	PubCOSE          []byte `json:"pub_cose"`
	Alg              int    `json:"alg"`
	Device           string `json:"device"`
	AuthorPendingSeq uint64 `json:"author_pending_seq"`
}

// TargetBody names the target of approve, decline, withdraw, cleanup (a
// pending entry hash) or revoke (a credential id).
type TargetBody struct {
	Target string `json:"target"`
}

// SupersedeBody replaces one pending change of an author by another.
type SupersedeBody struct {
	Old string `json:"old"`
	New string `json:"new"`
}

var pendingAllowed = map[string]bool{
	CapSignIn:       true,
	CapContentWrite: true,
	CapSessionCert:  true,
	KindGrantReduce: true,
	KindGrantRevoke: true,
}

// CanSign reports whether a credential may sign the given entry kind or use
// the given capability. An active credential may sign anything its principal
// may; a pending one may only sign in, write content, sign session
// certificates and sign power-reducing grant entries; a revoked one nothing.
func CanSign(c *Credential, kind string) bool {
	if c == nil {
		return false
	}
	switch c.Status {
	case CredActive:
		return true
	case CredPending:
		return pendingAllowed[kind]
	}
	return false
}

func init() {
	registerKind(KindCredentialAdd, applyCredentialAdd)
	registerKind(KindCredentialApprove, applyCredentialApprove)
	registerKind(KindCredentialDecline, applyCredentialDecline)
	registerKind(KindCredentialRevoke, applyCredentialRevoke)
	registerKind(KindPendingWithdraw, applyPendingWithdraw)
	registerKind(KindPendingSupersede, applyPendingSupersede)
	registerKind(KindPendingCleanup, applyPendingCleanup)
	for _, k := range multiUserKinds {
		k := k
		registerKind(k, func(st *State, e entry.Entry, hash string) ([]Event, error) {
			return passMulti(st, k, e, hash, k)
		})
	}
}

func validAlg(a int) bool { return a == -7 || a == -8 || a == -257 }

func applyCredentialAdd(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b CredentialAddBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if hasNodeSignature(e) {
		return applyInitialOwnerCredential(st, e, hash, b)
	}
	self := entry.Signer{Kind: entry.SignerCredential, ID: b.CredentialID}
	if b.CredentialID == "" || e.Signer != self {
		return nil, fmt.Errorf("%w: credential.add is signed by the new credential itself", ErrNotAuthorized)
	}
	for _, s := range e.Signatures {
		if s.Signer != self {
			return nil, fmt.Errorf("%w: credential.add carries a signature by another key", ErrNotAuthorized)
		}
	}
	if len(b.PubCOSE) == 0 || !validAlg(b.Alg) {
		return nil, fmt.Errorf("%w: credential key or algorithm", ErrInvalidBody)
	}
	p := st.Principals[b.Principal]
	if p == nil || (p.CreatedIn != st.Genesis && !st.isAncestor(p.CreatedIn, depsOf(e))) {
		return nil, fmt.Errorf("%w: unknown principal", ErrNotAuthorized)
	}
	if _, exists := st.Credentials[b.CredentialID]; exists {
		return nil, fmt.Errorf("%w: credential id already exists", ErrConflict)
	}
	st.Credentials[b.CredentialID] = &Credential{
		ID: b.CredentialID, Principal: p.ID, PubCOSE: b.PubCOSE, Alg: b.Alg, Device: b.Device,
		Status: CredPending, AddedBy: hash,
	}
	st.Pending[hash] = &PendingChange{
		Entry: hash, Kind: KindCredentialAdd, Author: p.ID, AuthorCredential: b.CredentialID,
		AuthorPendingSeq: b.AuthorPendingSeq, Subject: b.CredentialID, Status: PendingOpen,
	}
	events := []Event{
		{Kind: EventCredentialAdded, Principal: p.ID, Subject: b.CredentialID, Device: b.Device},
		{Kind: EventChangePending, Principal: p.ID, Subject: b.CredentialID, Device: b.Device},
	}
	return append(events, st.enforceCap(p.ID, hash)...), nil
}

// enforceCap drops an author's surplus open pending changes, oldest first by
// (author_pending_seq, entry hash), while there are more than the policy cap.
// Dropping only removes power: a dropped credential is never usable.
func (st *State) enforceCap(author, by string) []Event {
	limit := st.Policy.PendingCap
	if limit <= 0 {
		limit = defaultPendingCap
	}
	var open []*PendingChange
	for _, p := range st.Pending {
		if p.Author == author && p.Status == PendingOpen {
			open = append(open, p)
		}
	}
	if len(open) <= limit {
		return nil
	}
	sort.Slice(open, func(i, j int) bool {
		if open[i].AuthorPendingSeq != open[j].AuthorPendingSeq {
			return open[i].AuthorPendingSeq < open[j].AuthorPendingSeq
		}
		return open[i].Entry < open[j].Entry
	})
	var events []Event
	for _, p := range open[:len(open)-limit] {
		st.endPending(p, PendingDropped, by)
		events = append(events, Event{Kind: EventChangeDropped, Principal: author, Subject: p.Subject, Device: st.deviceOf(p.Subject)})
	}
	return events
}

func (st *State) deviceOf(credID string) string {
	if c := st.Credentials[credID]; c != nil {
		return c.Device
	}
	return ""
}

// endPending ends a pending change without approval; a credential it would
// have added never becomes usable.
func (st *State) endPending(p *PendingChange, status, by string) {
	if p.Status == PendingApproved && status != PendingApproved && Multi(st) {
		// A cleanup concurrent with the approval wins (G3-31).
		st.undoApproved(p, p.ResolvedBy)
	}
	p.Status = status
	p.ResolvedBy = by
	if p.Kind == KindCredentialAdd {
		if c := st.Credentials[p.Subject]; c != nil {
			c.Status = CredRevoked
		}
	}
}

// target loads the pending change named by a TargetBody.
func (st *State) target(e entry.Entry) (*PendingChange, error) {
	var b TargetBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	p := st.Pending[b.Target]
	if p == nil {
		return nil, fmt.Errorf("%w: no such pending change", ErrConflict)
	}
	return p, nil
}

// reducible reports whether a pending change can still be ended by its author
// with an entry whose parents are deps: it is open, or it was approved by an
// approval that is not in the entry's causal past (concurrent: the reduction
// wins and the approval is void).
func (st *State) reducible(p *PendingChange, deps []string, hash string) bool {
	switch p.Status {
	case PendingOpen:
		return true
	case PendingApproved:
		return !st.isAncestor(p.ResolvedBy, deps) || cleanupAtAdmission(st, p.ResolvedBy, hash)
	}
	return false
}

func applyCredentialApprove(st *State, e entry.Entry, hash string) ([]Event, error) {
	p, err := st.target(e)
	if err != nil {
		return nil, err
	}
	author, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	if author.ID != p.Author {
		return passMulti(st, MultiPeerApproval, e, hash, "approval by another person")
	}
	if p.Status != PendingOpen || p.Kind != KindCredentialAdd {
		return nil, fmt.Errorf("%w: change is not pending", ErrConflict)
	}
	if !st.isAncestor(p.Entry, depsOf(e)) {
		return nil, fmt.Errorf("%w: the pending change is not in the approval's causal past", ErrConflict)
	}
	if Multi(st) && anyEligible(AtParents(st, e), p) {
		// G3-31: with an eligible peer the author's own passkey does not
		// approve; peer.approve does.
		return nil, fmt.Errorf("%w: an eligible peer exists; the author does not approve its own change", ErrNotAuthorized)
	}
	c := st.Credentials[p.Subject]
	if c == nil || c.Status != CredPending {
		return nil, fmt.Errorf("%w: credential is not pending", ErrConflict)
	}
	p.Status = PendingApproved
	p.ResolvedBy = hash
	c.Status = CredActive
	c.ActivatedBy = hash
	return []Event{{Kind: EventChangeApproved, Principal: author.ID, Subject: c.ID, Device: c.Device}}, nil
}

func applyCredentialDecline(st *State, e entry.Entry, hash string) ([]Event, error) {
	p, err := st.target(e)
	if err != nil {
		return nil, err
	}
	author, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	if !st.CanApprove(author.ID) {
		return nil, fmt.Errorf("%w: only an eligible approver may object", ErrNotAuthorized)
	}
	if p.Status != PendingOpen {
		return nil, fmt.Errorf("%w: change is not pending", ErrConflict)
	}
	return []Event{{Kind: EventChangeObjected, Principal: author.ID, Subject: p.Subject, Device: st.deviceOf(p.Subject)}}, nil
}

func applyPendingWithdraw(st *State, e entry.Entry, hash string) ([]Event, error) {
	p, err := st.target(e)
	if err != nil {
		return nil, err
	}
	author, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	if author.ID != p.Author {
		return nil, fmt.Errorf("%w: only the author may withdraw", ErrNotAuthorized)
	}
	if !st.reducible(p, depsOf(e), hash) {
		return nil, fmt.Errorf("%w: change is not pending", ErrConflict)
	}
	st.endPending(p, PendingWithdrawn, hash)
	return []Event{{Kind: EventChangeWithdrawn, Principal: author.ID, Subject: p.Subject, Device: st.deviceOf(p.Subject)}}, nil
}

func applyPendingSupersede(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b SupersedeBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	author, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	old, repl := st.Pending[b.Old], st.Pending[b.New]
	if old == nil || repl == nil || b.Old == b.New {
		return nil, fmt.Errorf("%w: supersede needs two different pending changes", ErrConflict)
	}
	if old.Author != author.ID || repl.Author != author.ID {
		return nil, fmt.Errorf("%w: only the author may supersede", ErrNotAuthorized)
	}
	if repl.Status != PendingOpen || !st.reducible(old, depsOf(e), hash) {
		return nil, fmt.Errorf("%w: change is not pending", ErrConflict)
	}
	st.endPending(old, PendingSuperseded, hash)
	return []Event{{Kind: EventChangeSuperseded, Principal: author.ID, Subject: old.Subject, Device: st.deviceOf(old.Subject)}}, nil
}

func applyPendingCleanup(st *State, e entry.Entry, hash string) ([]Event, error) {
	p, err := st.target(e)
	if err != nil {
		return nil, err
	}
	author, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	if author.ID != p.Author {
		return nil, fmt.Errorf("%w: only the author may clean up", ErrNotAuthorized)
	}
	switch p.Status {
	case PendingWithdrawn, PendingSuperseded, PendingDropped:
	default:
		return nil, fmt.Errorf("%w: only withdrawn, superseded or over-cap changes are cleaned up", ErrConflict)
	}
	p.Status = PendingCleaned
	if !Multi(st) {
		p.ResolvedBy = hash
	}
	// G3-FX10: in multi mode ResolvedBy keeps the entry that ended the change
	// (withdrawal, supersession or cap), so an approval concurrent with it
	// resolves the same whether or not the cleanup is folded yet.
	return []Event{{Kind: EventChangeCleaned, Principal: author.ID, Subject: p.Subject}}, nil
}

// holdsSheet reports whether a principal holds the sheet: in solo mode, the
// owner.
func (st *State) holdsSheet(principal string) bool {
	return st.Mode == "solo" && principal == st.Owner
}

// otherAdminHoldsTwo reports whether another top-rank human admin holds active credentials on two distinct personal nodes.
func (st *State) otherAdminHoldsTwo(self string) bool {
	for id, p := range st.Principals {
		if id != self && soleTopRank(p) && st.personalNodes(id, nil) >= 2 {
			return true
		}
	}
	return false
}

func applyCredentialRevoke(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b TargetBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	author, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	c := st.Credentials[b.Target]
	if c == nil {
		return nil, fmt.Errorf("%w: no such credential", ErrConflict)
	}
	if c.Principal != author.ID {
		return passMulti(st, MultiOtherPerson, e, hash, "revoking another person's credential")
	}
	if c.Status != CredActive {
		return nil, fmt.Errorf("%w: only an active credential is revoked (withdraw a pending one)", ErrConflict)
	}
	others := 0
	for _, o := range st.Credentials {
		if o.ID != c.ID && o.Principal == c.Principal && o.Status == CredActive {
			others++
		}
	}
	if others == 0 && !st.holdsSheet(c.Principal) {
		return nil, ErrLastCredential
	}
	// G3-FX22 (trace G9): a top admin in multi mode does not drop from two personal nodes to one by revoking a
	// passkey, unless another top admin still holds two. This limits passkeys only.
	if Multi(st) && soleTopRank(author) && st.personalNodes(author.ID, nil) >= 2 {
		c.Status = CredRevoked
		down := st.personalNodes(author.ID, nil) < 2
		c.Status = CredActive
		if down && !st.otherAdminHoldsTwo(author.ID) {
			return nil, fmt.Errorf("%w: revoking this passkey would leave you on one device and no other admin holds two", ErrRetireCredentials)
		}
	}
	c.Status = CredRevoked
	return []Event{{Kind: EventCredentialRevoked, Principal: author.ID, Subject: c.ID, Device: c.Device}}, nil
}
