package fold

import (
	"fmt"
	"sort"
	"strings"

	"skeinworks/shim/internal/node/entry"
)

// G3-31: peer approval of pending changes (plan 3.4 "Who may approve,
// structurally", 4.2). In multi-user mode a pending change is approved by a
// peer.approve from an eligible approver: a distinct registered person, not
// the author, never the subject, of rank equal to or above both, with an
// active credential on a personal device of its own, and independent of the
// author (or, except for a creation, the author's strictly higher creator).
// The approval carries a client record from the approver's own personal
// device; one from the author's device, a shared device or no device is
// refused. A change.objection records an objection that blocks an approval
// only when the objector ranks strictly above the approver. With no eligible
// approver at all the author's own passkey applies the change at once, with a
// notice. Nothing here reads a clock: elapsed time never approves anything.

// PeerApproveBody is the body of peer.approve.
type PeerApproveBody struct {
	Pending string `json:"pending"`
}

// ObjectionBody is the body of change.objection.
type ObjectionBody struct {
	Pending string `json:"pending"`
}

// EventApprovalVoid is raised for an approval that a concurrent cleanup voids.
const EventApprovalVoid = "change.approval_void"

// AnnotationObjection records an objection: Subject the pending entry, Entry
// the objection, Reason the objector.
const AnnotationObjection = "objection"

func init() {
	RegisterMultiRule(KindPeerApprove, applyPeerApprove)
	RegisterMultiRule(MultiPeerApproval, applyPeerPending)
	registerKind(KindChangeObjection, func(st *State, e entry.Entry, hash string) ([]Event, error) {
		if !Multi(st) {
			return nil, fmt.Errorf("%w: objections", ErrNotInSoloMode)
		}
		return applyChangeObjection(st, e, hash)
	})
}

// pendingSubject returns the principal a pending change is about (empty for
// none) and the rank the approver must reach on its account.
func pendingSubject(v *View, p *PendingChange) (string, string) {
	st := v.State()
	switch p.Kind {
	case KindCredentialAdd:
		if c, ok := v.Credential(p.Subject); ok {
			return c.Principal, RankOf(v, c.Principal)
		}
		if c := st.Credentials[p.Subject]; c != nil {
			return c.Principal, RankOf(v, c.Principal)
		}
	case KindRankChange:
		return p.Subject, RankOf(v, p.Subject)
	case KindDevicePromote, KindDeviceTierSet:
		if d := st.Devices[p.Subject]; d != nil && d.Principal != "" {
			return d.Principal, RankOf(v, d.Principal)
		}
	case KindPrincipalCreate:
		if e, ok := track(st).byHash[p.Entry]; ok {
			var b PrincipalCreateBody
			if decodeStrict(e.Body, &b) == nil {
				return b.ID, b.Rank
			}
		}
		return p.Subject, ""
	}
	return "", ""
}

// Eligible reports whether approver may approve the pending change at the
// view, and why not.
func Eligible(v *View, approver string, p *PendingChange) (bool, string) {
	if v == nil || p == nil {
		return false, "no view"
	}
	ap, ok := v.Principal(approver)
	if !ok || ap.AccountType != AccountHuman {
		return false, "not a registered person"
	}
	rank := RankOf(v, approver)
	if !RankAtLeast(rank, RankAdult) {
		return false, "below adult rank"
	}
	if approver == p.Author {
		return false, "the author"
	}
	subj, subjRank := pendingSubject(v, p)
	if subj != "" && approver == subj {
		return false, "the subject"
	}
	if !RankAtLeast(rank, RankOf(v, p.Author)) {
		return false, "rank below the author"
	}
	if subjRank != "" && !RankAtLeast(rank, subjRank) {
		return false, "rank below the subject"
	}
	if ok, why := IndependentWhy(v, approver, p.Author); !ok {
		if p.Kind == KindPrincipalCreate || !CreatorOverride(v, approver, p.Author) {
			return false, "not independent of the author: " + strings.Join(why, ", ")
		}
		if !personalCredential(v, approver, p.Author) {
			return false, "no active credential on a personal device of its own"
		}
	}
	return true, ""
}

// anyEligible reports whether anyone at the view may approve p.
func anyEligible(v *View, p *PendingChange) bool {
	st := v.State()
	ids := make([]string, 0, len(st.Principals))
	for id := range st.Principals {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if ok, _ := Eligible(v, id, p); ok {
			return true
		}
	}
	return false
}

// blockingObjection reports whether an objection in the view's past, by a
// person ranked strictly above the approver, blocks the approval.
func blockingObjection(st *State, v *View, approver, pending string) bool {
	for _, a := range st.Annotations {
		if a.Kind != AnnotationObjection || a.Subject != pending || !v.InPast(a.Entry) {
			continue
		}
		if rankLevel[RankOf(v, a.Reason)] > rankLevel[RankOf(v, approver)] {
			return true
		}
	}
	return false
}

func applyPeerApprove(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b PeerApproveBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	p := st.Pending[b.Pending]
	if p == nil {
		return nil, fmt.Errorf("%w: no such pending change", ErrConflict)
	}
	return peerApprove(st, e, hash, p)
}

// peerApprove applies one approval of p by e's author.
func peerApprove(st *State, e entry.Entry, hash string, p *PendingChange) ([]Event, error) {
	approver, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	if err := RequirePersonalDevice(st, e); err != nil {
		return nil, err
	}
	if minorUsedClient(st, e) {
		return nil, fmt.Errorf("%w: an approval from a minor-used device is void", ErrNotAuthorized)
	}
	if p.Status != PendingOpen {
		ended := cleanedUp(p.Status) || (p.Status == PendingCleaned && Multi(st))
		if ended && !st.isAncestor(p.ResolvedBy, depsOf(e)) {
			// A cleanup concurrent with the approval wins: the approval
			// stands as an entry with no effect, exactly as when it applied
			// first and the cleanup undid it.
			return []Event{{Kind: EventApprovalVoid, Principal: approver.ID, Subject: p.Subject}}, nil
		}
		return nil, fmt.Errorf("%w: change is not pending", ErrConflict)
	}
	if !st.isAncestor(p.Entry, depsOf(e)) {
		return nil, fmt.Errorf("%w: the pending change is not in the approval's causal past", ErrConflict)
	}
	v := AtParents(st, e)
	if approver.ID == p.Author {
		if anyEligible(v, p) {
			return nil, fmt.Errorf("%w: an eligible peer exists; the author does not approve its own change", ErrNotAuthorized)
		}
	} else if ok, why := Eligible(v, approver.ID, p); !ok {
		return nil, fmt.Errorf("%w: approver is %s", ErrNotAuthorized, why)
	}
	if blockingObjection(st, v, approver.ID, p.Entry) {
		return nil, fmt.Errorf("%w: an objection by a higher rank blocks this approval", ErrConflict)
	}
	events, err := completePending(st, p, hash)
	if err != nil {
		return nil, err
	}
	return append([]Event{{Kind: EventChangeApproved, Principal: approver.ID, Subject: p.Subject}}, events...), nil
}

// completePending applies an approved pending change; by is the approval.
func completePending(st *State, p *PendingChange, by string) ([]Event, error) {
	switch p.Kind {
	case KindCredentialAdd:
		c := st.Credentials[p.Subject]
		if c == nil || c.Status != CredPending {
			return nil, fmt.Errorf("%w: credential is not pending", ErrConflict)
		}
		p.Status, p.ResolvedBy = PendingApproved, by
		c.Status, c.ActivatedBy = CredActive, by
		return nil, nil
	case KindRankChange:
		return CompleteRankChange(st, p, by)
	case KindModeSwitch:
		if err := CompleteModeSwitch(st, p.Entry, by); err != nil {
			return nil, err
		}
		return []Event{{Kind: EventModeSwitched, Principal: p.Author, Subject: st.Mode}}, nil
	case KindDevicePromote, KindDeviceTierSet:
		e, ok := track(st).byHash[p.Entry]
		if !ok {
			return nil, fmt.Errorf("%w: pending entry not on record", ErrConflict)
		}
		id, tier, err := deviceChange(e)
		if err != nil {
			return nil, err
		}
		events, err := st.changeDeviceTier(id, tier, e, by, p.Author)
		if err != nil {
			return nil, err
		}
		p.Status, p.ResolvedBy = PendingApproved, by
		return events, nil
	case KindQuorumChange:
		e, ok := track(st).byHash[p.Entry]
		if !ok {
			return nil, fmt.Errorf("%w: pending entry not on record", ErrConflict)
		}
		var b QuorumChangeBody
		if err := decodeStrict(e.Body, &b); err != nil {
			return nil, err
		}
		events, err := st.proposeQuorumChange(p.Author, b, p.Entry, CurrentView(st))
		if err != nil {
			return nil, err
		}
		p.Status, p.ResolvedBy = PendingApproved, by
		return events, nil
	case KindPrincipalCreate, KindNodeEnrol:
		e, ok := track(st).byHash[p.Entry]
		if !ok {
			return nil, fmt.Errorf("%w: pending entry not on record", ErrConflict)
		}
		var events []Event
		var err error
		if p.Kind == KindPrincipalCreate {
			var b PrincipalCreateBody
			if err := decodeStrict(e.Body, &b); err != nil {
				return nil, err
			}
			events, err = st.createPrincipal(p.Author, b, by)
		} else {
			var b NodeEnrolBody
			if err := decodeStrict(e.Body, &b); err != nil {
				return nil, err
			}
			events, err = st.enrolNode(p.Author, b, by)
		}
		if err != nil {
			return nil, err
		}
		p.Status, p.ResolvedBy = PendingApproved, by
		return events, nil
	}
	if fn := pendingCompleters[p.Kind]; fn != nil {
		return fn(st, p, by)
	}
	return nil, fmt.Errorf("%w: %s is not approved by a peer", ErrInvalidBody, p.Kind)
}

// pendingCompleters complete the pending kinds that other files register
// (G3-34: an equal-rank credential.revoke).
var pendingCompleters = map[string]func(st *State, p *PendingChange, by string) ([]Event, error){}

// RegisterPendingCompleter registers the completion of an approved pending
// change of kind. Register at init time; a kind is registered once.
func RegisterPendingCompleter(kind string, fn func(st *State, p *PendingChange, by string) ([]Event, error)) {
	if _, dup := pendingCompleters[kind]; dup {
		panic("fold: pending completer registered twice: " + kind)
	}
	pendingCompleters[kind] = fn
}

// applyPeerPending is the multi-user rule behind the Gate 2 refusals of a
// pending-class change: a credential.approve by another person is a peer
// approval; an adult creation or a trusted-node enrolment by anyone but the
// solo owner becomes a pending change, or applies at once with a notice when
// no eligible approver exists.
func applyPeerPending(st *State, e entry.Entry, hash string) ([]Event, error) {
	switch e.Kind {
	case KindCredentialApprove:
		p, err := st.target(e)
		if err != nil {
			return nil, err
		}
		if p.Kind != KindCredentialAdd {
			return nil, fmt.Errorf("%w: not a pending credential", ErrConflict)
		}
		return peerApprove(st, e, hash, p)
	case KindPrincipalCreate, KindNodeEnrol, KindQuorumChange, KindDevicePromote, KindDeviceTierSet:
	default:
		return nil, fmt.Errorf("%w: %s has no peer approval", ErrInvalidBody, e.Kind)
	}
	author, cred, err := st.author(e)
	if err != nil {
		return nil, err
	}
	var subject string
	var now func() ([]Event, error)
	switch e.Kind {
	case KindDevicePromote, KindDeviceTierSet:
		// G3-31c: another person's device; devices.go checked the body.
		id, tier, err := deviceChange(e)
		if err != nil {
			return nil, err
		}
		subject = id
		now = func() ([]Event, error) { return st.changeDeviceTier(id, tier, e, hash, author.ID) }
	case KindQuorumChange:
		// G3-31b: the owner's quorum change, checked before it is pending.
		var b QuorumChangeBody
		if err := decodeStrict(e.Body, &b); err != nil {
			return nil, err
		}
		if _, err := st.checkQuorumChange(b, CurrentView(st)); err != nil {
			return nil, err
		}
		subject = hash
		now = func() ([]Event, error) { return st.proposeQuorumChange(author.ID, b, hash, CurrentView(st)) }
	case KindPrincipalCreate:
		var b PrincipalCreateBody
		if err := decodeStrict(e.Body, &b); err != nil {
			return nil, err
		}
		if _, exists := st.Principals[b.ID]; exists {
			return nil, fmt.Errorf("%w: principal id already exists", ErrConflict)
		}
		subject = b.ID
		now = func() ([]Event, error) { return st.createPrincipal(author.ID, b, hash) }
	default:
		var b NodeEnrolBody
		if err := decodeStrict(e.Body, &b); err != nil {
			return nil, err
		}
		if _, exists := st.Nodes[b.Key]; exists {
			return nil, fmt.Errorf("%w: node already enrolled", ErrConflict)
		}
		subject = b.Key
		now = func() ([]Event, error) { return st.enrolNode(author.ID, b, hash) }
	}
	p := &PendingChange{Entry: hash, Kind: e.Kind, Author: author.ID, AuthorCredential: cred.ID, Subject: subject, Status: PendingOpen}
	if !anyEligible(AtParents(st, e), p) {
		events, err := now()
		if err != nil {
			return nil, err
		}
		return append(events, Event{Kind: EventSoloApplied, Principal: author.ID, Subject: subject}), nil
	}
	st.Pending[hash] = p
	events := []Event{{Kind: EventChangePending, Principal: author.ID, Subject: subject}}
	return append(events, st.enforceCap(author.ID, hash)...), nil
}

func applyChangeObjection(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b ObjectionBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	author, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	if err := RequirePersonalDevice(st, e); err != nil {
		return nil, err
	}
	p := st.Pending[b.Pending]
	if p == nil || p.Status != PendingOpen {
		return nil, fmt.Errorf("%w: change is not pending", ErrConflict)
	}
	if !st.isAncestor(p.Entry, depsOf(e)) {
		return nil, fmt.Errorf("%w: the pending change is not in the objection's causal past", ErrConflict)
	}
	if ok, why := Eligible(AtParents(st, e), author.ID, p); !ok {
		return nil, fmt.Errorf("%w: objector is %s", ErrNotAuthorized, why)
	}
	st.Annotations = append(st.Annotations, AnnotationRecord{Kind: AnnotationObjection, Subject: p.Entry, Entry: hash, Reason: author.ID})
	return []Event{{Kind: EventChangeObjected, Principal: author.ID, Subject: p.Subject}}, nil
}

// cleanupAtAdmission reports whether the approval was admitted at a checkpoint
// that already contains the cleanup (G3-FX9, plan 3.4): the admitting node
// first checkpointed the cleanup no later than the approval. Such an approval
// never counts, even when the cleanup names it as a parent. With no checkpoint
// data, or either entry not yet checkpointed, the rule does not apply.
func cleanupAtAdmission(st *State, approval, cleanup string) bool {
	src := checkpointSourceOf(st)
	if src == nil || approval == "" || cleanup == "" {
		return false
	}
	a, ok := track(st).byHash[approval]
	if !ok || a.Admission == nil {
		return false
	}
	at, ok := src.FirstContaining(a.Admission.Node, approval)
	if !ok {
		return false
	}
	c, ok := src.FirstContaining(a.Admission.Node, cleanup)
	return ok && c <= at
}

// cleanedUp reports whether a pending status ends the change by withdrawal,
// supersession or the cap.
func cleanedUp(status string) bool {
	return status == PendingWithdrawn || status == PendingSuperseded || status == PendingDropped
}

// undoApproved reverses the effect of an approval that a concurrent cleanup
// voids (the cleanup wins): the state ends as if the cleanup had come first
// (multi-user mode; solo mode keeps the Gate 2 path).
func (st *State) undoApproved(p *PendingChange, approval string) {
	switch p.Kind {
	case KindCredentialAdd:
		if c := st.Credentials[p.Subject]; c != nil && c.ActivatedBy == approval {
			c.ActivatedBy = ""
		}
	case KindPrincipalCreate:
		if pr := st.Principals[p.Subject]; pr != nil && pr.CreatedIn == approval {
			delete(st.Principals, p.Subject)
			delete(st.CreatedBy, p.Subject)
		}
	case KindNodeEnrol:
		if n := st.Nodes[p.Subject]; n != nil && n.EnrolledIn == approval {
			delete(st.Nodes, p.Subject)
		}
	case KindRankChange:
		st.undoRank(p, approval)
	case KindModeSwitch:
		if m := lastModeOn(st); m != "" {
			st.Mode = m
		}
	case KindDevicePromote, KindDeviceTierSet:
		st.undoDeviceTier(p, approval)
	case KindQuorumChange:
		// Not yet switched: the change is no longer in force.
		if qc := st.QuorumChange; qc != nil && qc.ChangeHash == p.Entry {
			st.QuorumChange = nil
		}
	}
}

// undoRank puts the subject's rank and tenure back: the rank facts at the
// rank change's parents, and the tenure of the last other applied rank entry
// for the subject.
func (st *State) undoRank(p *PendingChange, approval string) {
	tr := track(st)
	e, ok := tr.byHash[p.Entry]
	pr := st.Principals[p.Subject]
	if !ok || pr == nil {
		return
	}
	v := AtParents(st, e)
	prevRank := pr.Rank
	if old, ok := v.Principal(p.Subject); ok {
		prevRank = old.Rank
	}
	r, hadRank := v.Rank(p.Subject)
	if r == "" {
		r, hadRank = prevRank, false
	}
	best, bestPos := "", uint64(0)
	consider := func(h string) {
		if h == approval || h == "" {
			return
		}
		if pos, ok := st.PosOf(h); ok && (best == "" || pos > bestPos) {
			best, bestPos = h, pos
		}
	}
	for h, x := range tr.byHash {
		if x.Kind != KindRankChange {
			continue
		}
		var b RankChangeBody
		if decodeStrict(x.Body, &b) != nil || b.Principal != p.Subject {
			continue
		}
		if q := st.Pending[h]; q != nil {
			if q.Status == PendingApproved {
				consider(q.ResolvedBy)
			}
			continue
		}
		if _, bad := st.Rejected[h]; !bad {
			consider(h)
		}
	}
	// The rank maps are written through ranks.go's setRank only.
	st.setRank(pr, r, best)
	pr.Rank = prevRank
	if !hadRank {
		delete(st.Ranks, p.Subject)
	}
	if best == "" {
		delete(st.Tenure, p.Subject)
	}
}

// lastModeOn returns the multi-user mode of the last applied switch to
// multi-user mode.
func lastModeOn(st *State) string {
	mode, at := "", uint64(0)
	for h, x := range track(st).byHash {
		if x.Kind != KindModeSwitch {
			continue
		}
		var b ModeSwitchBody
		if decodeStrict(x.Body, &b) != nil || b.Mode != ModeMulti {
			continue
		}
		if _, bad := st.Rejected[h]; bad {
			continue
		}
		if pos, ok := st.PosOf(h); ok && (mode == "" || pos > at) {
			mode, at = ModeMulti+"/"+b.Template, pos
		}
	}
	return mode
}

// deviceChange returns the device and target tier of a pending device.promote
// or device.tier_set.
func deviceChange(e entry.Entry) (string, string, error) {
	if e.Kind == KindDevicePromote {
		var b DevicePromoteBody
		if err := decodeStrict(e.Body, &b); err != nil {
			return "", "", err
		}
		return b.Device, devTierPersonal, nil
	}
	var b DeviceTierSetBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return "", "", err
	}
	return b.Device, b.Tier, nil
}

// undoDeviceTier puts a device back after a concurrent cleanup voids the
// approval of its tier change: the other tier, the previous tier change and
// the node tier at the pending change's parents.
func (st *State) undoDeviceTier(p *PendingChange, approval string) {
	d := st.Devices[p.Subject]
	if d == nil || d.PromotedIn != approval {
		return
	}
	prev := devTierPersonal
	if d.Tier == devTierPersonal {
		prev = devTierShared
	}
	d.Tier, d.PromotedIn = prev, st.prevTierChange(d.ID, approval)
	e, ok := track(st).byHash[p.Entry]
	if !ok {
		return
	}
	n := st.Nodes[d.Node]
	if n == nil {
		return
	}
	if old, ok := AtParents(st, e).Node(d.Node); ok {
		n.Tier = old.Tier
	} else if n.Key == "" && n.EnrolledIn == "" {
		delete(st.Nodes, d.Node)
	}
}

// minorUsedClient reports whether the entry was countersigned from a
// minor-used device: by the client record's tier or the registry tag.
func minorUsedClient(st *State, e entry.Entry) bool {
	r, err := clientRecordFrom(e)
	if err != nil || r == nil {
		return false
	}
	if r.Tier == TagMinorUsed {
		return true
	}
	d := st.Devices[r.ClientNode]
	return d != nil && d.Tag == TagMinorUsed
}
