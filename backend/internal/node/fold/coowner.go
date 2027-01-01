package fold

import (
	"encoding/hex"
	"errors"
	"fmt"
	"sort"

	"skeinworks/shim/internal/node/entry"
)

// G3-32: the staged co-owner and the sheet-retiring entry (plan 4.2 "Who
// holds a sheet" steps 1 to 3).
//
// Step 1: in multi-user mode the sole top admin H, who holds the sheet,
// creates the co-owner with principal.create rank co_owner (D48). The
// creation applies at once, but the principal is stored with rank
// pending_coowner: it acts on nobody (ErrPendingCoowner) and its credentials
// can be approved only by the retiring entry. The two-device onboarding offer
// is a Gate 2 onboarding.offer with device_count 2 (one code per device).
//
// Step 2: the co-owner registers credentials (credential.add, pending) on at
// least two distinct personal devices.
//
// Step 3: H signs one coowner.retire_sheet {coowner, credentials[]} with a
// passkey on H's personal device, and the entry carries a second signature by
// the current sheet (checked the way sheet.go checks a second signature: by
// signer identity and presence; the bytes are the Verifier's). It is accepted
// only if afterwards every top admin holds at least two active credentials on
// distinct personal devices; otherwise it is refused with an explanation and
// the sheet stays valid. Acceptance approves the listed credentials, sets
// their devices personal to the co-owner, releases the holder link
// (Release, G3-30), retires the sheet generation, sets the rank co_owner and
// starts its tenure, all in the same entry. A retired generation is never
// revived. Nothing here reads a clock.

// RankPendingCoowner is the rank of a staged co-owner until the retiring
// entry. It is below every rank (RankAtLeast is false for it), so the
// principal approves, recovers and outranks nothing.
const RankPendingCoowner = "pending_coowner"

// Events of this file.
const (
	EventCoownerStaged    = "coowner.staged"
	EventCoownerActivated = "coowner.activated"
	EventSheetRetired     = "sheet.retired"
	EventCoSheetIssued    = "cosheet.issued"
)

// ErrPendingCoowner refuses anything a pending co-owner signs that acts on
// another principal, and any approval of its credentials other than the
// retiring entry.
var ErrPendingCoowner = errors.New("fold: a pending co-owner acts on nobody until the sheet-retiring entry")

// ErrRetireCredentials refuses a retiring entry after which some top admin
// would not hold two active credentials on distinct personal devices.
var ErrRetireCredentials = fmt.Errorf("%w: every top admin needs two active credentials on distinct personal devices after the retiring entry", ErrConflict)

// CoownerRetireBody is the body of coowner.retire_sheet.
type CoownerRetireBody struct {
	Coowner     string   `json:"coowner"`
	Credentials []string `json:"credentials"`
	// CoownerSheet is the co-owner's own backupKey (G3-FX17, D107): required. The owner's sheet stays active.
	CoownerSheet *SheetSpec `json:"coowner_sheet"`
}

func init() {
	RegisterMultiRule(MultiOwnership, applyOwnershipCreate)
	registerKind(KindCoownerRetire, applyCoownerRetire)
	RegisterAdmissionCheck(pendingCoownerCheck)
}

// topRank reports whether r is a top-admin rank.
func topRank(r string) bool { return r == RankOwner || r == RankCoOwner }

// activeSheet returns the current sheet generation when it is active.
func (st *State) activeSheet() *SheetGeneration {
	g := st.generation(st.Sheet.Generation)
	if g == nil || g.Status != SheetActive {
		return nil
	}
	return g
}

// sheetHolder reports whether p is the sole top admin holding the sheet: the
// owner, a human, no other top admin, and an active sheet generation.
func (st *State) sheetHolder(p *Principal) bool {
	if p == nil || p.ID != st.Owner || p.AccountType != AccountHuman || !topRank(p.Rank) {
		return false
	}
	for id, o := range st.Principals {
		if id != p.ID && topRank(o.Rank) {
			return false
		}
	}
	return st.activeSheet() != nil
}

// applyOwnershipCreate is the multi-mode rule for principal.create of an
// owner or co-owner. Only the staged co-owner by the sheet holder is defined
// here; other ownership creations stay ErrNotYet.
func applyOwnershipCreate(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b PrincipalCreateBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.Rank != RankCoOwner {
		return nil, fmt.Errorf("%w: creating an owner", ErrNotYet)
	}
	author, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	for _, o := range st.Principals {
		if o.Rank == RankPendingCoowner {
			return nil, fmt.Errorf("%w: a staged co-owner is already pending", ErrConflict)
		}
	}
	if !st.sheetHolder(author) {
		return nil, fmt.Errorf("%w: a co-owner is staged only by the sole top admin holding the sheet", ErrNotYet)
	}
	staged := b
	staged.Rank = RankPendingCoowner
	events, err := st.createPrincipal(author.ID, staged, hash)
	if err != nil {
		return nil, err
	}
	return append(events, Event{Kind: EventCoownerStaged, Principal: author.ID, Subject: b.ID}), nil
}

// pendingCoownerOf returns the pending co-owner a credential belongs to, or
// empty.
func (st *State) pendingCoownerOf(cred string) string {
	c := st.Credentials[cred]
	if c == nil {
		return ""
	}
	if p := st.Principals[c.Principal]; p != nil && p.Rank == RankPendingCoowner {
		return p.ID
	}
	return ""
}

// approvalTarget returns the pending entry an approval names, or empty.
func approvalTarget(e entry.Entry) string {
	switch e.Kind {
	case KindCredentialApprove:
		var b TargetBody
		if decodeStrict(e.Body, &b) == nil {
			return b.Target
		}
	case KindPeerApprove:
		var b PeerApproveBody
		if decodeStrict(e.Body, &b) == nil {
			return b.Pending
		}
	}
	return ""
}

// pendingCoownerCheck refuses (1) any entry signed by a pending co-owner's
// credential other than its own credential registration or withdrawal,
// (2) any approval of a pending co-owner's credential (only the retiring
// entry approves those) and (3) a sheet rotation out of a generation a
// co-owner's retiring entry retired.
func pendingCoownerCheck(_ *View, st *State, e entry.Entry) error {
	if e.Signer.Kind == entry.SignerCredential && st.pendingCoownerOf(e.Signer.ID) != "" {
		switch e.Kind {
		case KindCredentialAdd, KindPendingWithdraw:
		default:
			return fmt.Errorf("%w: %s", ErrPendingCoowner, e.Kind)
		}
	}
	if h := approvalTarget(e); h != "" {
		if p := st.Pending[h]; p != nil && p.Kind == KindCredentialAdd && st.pendingCoownerOf(p.Subject) != "" {
			return fmt.Errorf("%w: its credentials are approved only by the sheet-retiring entry", ErrPendingCoowner)
		}
	}
	if e.Kind == KindSheetRotate && st.retiredByCoowner() {
		return fmt.Errorf("%w: the sheet was retired by a co-owner's retiring entry", ErrGenerationRevoked)
	}
	return nil
}

// retiredByCoowner reports whether the current sheet generation was retired
// by a coowner.retire_sheet entry: no rotation brings a sheet back from it
// (a new generation is the sole-again rule's, G3-33).
func (st *State) retiredByCoowner() bool {
	g := st.SheetHistory[genKey(st.Sheet.Generation)]
	if g == nil || g.Status != SheetRetired || g.RetiredIn == "" {
		return false
	}
	x, ok := track(st).byHash[g.RetiredIn]
	return ok && x.Kind == KindCoownerRetire
}

// sheetCoSigned reports whether e carries a signature by the active sheet
// generation g besides its own signer.
func sheetCoSigned(e entry.Entry, g *SheetGeneration) bool {
	if g == nil {
		return false
	}
	want := entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(g.SignPub)}
	for _, s := range e.Signatures {
		if s.Signer == want && len(s.Sig) > 0 {
			return true
		}
	}
	return false
}

// deviceNode returns the node a device id runs on (the id itself when the
// device is not on record yet).
func (st *State) deviceNode(id string) string {
	if d := st.Devices[id]; d != nil && d.Node != "" {
		return d.Node
	}
	return id
}

// personalNodes counts the distinct nodes on which p holds an active
// credential on a device personal to p, plus the extra devices given.
func (st *State) personalNodes(p string, extra []string) int {
	nodes := map[string]bool{}
	for _, c := range st.Credentials {
		if c.Principal != p || c.Status != CredActive || c.Device == "" {
			continue
		}
		d := st.Devices[c.Device]
		if d == nil || d.Tier != devTierPersonal || d.Principal != p || d.Status != "" {
			continue
		}
		nodes[st.deviceNode(c.Device)] = true
	}
	for _, id := range extra {
		nodes[st.deviceNode(id)] = true
	}
	return len(nodes)
}

func applyCoownerRetire(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b CoownerRetireBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	author, cred, err := st.author(e)
	if err != nil {
		return nil, err
	}
	if !st.sheetHolder(author) {
		return nil, fmt.Errorf("%w: only the sole top admin holding the sheet retires it", ErrNotAuthorized)
	}
	if !st.personalOwnerPasskey(cred) {
		return nil, fmt.Errorf("%w: the retiring entry is signed with a passkey on the holder's personal device", ErrNotAuthorized)
	}
	g := st.activeSheet()
	if !sheetCoSigned(e, g) {
		return nil, fmt.Errorf("%w: the retiring entry also carries a signature from the current sheet; a passkey alone cannot retire it", ErrNotAuthorized)
	}
	co := st.Principals[b.Coowner]
	if co == nil || co.Rank != RankPendingCoowner || !st.isAncestor(co.CreatedIn, depsOf(e)) {
		return nil, fmt.Errorf("%w: not a staged co-owner in the entry's causal past", ErrConflict)
	}
	if err := st.validCoSheet(b.CoownerSheet, 1); err != nil {
		return nil, fmt.Errorf("%w: the retiring entry carries the co-owner's own backupKey", err)
	}
	seen := map[string]bool{}
	var devs []string
	for _, id := range b.Credentials {
		c := st.Credentials[id]
		if c == nil || c.Principal != co.ID || c.Status != CredPending || seen[id] {
			return nil, fmt.Errorf("%w: credential %s is not a distinct pending credential of the co-owner", ErrConflict, id)
		}
		seen[id] = true
		p := st.Pending[c.AddedBy]
		if p == nil || p.Kind != KindCredentialAdd || p.Status != PendingOpen || !st.isAncestor(c.AddedBy, depsOf(e)) {
			return nil, fmt.Errorf("%w: credential %s is not pending in the entry's causal past", ErrConflict, id)
		}
		if c.Device == "" {
			return nil, fmt.Errorf("%w: credential %s names no device", ErrInvalidBody, id)
		}
		if other := st.personalHolder(st.deviceNode(c.Device), co.ID); other != nil {
			return nil, fmt.Errorf("%w: device of %s is personal to another principal", ErrConflict, id)
		}
		devs = append(devs, c.Device)
	}
	// The two-credential rule for every top admin after the entry.
	tops := []string{co.ID}
	for id, p := range st.Principals {
		if topRank(p.Rank) {
			tops = append(tops, id)
		}
	}
	sort.Strings(tops)
	for _, id := range tops {
		var extra []string
		if id == co.ID {
			extra = devs
		}
		if n := st.personalNodes(id, extra); n < 2 {
			return nil, fmt.Errorf("%w: %s would hold %d; the sheet stays valid until they do", ErrRetireCredentials, id, n)
		}
	}

	// Accepted: everything in this one entry.
	var events []Event
	for _, id := range b.Credentials {
		c := st.Credentials[id]
		p := st.Pending[c.AddedBy]
		p.Status, p.ResolvedBy = PendingApproved, hash
		c.Status, c.ActivatedBy, c.NotIndependent = CredActive, hash, false
		d := st.Devices[c.Device]
		if d == nil {
			// Bypasses the 3.7 co-signature for exactly these devices.
			d = &Device{ID: c.Device, Node: c.Device, RegisteredIn: hash}
			st.Devices[c.Device] = d
		} else {
			d.PromotedIn = hash
		}
		d.Principal, d.Tier = co.ID, devTierPersonal
		events = append(events, Event{Kind: EventChangeApproved, Principal: author.ID, Subject: c.ID, Device: c.Device})
	}
	if err := Release(st, co.ID, hash); err != nil {
		return nil, err
	}
	st.addCoSheet(co.ID, b.CoownerSheet, hash)
	st.setRank(co, RankCoOwner, hash)
	return append(events,
		Event{Kind: EventCoownerActivated, Principal: author.ID, Subject: co.ID},
		Event{Kind: EventCoSheetIssued, Principal: author.ID, Subject: co.ID},
	), nil
}
