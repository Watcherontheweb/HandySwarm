package fold

// G3-22: the general revocation conflict rules over the causal view (plan
// 4.5 rules 1, 2 and 4) and causal retirement (the Gate 2 TODO in fold.go).
//
// Rule 1. When a revocation of signer X applies (credential.revoke of a
// credential, session.revoke of a session key, node.reenrol retiring a node
// key), every applied entry signed by X that is not in the revocation's
// causal past is void: it is refused (ErrVoided) and recorded once as an
// annotation {void, entry, by}. Causal retirement adds every applied entry
// ADMITTED by the retired node that is not in the re-enrolment's causal past.
// Because those entries were already applied in canonical order, the fold is
// redone in place from genesis without them (refold below); every node and
// every rebuild takes the same path, so the result stays a function of the
// log.
//
// Rule 2. A grant, approval or quorum.ack concurrent with a revocation of its
// signer does not count: before the revocation in fold order it is voided by
// rule 1; after it, the author check (credentials) or the retired-signer
// check below (node keys) refuses it. A child grant concurrent with the
// revocation of its parent grant loses: it is revoked by the same entry and
// annotated.
//
// Rule 4. Two credentials of one person revoking each other concurrently are
// both suspended (CredSuspended: neither can sign). credential.unsuspend
// {target} clears one: signed by an active (so uninvolved) credential of the
// same person it restores the target; signed by the active sheet it restores
// the target and revokes the other credential of the conflict: the sheet wins
// outright. Peer recovery (G3-35) adds the third way later.
//
// Quarantine keeps the Gate 2 ruling: judged in canonical fold order, no
// retroactive refold.
//
// This file owns no other kind's code: it wraps the registered kind functions
// of credential.revoke, session.revoke, node.reenrol and grant.revoke at init
// (their files sort before this one, so they are registered first) and adds
// one admission check. Nothing here reads a clock.

import (
	"errors"
	"fmt"
	"sort"

	"skeinworks/shim/internal/node/entry"
)

// Statuses, kinds, annotation kinds and events of this file.
const (
	CredSuspended           = "suspended"
	KindCredentialUnsuspend = "credential.unsuspend"

	AnnotationVoid      = "void"
	AnnotationSuspended = "suspended"

	EventEntryVoided           = "entry.voided"
	EventCredentialsSuspended  = "credential.suspended"
	EventCredentialUnsuspended = "credential.unsuspended"
)

// ErrVoided refuses an entry voided by a concurrent revocation of its signer
// or retirement of its admitting node.
var ErrVoided = errors.New("fold: entry is void: its signer or admitting node was revoked concurrently")

// ErrRetiredSigner refuses an entry signed by a retired node key.
var ErrRetiredSigner = fmt.Errorf("%w: signer node key is retired", ErrNotAuthorized)

// rvTrack is the per-state bookkeeping of this file: every entry that reached
// the admission checks (so a refold can replay it), the last revocation of
// each credential and the voided entries (entry -> voiding entry).
type rvTrack struct {
	byHash    map[string]entry.Entry
	revokedBy map[string]rvRevocation
	voids     map[string]string
}

type rvRevocation struct {
	Entry string // revoking entry
	By    string // revoking credential
}

// The seed (st.side.seed) is a function a test ran on a state right after
// genesis (the seeded people of fold-level tests). A refold replays from
// genesis and runs it again at the same point, so seeded state survives a
// void. Production binds none.

func bindSeed(st *State, fn func(*State)) {
	st.side.seed = fn
}

func track(st *State) *rvTrack {
	tr := st.side.rv
	if tr == nil {
		tr = &rvTrack{byHash: map[string]entry.Entry{}, revokedBy: map[string]rvRevocation{}, voids: map[string]string{}}
		st.side.rv = tr
	}
	return tr
}

func init() {
	RegisterAdmissionCheck(rvAdmission)
	wrapKind(KindCredentialRevoke, rvCredentialRevoke)
	wrapKind(KindSessionRevoke, rvSessionRevoke)
	wrapKind(KindNodeReenrol, rvNodeReenrol)
	wrapKind(KindGrantRevoke, rvGrantRevoke)
	registerKind(KindCredentialUnsuspend, applyCredentialUnsuspend)
}

func wrapKind(kind string, w func(kindFunc) kindFunc) {
	orig := kinds[kind]
	if orig == nil {
		panic("fold: G3-22 wraps a kind that is not registered: " + kind)
	}
	kinds[kind] = w(orig)
}

// rvAdmission records the entry for replay, refuses voided entries and
// entries signed by a retired node key.
func rvAdmission(_ *View, st *State, e entry.Entry) error {
	h, err := entry.Hash(e)
	if err != nil {
		return err
	}
	tr := track(st)
	tr.byHash[h] = e
	if by, ok := tr.voids[h]; ok {
		return fmt.Errorf("%w (by %s)", ErrVoided, by)
	}
	if e.Signer.Kind == entry.SignerNode {
		if n := st.Nodes[e.Signer.ID]; n != nil && n.Status == NodeRetired {
			return ErrRetiredSigner
		}
	}
	return nil
}

// voidAfter applies rule 1 for the revocation r (hash rh): match selects the
// signed or admitted entries of the revoked signer. It refolds without the
// newly void entries, re-runs apply for r on the refolded state, and records
// one annotation per void of r. It returns the events of r plus one event
// per void.
func voidAfter(st *State, r entry.Entry, rh string, reason string, match func(entry.Entry) bool, apply func() ([]Event, error)) ([]Event, error) {
	tr := track(st)
	deps := depsOf(r)
	var fresh []string
	for h, e := range tr.byHash {
		if h == rh {
			continue
		}
		if _, applied := st.pos[h]; !applied {
			continue
		}
		if _, done := tr.voids[h]; done || !match(e) || st.isAncestor(h, deps) {
			continue
		}
		fresh = append(fresh, h)
	}
	events, err := []Event(nil), error(nil)
	if len(fresh) > 0 {
		sort.Strings(fresh)
		rvRefold(st, rh, fresh)
		events, err = apply()
		if err != nil {
			return nil, err
		}
	} else {
		events, err = apply()
		if err != nil {
			return nil, err
		}
	}
	tr = track(st)
	var mine []string
	for h, by := range tr.voids {
		if by == rh {
			mine = append(mine, h)
		}
	}
	sort.Strings(mine)
	for _, h := range mine {
		recorded := false
		for _, a := range st.Annotations {
			if a.Kind == AnnotationVoid && a.Subject == h {
				recorded = true
			}
		}
		if recorded {
			continue
		}
		st.Annotations = append(st.Annotations, AnnotationRecord{Kind: AnnotationVoid, Subject: h, Entry: rh, Reason: reason})
		events = append(events, Event{Kind: EventEntryVoided, Subject: h})
	}
	return events, nil
}

// voidWhen is voidAfter for a revocation whose kind may refuse it or leave
// it pending (G3-FX7): it applies r first, on the unchanged state. A refusal
// voids nothing; a result that applied rejects (a pending change) voids
// nothing either, until its completion runs voidWhen from the completing entry.
// Only an applied revocation with void candidates refolds and applies again.
func voidWhen(st *State, r entry.Entry, rh string, reason string, match func(entry.Entry) bool, apply func() ([]Event, error), applied func([]Event) bool) ([]Event, error) {
	events, err := apply()
	if err != nil {
		return nil, err
	}
	if !applied(events) {
		return events, nil
	}
	tr := track(st)
	deps := depsOf(r)
	found := false
	for h, e := range tr.byHash {
		if _, on := st.pos[h]; h == rh || !on {
			continue
		}
		if _, done := tr.voids[h]; !done && match(e) && !st.isAncestor(h, deps) {
			found = true
			break
		}
	}
	if !found {
		return events, nil
	}
	// The first run's effects go with the refold, which rebuilds the state
	// from the log without r; voidAfter then applies r once more.
	return voidAfter(st, r, rh, reason, match, apply)
}

// replayVerifier stands in for the Folder's verifier during a refold: every
// entry was verified once already, so an entry refused before is refused
// again with its recorded reason and every other entry passes.
type replayVerifier struct{ rejected map[string]string }

func (v replayVerifier) Authorize(_ *State, e entry.Entry) error {
	h, err := entry.Hash(e)
	if err != nil {
		return err
	}
	if why, ok := v.rejected[h]; ok {
		return errors.New(why)
	}
	return nil
}

// rvRefold refolds st in place from genesis, in its fold order, with the
// entries in fresh void (voided by rh). The entry being applied (rh) is not
// replayed; its kind function runs again on the result. Every per-state side
// table of the fold (State.side, G3-FX12) moves from the scratch state to st
// with *st = *ns; the seed and the apply view belong to st and are kept.
func rvRefold(st *State, rh string, fresh []string) {
	old := track(st)
	order := make([]string, 0, len(st.idx))
	for h := range st.idx {
		order = append(order, h)
	}
	sort.Slice(order, func(i, j int) bool { return st.idx[order[i]] < st.idx[order[j]] })

	ns := NewState()
	nt := track(ns)
	for h, by := range old.voids {
		nt.voids[h] = by
	}
	for _, h := range fresh {
		nt.voids[h] = rh
	}
	bindCover(ns, st.side.cover)
	bindReplace(ns, replaceSourceOf(st))             // replaceSrcs: st keeps its own binding
	bindCheckpointSource(ns, checkpointSourceOf(st)) // stateSrcs (G3-FX9): st keeps its own binding

	seed := st.side.seed
	rv := replayVerifier{rejected: st.Rejected}
	for i, h := range order {
		if e, ok := old.byHash[h]; ok {
			_, _ = Apply(ns, e, rv)
			if i == 0 && seed != nil {
				seed(ns)
			}
			continue
		}
		// Refused before the admission checks: copy the refusal as it was.
		ns.deps[h] = st.deps[h]
		ns.idx[h] = len(ns.idx)
		ns.ancIdx[h] = st.ancIdx[h]
		ns.Rejected[h] = st.Rejected[h]
	}
	nt = track(ns)
	if e, ok := old.byHash[rh]; ok {
		nt.byHash[rh] = e
	}

	view := st.side.ctxView
	*st = *ns
	st.side.seed, st.side.ctxView = seed, view
}

func rvCredentialRevoke(orig kindFunc) kindFunc {
	return func(st *State, e entry.Entry, hash string) ([]Event, error) {
		var b TargetBody
		if err := decodeStrict(e.Body, &b); err != nil {
			return nil, err
		}
		tr := track(st)
		// Rule 4: the signer was revoked by the target, concurrently.
		if e.Signer.Kind == entry.SignerCredential {
			signer, target := st.Credentials[e.Signer.ID], st.Credentials[b.Target]
			if signer != nil && target != nil && signer.ID != target.ID && signer.Principal == target.Principal &&
				signer.Status == CredRevoked && target.Status == CredActive {
				if rec, ok := tr.revokedBy[signer.ID]; ok && rec.By == target.ID && !st.isAncestor(rec.Entry, depsOf(e)) {
					return rvSuspend(st, hash, signer, target), nil
				}
			}
		}
		target := entry.Signer{Kind: entry.SignerCredential, ID: b.Target}
		events, err := voidWhen(st, e, hash, "revoked credential", func(x entry.Entry) bool { return x.Signer == target },
			func() ([]Event, error) { return orig(st, e, hash) }, revokedIn(b.Target))
		if err == nil && !revokedIn(b.Target)(events) {
			// Pending (or otherwise not revoked): nothing to record yet.
			return events, nil
		}
		if err != nil {
			return nil, err
		}
		track(st).revokedBy[b.Target] = rvRevocation{Entry: hash, By: e.Signer.ID}
		return events, nil
	}
}

// revokedIn reports whether events revoke the credential.
func revokedIn(cred string) func([]Event) bool {
	return func(events []Event) bool {
		for _, ev := range events {
			if ev.Kind == EventCredentialRevoked && ev.Subject == cred {
				return true
			}
		}
		return false
	}
}

// RevokeCompleted applies a pending credential revocation once approved
// (G3-FX7): apply makes the change on the state it is handed; voids run
// causally from the completing entry by, as when a revocation applies at
// once. apply may run twice (before and after a refold), so it reads the
// state afresh on every run.
func RevokeCompleted(st *State, by, cred string, apply func() ([]Event, error)) ([]Event, error) {
	r, ok := track(st).byHash[by]
	if !ok {
		return nil, fmt.Errorf("%w: completing entry not on record", ErrConflict)
	}
	target := entry.Signer{Kind: entry.SignerCredential, ID: cred}
	return voidWhen(st, r, by, "revoked credential", func(x entry.Entry) bool { return x.Signer == target }, apply, revokedIn(cred))
}

// rvSuspend suspends both credentials of a mutual revocation.
func rvSuspend(st *State, hash string, a, b *Credential) []Event {
	a.Status, b.Status = CredSuspended, CredSuspended
	st.Annotations = append(st.Annotations,
		AnnotationRecord{Kind: AnnotationSuspended, Subject: a.ID, Entry: hash, Reason: b.ID},
		AnnotationRecord{Kind: AnnotationSuspended, Subject: b.ID, Entry: hash, Reason: a.ID})
	return []Event{
		{Kind: EventCredentialsSuspended, Principal: a.Principal, Subject: a.ID, Device: a.Device},
		{Kind: EventCredentialsSuspended, Principal: b.Principal, Subject: b.ID, Device: b.Device},
	}
}

func rvSessionRevoke(orig kindFunc) kindFunc {
	return func(st *State, e entry.Entry, hash string) ([]Event, error) {
		var b SessionRevokeBody
		if err := decodeStrict(e.Body, &b); err != nil {
			return nil, err
		}
		target := entry.Signer{Kind: entry.SignerSession, ID: b.SessionID}
		return voidWhen(st, e, hash, "revoked session key", func(x entry.Entry) bool { return x.Signer == target },
			func() ([]Event, error) { return orig(st, e, hash) }, func([]Event) bool { return true })
	}
}

func rvNodeReenrol(orig kindFunc) kindFunc {
	return func(st *State, e entry.Entry, hash string) ([]Event, error) {
		var b NodeReenrolBody
		if err := decodeStrict(e.Body, &b); err != nil {
			return nil, err
		}
		// Check the re-enrolment itself first, on a state it does not change.
		if _, err := orig(scratchFor(st), e, hash); err != nil {
			return nil, err
		}
		match := func(x entry.Entry) bool {
			if x.Signer.Kind == entry.SignerNode && x.Signer.ID == b.OldNode {
				return true
			}
			return x.Admission != nil && x.Admission.Node == b.OldNode && x.Admission.Node != ""
		}
		return voidAfter(st, e, hash, "retired admitting or signing node", match,
			func() ([]Event, error) { return orig(st, e, hash) })
	}
}

// scratchFor returns a copy of st deep enough for a kind function to run on
// without touching st: the maps it may write are copied.
func scratchFor(st *State) *State {
	c := *st
	c.side = sideTables{} // a copy never had side tables (G3-FX12)
	c.Nodes = map[string]*Node{}
	for k, n := range st.Nodes {
		nn := *n
		c.Nodes[k] = &nn
	}
	c.Quorum = append([]string{}, st.Quorum...)
	return &c
}

func rvGrantRevoke(orig kindFunc) kindFunc {
	return func(st *State, e entry.Entry, hash string) ([]Event, error) {
		events, err := orig(st, e, hash)
		if err != nil {
			return nil, err
		}
		var b GrantRevokeBody
		if decodeStrict(e.Body, &b) != nil {
			return events, nil
		}
		deps := depsOf(e)
		lost := map[string]bool{b.ID: true}
		for changed := true; changed; {
			changed = false
			ids := make([]string, 0, len(st.Grants))
			for id := range st.Grants {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			for _, id := range ids {
				g := st.Grants[id]
				if lost[id] || !lost[g.Parent] || g.RevokedIn != "" || st.isAncestor(g.IssuedIn, deps) {
					continue
				}
				lost[id], changed = true, true
				g.RevokedIn = hash
				st.Annotations = append(st.Annotations, AnnotationRecord{Kind: AnnotationVoid, Subject: g.IssuedIn, Entry: hash, Reason: "concurrent with the revocation of its parent grant"})
				events = append(events, Event{Kind: EventEntryVoided, Subject: g.IssuedIn})
			}
		}
		return events, nil
	}
}

func applyCredentialUnsuspend(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b TargetBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	c := st.Credentials[b.Target]
	if c == nil || c.Status != CredSuspended {
		return nil, fmt.Errorf("%w: credential is not suspended", ErrConflict)
	}
	if st.activeSheetSigned(e) {
		// The sheet wins outright: the named credential is restored and the
		// other credential of the conflict is revoked.
		c.Status = CredActive
		events := []Event{{Kind: EventCredentialUnsuspended, Principal: c.Principal, Subject: c.ID, Device: c.Device}}
		for _, a := range st.Annotations {
			if a.Kind != AnnotationSuspended || a.Subject != c.ID {
				continue
			}
			if o := st.Credentials[a.Reason]; o != nil && o.Status != CredRevoked {
				o.Status = CredRevoked
				events = append(events, Event{Kind: EventCredentialRevoked, Principal: o.Principal, Subject: o.ID, Device: o.Device})
			}
		}
		return events, nil
	}
	author, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	if author.ID != c.Principal {
		return nil, fmt.Errorf("%w: only the same person's uninvolved credential or the sheet clears a suspension", ErrNotAuthorized)
	}
	c.Status = CredActive
	return []Event{{Kind: EventCredentialUnsuspended, Principal: author.ID, Subject: c.ID, Device: c.Device}}, nil
}
