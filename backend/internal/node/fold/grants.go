package fold

// The grant kinds (plan 6.4a, G3-16): grant.issue, grant.reduce, grant.revoke
// and grant.usage_rollup. A grant is a delegation of power from an approver to
// the principal it acts for. Every grant fact is folded from the authority log,
// so Gate 5 needs no fold change to read it.
//
// Who may do what (plan 6.4a, 3.4):
//
//   - grant.issue: an approver, that is an adult human principal with an active,
//     non-pending credential, signing from a device personal to that signer. A
//     minor, an agent or a shared device may never issue a grant.
//   - grant.reduce and grant.revoke: the issuing approver, the owner, a
//     guardian of the acting-for minor (G3-38b) or the acting-for principal
//     itself under A1. These may come from a shared device (plan 3.4).
//   - grant.usage_rollup: an enrolled trusted node, by its node key. The rollup
//     is display only: nothing in this package, and no authorization path, reads
//     GrantUsage.
//
// A1 (plan 6.4a): a minor's own credential may sign a power-reducing entry on a
// grant whose acting-for principal is that minor, only when the author equals
// the acting-for principal, and only with a node-countersigned client record of
// the tier minor_used. A1 never covers grant.issue.
//
// A2 (plan 6.4a): a pending credential may sign grant.reduce and grant.revoke.
// CanSign already allows exactly those two kinds for a pending credential; this
// file adds no other capability and does not widen CanSign.
//
// Expiry: a grant entry whose scope carries an expiry and whose claimed
// admission time is after that expiry is void as a pure function of the entry
// (expiry.ExpiredForReduce, the grant half of clockconf.AdmittedAfterExpiry).
// Nothing is appended for it and every later use is refused.
//
// Rule 2 interplay (G3-22): a grant.revoke concurrent with a grant.issue on the
// same subject wins. The grant-specific half of that rule lives here: an issue
// whose parent grant was revoked at the entry's admitted parents is refused,
// and a revoke is always allowed for its authors, so it never waits on an issue
// it is concurrent with.
//
// The scope is opaque to this file: it is canonicalised and stored as bytes,
// and a reduce is checked with grant.VerifyReduceBody. The canonical scope bytes
// and the issuing approver live in per-state tables in this file (the G2-38 and
// G2-50 pattern): fold.State is owned by another slice, so this slice adds no
// field to it.

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"skeinworks/shim/internal/node/canon"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/expiry"
	"skeinworks/shim/internal/node/grant"
)

// Events raised by this file. None carries a secret.
const (
	EventGrantIssued  = "grant.issued"
	EventGrantReduced = "grant.reduced"
	EventGrantRevoked = "grant.revoked"
	EventGrantUsage   = "grant.usage"
)

// Refusals of the grant rules.
var (
	// ErrGrantVoid refuses a grant entry that was admitted after the expiry of
	// the scope it carries. The entry is void: nothing is appended and every
	// later use of it is refused.
	ErrGrantVoid = errors.New("fold: grant entry is void: admitted after its expiry")
	// ErrGrantNoExpiry refuses a grant whose scope carries no expiry.
	ErrGrantNoExpiry = errors.New("fold: a grant scope must carry an expiry")
	// ErrGrantUsageNotTrusted refuses a usage rollup from a node that is not an
	// enrolled, active trusted node.
	ErrGrantUsageNotTrusted = fmt.Errorf("%w: a usage rollup comes from an enrolled trusted node", ErrNotAuthorized)
	// ErrGrantUsageDisplayOnly marks the rollup rule: the rollup is stored for
	// display and never authorises anything.
	ErrGrantUsageDisplayOnly = errors.New("fold: a grant usage rollup never authorises anything")
)

// GrantIssueBody is the body of grant.issue.
type GrantIssueBody struct {
	ID        string          `json:"id"`
	ActingFor string          `json:"acting_for"`
	Parent    string          `json:"parent,omitempty"`
	Scope     json.RawMessage `json:"scope"`
	// ExpiresAtMs is the expiry of the scope the grant carries, in Unix
	// milliseconds. Zero means the scope carries no expiry, which is refused.
	ExpiresAtMs int64 `json:"expires_at_ms"`
	// ClaimedMs is the admission time the author claims, in Unix milliseconds.
	// The fold reads no clock: the void rule is a pure function of the entry.
	ClaimedMs int64 `json:"claimed_ms"`
}

// GrantReduceBody is the body of grant.reduce.
type GrantReduceBody struct {
	ID          string          `json:"id"`
	Scope       json.RawMessage `json:"scope"`
	ExpiresAtMs int64           `json:"expires_at_ms"`
	ClaimedMs   int64           `json:"claimed_ms"`
}

// GrantRevokeBody is the body of grant.revoke.
type GrantRevokeBody struct {
	ID string `json:"id"`
}

// GrantUsageRollupBody is the body of grant.usage_rollup: the node key of the
// reporting node and the counters it rolled up.
type GrantUsageRollupBody struct {
	ID   string            `json:"id"`
	Node string            `json:"node"`
	Uses map[string]uint64 `json:"uses"`
}

// GrantScope is one grant's canonical scope bytes, as folded.
type GrantScope struct {
	Canonical   []byte
	ExpiresAtMs int64
}

func init() {
	registerKind(KindGrantIssue, applyGrantIssue)
	registerKind(KindGrantReduce, applyGrantReduce)
	registerKind(KindGrantRevoke, applyGrantRevoke)
	registerKind(KindGrantUsageRollup, applyGrantUsageRollup)
}

// GrantScopeOf returns the canonical scope bytes folded for a grant; ok is
// false while the grant carries no scope on record.
func GrantScopeOf(st *State, id string) (GrantScope, bool) {
	if st == nil {
		return GrantScope{}, false
	}
	s, ok := st.side.grantScopes[id]
	return s, ok
}

// GrantScopeList returns, sorted, every grant id that carries a scope in st.
func GrantScopeList(st *State) []string {
	out := []string{}
	if st == nil {
		return out
	}
	for id := range st.side.grantScopes {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func recordGrantScope(st *State, id string, s GrantScope) {
	m := st.side.grantScopes
	if m == nil {
		m = map[string]GrantScope{}
		st.side.grantScopes = m
	}
	m[id] = s
}

// grantIssuerOf returns the principal that issued the grant; ok is false while
// no issuer is on record.
func grantIssuerOf(st *State, id string) (string, bool) {
	p, ok := st.side.grantIssuers[id]
	return p, ok
}

func recordGrantIssuer(st *State, id, principal string) {
	m := st.side.grantIssuers
	if m == nil {
		m = map[string]string{}
		st.side.grantIssuers = m
	}
	m[id] = principal
}

// canonicalScope canonicalises raw scope bytes. A scope that is not a JSON
// object is refused.
func canonicalScope(raw json.RawMessage) ([]byte, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: a grant scope is required", ErrInvalidBody)
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, fmt.Errorf("%w: a grant scope is a JSON object", ErrInvalidBody)
	}
	out, err := canon.Canonicalize(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: a grant scope is not canonical JSON", ErrInvalidBody)
	}
	return out, nil
}

// grantVoid reports whether a grant entry admitted at claimedMs, with a causal
// floor of floorMs, is after the expiry notAfterMs. It is a pure function of
// its arguments (expiry.ExpiredForReduce); a zero expiry never voids an entry.
func grantVoid(notAfterMs, claimedMs, floorMs int64) bool {
	return expiry.ExpiredForReduce(notAfterMs, claimedMs, floorMs)
}

// grantAuthor resolves the entry's signer to a principal and its credential.
// Unlike st.author it also accepts a pending credential, because A2 lets a
// pending credential sign the power-reducing grant kinds. The credential must
// have become active, or have been added, in the entry's causal past.
func (st *State) grantAuthor(e entry.Entry) (*Principal, *Credential, error) {
	if e.Signer.Kind != entry.SignerCredential {
		return nil, nil, fmt.Errorf("%w: a grant entry is signed by a passkey credential", ErrNotAuthorized)
	}
	c := st.Credentials[e.Signer.ID]
	if c == nil {
		return nil, nil, fmt.Errorf("%w: signer is not a credential", ErrNotAuthorized)
	}
	if c.Status != CredActive && c.Status != CredPending {
		return nil, nil, fmt.Errorf("%w: signer credential is %s", ErrNotAuthorized, c.Status)
	}
	// A pending credential is in force from the entry that added it; an active
	// one from the entry that activated it. Either way it must be in the
	// entry's causal past.
	became := c.ActivatedBy
	if c.Status == CredPending {
		became = c.AddedBy
	}
	if became != st.Genesis && !st.isAncestor(became, depsOf(e)) {
		return nil, nil, fmt.Errorf("%w: credential is not in force in the entry's causal past", ErrNotAuthorized)
	}
	p := st.Principals[c.Principal]
	if p == nil {
		return nil, nil, fmt.Errorf("%w: credential has no principal", ErrNotAuthorized)
	}
	if p.CreatedIn != st.Genesis && !st.isAncestor(p.CreatedIn, depsOf(e)) {
		return nil, nil, fmt.Errorf("%w: author is not in the entry's causal past", ErrNotAuthorized)
	}
	return p, c, nil
}

// grantApprover reports whether p, signing with c, may act as the approver of a
// grant: an adult human principal with an active, non-pending credential.
func (st *State) grantApprover(p *Principal, c *Credential) bool {
	if p == nil || c == nil {
		return false
	}
	if p.AccountType != AccountHuman || !RankAtLeast(p.Rank, RankAdult) {
		return false
	}
	return c.Status == CredActive
}

// minorUsedCountersign reports whether the entry carries a node-countersigned
// client record of the tier minor_used (A1). The bytes of the record are
// checked by the Verifier; this rule only reads its tier.
func minorUsedCountersign(e entry.Entry) bool {
	for _, s := range e.Signatures {
		if s.Signer != e.Signer || len(s.Client) == 0 {
			continue
		}
		var rec ClientRecord
		if err := json.Unmarshal(s.Client, &rec); err != nil {
			continue
		}
		if rec.Tier == TagMinorUsed {
			return true
		}
	}
	return false
}

// grantMayAuthorise reports whether author p, signing with credential c, may
// reduce or revoke the grant g. The issuing approver, the owner and the
// acting-for principal itself (under A1) may; a guardian of the acting-for
// minor may (G3-38b). Both kinds are
// power-reducing, so A2 lets a pending credential stand in for its principal
// here; grant.issue never comes through this path.
func (st *State) grantMayAuthorise(p *Principal, c *Credential, g *GrantRecord, e entry.Entry) error {
	if p == nil || g == nil {
		return fmt.Errorf("%w: no such grant", ErrConflict)
	}
	if g.IssuedIn == "" {
		return fmt.Errorf("%w: grant is not issued", ErrConflict)
	}
	if p.ID == g.ActingFor && p.AccountType == AccountHuman && p.Rank == RankMinor {
		// A1: the minor's own credential, on its own grant, power-reducing only,
		// countersigned by the client at the tier minor_used.
		if !minorUsedCountersign(e) {
			return fmt.Errorf("%w: A1 needs a client record of the tier %s", ErrNotAuthorized, TagMinorUsed)
		}
		return nil
	}
	if p.AccountType == AccountHuman && RankAtLeast(p.Rank, RankAdult) {
		if issuer, ok := grantIssuerOf(st, g.ID); ok && p.ID == issuer {
			return nil
		}
		if st.CanApprove(p.ID) {
			return nil
		}
	}
	if p.ID == st.Owner {
		return nil
	}
	if p.AccountType == AccountHuman && isGuardian(st, g.ActingFor, p.ID) {
		// A guardian of the acting-for minor (G3-38b).
		return nil
	}
	return fmt.Errorf("%w: not an author of this grant", ErrNotAuthorized)
}

func applyGrantIssue(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b GrantIssueBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.ID == "" {
		return nil, fmt.Errorf("%w: a grant needs an id", ErrInvalidBody)
	}
	if b.ActingFor == "" {
		return nil, fmt.Errorf("%w: a grant acts for a principal", ErrInvalidBody)
	}
	if b.ID == b.Parent {
		return nil, fmt.Errorf("%w: a grant is not its own parent", ErrInvalidBody)
	}
	if _, ok := st.Grants[b.ID]; ok {
		return nil, fmt.Errorf("%w: grant id already exists", ErrConflict)
	}
	p, c, err := st.grantAuthor(e)
	if err != nil {
		return nil, err
	}
	// The card's approver rule, as far as the fold can check it: an adult human
	// principal with an active, non-pending credential. A pending credential
	// never issues (A2 covers only the power-reducing kinds).
	if !st.grantApprover(p, c) {
		return nil, fmt.Errorf("%w: only an approver issues a grant", ErrNotAuthorized)
	}
	// Plan 3.4: an issue needs a personal device registered to the signer.
	if err := RequirePersonalDevice(st, e); err != nil {
		return nil, err
	}
	target := st.Principals[b.ActingFor]
	if target == nil {
		return nil, fmt.Errorf("%w: no such principal", ErrConflict)
	}
	if target.AccountType != AccountHuman {
		return nil, fmt.Errorf("%w: a grant acts for a person", ErrNotAuthorized)
	}
	generation := uint64(1)
	if b.Parent != "" {
		parent := st.Grants[b.Parent]
		if parent == nil || parent.RevokedIn != "" {
			return nil, fmt.Errorf("%w: the parent grant is not active", ErrConflict)
		}
		if !st.isAncestor(parent.IssuedIn, depsOf(e)) {
			return nil, fmt.Errorf("%w: the parent grant is not in the entry's causal past", ErrConflict)
		}
		generation = parent.Generation + 1
	}
	scope, err := canonicalScope(b.Scope)
	if err != nil {
		return nil, err
	}
	// The scope must be one the reduce verifier can read: a scope it would
	// refuse could never be reduced, only revoked.
	if err := grant.VerifyReduceBody(scope, scope); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidBody, err)
	}
	if b.ExpiresAtMs <= 0 {
		return nil, ErrGrantNoExpiry
	}
	// A grant entry admitted after its expiry is void: nothing is appended.
	if grantVoid(b.ExpiresAtMs, b.ClaimedMs, 0) {
		return nil, ErrGrantVoid
	}
	st.Grants[b.ID] = &GrantRecord{
		ID: b.ID, ActingFor: b.ActingFor, Parent: b.Parent, Generation: generation, IssuedIn: hash,
	}
	recordGrantScope(st, b.ID, GrantScope{Canonical: scope, ExpiresAtMs: b.ExpiresAtMs})
	recordGrantIssuer(st, b.ID, p.ID)
	return []Event{{Kind: EventGrantIssued, Principal: p.ID, Subject: b.ID}}, nil
}

func applyGrantReduce(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b GrantReduceBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	p, c, err := st.grantAuthor(e)
	if err != nil {
		return nil, err
	}
	g := st.Grants[b.ID]
	if g == nil {
		return nil, fmt.Errorf("%w: no such grant", ErrConflict)
	}
	if g.RevokedIn != "" {
		return nil, fmt.Errorf("%w: grant is revoked", ErrConflict)
	}
	if !st.isAncestor(g.IssuedIn, depsOf(e)) {
		return nil, fmt.Errorf("%w: the grant is not in the entry's causal past", ErrConflict)
	}
	if err := st.grantMayAuthorise(p, c, g, e); err != nil {
		return nil, err
	}
	old, ok := GrantScopeOf(st, b.ID)
	if !ok {
		return nil, fmt.Errorf("%w: grant carries no scope", ErrConflict)
	}
	newScope, err := canonicalScope(b.Scope)
	if err != nil {
		return nil, err
	}
	// The verifier of the reduce: the new scope must not widen the old one.
	if err := grant.VerifyReduceBody(old.Canonical, newScope); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidBody, err)
	}
	expires := b.ExpiresAtMs
	if expires <= 0 {
		expires = old.ExpiresAtMs
	}
	if old.ExpiresAtMs > 0 && expires > old.ExpiresAtMs {
		// G3-38b: a reduce never moves the expiry later (no clock unlocks).
		return nil, fmt.Errorf("%w: a reduce never extends the expiry", ErrInvalidBody)
	}
	if expires <= 0 {
		return nil, ErrGrantNoExpiry
	}
	if grantVoid(expires, b.ClaimedMs, 0) {
		return nil, ErrGrantVoid
	}
	recordGrantScope(st, b.ID, GrantScope{Canonical: newScope, ExpiresAtMs: expires})
	g.Generation++
	return []Event{{Kind: EventGrantReduced, Principal: p.ID, Subject: b.ID}}, nil
}

func applyGrantRevoke(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b GrantRevokeBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	p, c, err := st.grantAuthor(e)
	if err != nil {
		return nil, err
	}
	g := st.Grants[b.ID]
	if g == nil {
		return nil, fmt.Errorf("%w: no such grant", ErrConflict)
	}
	if g.RevokedIn != "" {
		tt := g.RevokedIn
		return nil, fmt.Errorf("%w: grant is already revoked in %s", ErrConflict, tt)
	}
	if !st.isAncestor(g.IssuedIn, depsOf(e)) {
		return nil, fmt.Errorf("%w: the grant is not in the entry's causal past", ErrConflict)
	}
	// A revoke is always allowed for its authors: it never waits on an issue it
	// is concurrent with (rule 2, the grant-specific half).
	if err := st.grantMayAuthorise(p, c, g, e); err != nil {
		return nil, err
	}
	g.RevokedIn = hash
	events := []Event{{Kind: EventGrantRevoked, Principal: p.ID, Subject: b.ID}}
	if grantRevokeHook != nil {
		events = append(events, grantRevokeHook(st, g, p.ID, hash)...)
	}
	return events, nil
}

// grantRevokeHook runs after a grant.revoke applies (G3-34b, contest.go: the
// flip-flop owner card). It may only add notices.
var grantRevokeHook func(st *State, g *GrantRecord, revoker, hash string) []Event

func applyGrantUsageRollup(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b GrantUsageRollupBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.ID == "" || b.Node == "" {
		return nil, fmt.Errorf("%w: a rollup names a grant and a node", ErrInvalidBody)
	}
	g := st.Grants[b.ID]
	if g == nil {
		return nil, fmt.Errorf("%w: no such grant", ErrConflict)
	}
	n := st.Nodes[b.Node]
	if n == nil || n.Status != "" || n.Tier != TierTrusted {
		return nil, ErrGrantUsageNotTrusted
	}
	if e.Signer.Kind != entry.SignerNode || e.Signer.ID != b.Node {
		return nil, fmt.Errorf("%w: a rollup is signed by the reporting node", ErrNotAuthorized)
	}
	if len(b.Uses) == 0 {
		return nil, fmt.Errorf("%w: a rollup carries counters", ErrInvalidBody)
	}
	names := make([]string, 0, len(b.Uses))
	for k := range b.Uses {
		if k == "" {
			return nil, fmt.Errorf("%w: an empty counter name", ErrInvalidBody)
		}
		names = append(names, k)
	}
	sort.Strings(names)
	rec := st.GrantUsage[b.ID]
	if rec == nil {
		rec = &GrantUsageRecord{Uses: map[string]uint64{}}
		st.GrantUsage[b.ID] = rec
	}
	if rec.Uses == nil {
		rec.Uses = map[string]uint64{}
	}
	for _, k := range names {
		rec.Uses[k] += b.Uses[k]
	}
	rec.UpdatedIn = hash
	// Display only. Nothing here, and nothing that reads GrantUsage, ever
	// authorises a grant, a session or a capability.
	return []Event{{Kind: EventGrantUsage, Subject: b.ID, Device: b.Node}}, nil
}
