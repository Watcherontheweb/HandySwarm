package fold

import (
	"errors"
	"fmt"
	"sort"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/expiry"
)

// Onboarding offer and session revocation kinds (plan 3.8, G2-23).
const (
	KindOnboardingOffer  = "onboarding.offer"
	KindOnboardingRevoke = "onboarding.revoke"
	KindOnboardingUse    = "onboarding.use"
	KindSessionRevoke    = "session.revoke"
	KindSessionRevokeAll = "session.revoke_all"
)

// Offer statuses. An offer is open until all its codes are used, it is
// revoked, or an offer naming it in replaces_offer_id supersedes it. Expiry is
// not a status: it is decided at each check from the node time (OfferUsable).
const (
	OfferOpen       = "open"
	OfferUsed       = "used"
	OfferRevoked    = "revoked"
	OfferSuperseded = "superseded"
)

// Events raised by this file. None carries a code or a code hash.
const (
	EventOfferIssued     = "offer.issued"
	EventOfferRevoked    = "offer.revoked"
	EventOfferSuperseded = "offer.superseded"
	EventOfferUsed       = "offer.used"
	EventSessionRevoked  = "session.revoked"
	EventSessionsRevoked = "session.revoked_all"
)

// Refusals of OfferUsable. Compare with errors.Is.
var (
	ErrOfferUnknown     = errors.New("fold: no such onboarding offer")
	ErrOfferCodeUnknown = errors.New("fold: code is not part of the offer")
	ErrOfferCodeUsed    = errors.New("fold: onboarding code already used")
	ErrOfferRevoked     = errors.New("fold: onboarding offer revoked")
	ErrOfferSuperseded  = errors.New("fold: onboarding offer superseded")
	ErrOfferExpired     = errors.New("fold: onboarding offer expired")
)

// OfferBody is the body of onboarding.offer. IssuedAtMs is the node time the
// offer was written at; with the policy's OnboardingCodeTTLMs it gives the
// default expiry. ExpiresAtMs, when set, can only shorten that. CountersignedBy
// names the owner credential whose signature the entry also carries when the
// offer is minted by the host after the owner has a passkey.
type OfferBody struct {
	OfferID         string   `json:"offer_id"`
	Account         string   `json:"account"`
	AllowedTiers    []string `json:"allowed_tiers"`
	DeviceCount     int      `json:"device_count"`
	ReplacesOfferID string   `json:"replaces_offer_id,omitempty"`
	CodeHashes      []string `json:"code_hashes"`
	IssuedAtMs      int64    `json:"issued_at_ms"`
	ExpiresAtMs     int64    `json:"expires_at_ms,omitempty"`
	CountersignedBy string   `json:"countersigned_by,omitempty"`
}

// OfferRevokeBody is the body of onboarding.revoke.
type OfferRevokeBody struct {
	OfferID string `json:"offer_id"`
}

// OfferUseBody is the body of onboarding.use, written by the node that
// redeemed the code. NodeTimeMs is the node time of the admission checkpoint
// of this entry: the time the expiry is checked at.
type OfferUseBody struct {
	OfferID    string `json:"offer_id"`
	CodeHash   string `json:"code_hash"`
	Device     string `json:"device"`
	NodeTimeMs int64  `json:"node_time_ms"`
}

// SessionRevokeBody is the body of session.revoke.
type SessionRevokeBody struct {
	SessionID string `json:"session_id"`
}

// SessionRevokeAllBody is the body of session.revoke_all.
type SessionRevokeAllBody struct {
	Principal string `json:"principal"`
}

func init() {
	registerKind(KindOnboardingOffer, applyOnboardingOffer)
	registerKind(KindOnboardingRevoke, applyOnboardingRevoke)
	registerKind(KindOnboardingUse, applyOnboardingUse)
	registerKind(KindSessionRevoke, applySessionRevoke)
	registerKind(KindSessionRevokeAll, applySessionRevokeAll)
}

// offerTiers are the device tiers an offer may allow.
var offerTiers = map[string]bool{TierTrusted: true, TierShared: true, "personal": true}

// OfferUsable reports whether the code with codeHash of the offer may be used
// at node time nowMs (the node time of the using entry's admission
// checkpoint). It refuses a used code, a revoked or superseded offer, and an
// expired one. Time only takes power away: expiry goes through
// expiry.Effective, so once an offer is expired it stays expired at every
// later nowMs, and no time makes a revoked, superseded or used code usable.
func OfferUsable(st *State, offerID, codeHash string, nowMs int64) error {
	o := st.Offers[offerID]
	if o == nil {
		return ErrOfferUnknown
	}
	known := false
	for _, c := range o.CodeHashes {
		if c == codeHash {
			known = true
		}
	}
	if !known {
		return ErrOfferCodeUnknown
	}
	if _, used := o.Used[codeHash]; used {
		return ErrOfferCodeUsed
	}
	switch o.Status {
	case OfferRevoked:
		return ErrOfferRevoked
	case OfferSuperseded:
		return ErrOfferSuperseded
	case OfferOpen:
	default:
		return ErrOfferCodeUsed
	}
	if !expiry.Effective(true, expiry.Limit{NotAfterMs: o.ExpiresAtMs}, nowMs, 0) {
		return ErrOfferExpired
	}
	return nil
}

// PendingOffers lists every outstanding (open) offer, oldest first, for the
// issuer's one-tap revoke list. Expiry is not judged here: an expired offer is
// still listed so it can be revoked.
func (st *State) PendingOffers() []*Offer {
	var out []*Offer
	for _, o := range st.Offers {
		if o.Status == OfferOpen {
			out = append(out, o)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].OfferSeq != out[j].OfferSeq {
			return out[i].OfferSeq < out[j].OfferSeq
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// OffersIssuedSince is a registration's age as the approver sees it: the
// count of offers issued after it, never a time.
func (st *State) OffersIssuedSince(o *Offer) uint64 {
	if o == nil || o.OfferSeq > st.OfferSeq {
		return 0
	}
	return st.OfferSeq - o.OfferSeq
}

// SessionRevoked reports whether a session of principal is revoked: by its id,
// or by a session.revoke_all of the principal at or after certPos, the fold
// position at which the session's certificate was issued.
func SessionRevoked(st *State, principal, sessionID string, certPos uint64) bool {
	if _, ok := st.RevokedSessions[sessionID]; ok {
		return true
	}
	at, ok := st.SessionsRevokedAt[principal]
	return ok && certPos <= at
}

// ownerHasPasskey reports whether the owner has an active credential in the
// entry's causal past.
func (st *State) ownerHasPasskey(deps []string) bool {
	for _, c := range st.Credentials {
		if c.Principal == st.Owner && c.Status == CredActive &&
			(c.ActivatedBy == st.Genesis || st.isAncestor(c.ActivatedBy, deps)) {
			return true
		}
	}
	return false
}

// hostNode resolves a node-signed entry (a host command) to an enrolled,
// active node in the entry's causal past.
func (st *State) hostNode(e entry.Entry) (*Node, error) {
	if e.Signer.Kind != entry.SignerNode {
		return nil, fmt.Errorf("%w: signer must be a node key", ErrNotAuthorized)
	}
	n := st.Nodes[e.Signer.ID]
	if n == nil || n.Status != "" {
		return nil, fmt.Errorf("%w: signer is not an active node", ErrNotAuthorized)
	}
	if n.EnrolledIn != st.Genesis && !st.isAncestor(n.EnrolledIn, depsOf(e)) {
		return nil, fmt.Errorf("%w: node is not enrolled in the entry's causal past", ErrNotAuthorized)
	}
	return n, nil
}

// countersigned reports whether the entry carries a signature by credID and
// credID is an active owner credential in the entry's causal past. The
// signature itself is checked by the Verifier.
func (st *State) countersigned(e entry.Entry, credID string) bool {
	c := st.Credentials[credID]
	if credID == "" || c == nil || c.Principal != st.Owner || c.Status != CredActive {
		return false
	}
	if c.ActivatedBy != st.Genesis && !st.isAncestor(c.ActivatedBy, depsOf(e)) {
		return false
	}
	for _, s := range e.Signatures {
		if s.Signer == (entry.Signer{Kind: entry.SignerCredential, ID: credID}) {
			return true
		}
	}
	return false
}

func validOfferBody(b OfferBody) error {
	if b.OfferID == "" || b.Account == "" {
		return fmt.Errorf("%w: offer needs an id and an account", ErrInvalidBody)
	}
	if len(b.AllowedTiers) == 0 {
		return fmt.Errorf("%w: offer allows no tier", ErrInvalidBody)
	}
	for _, t := range b.AllowedTiers {
		if !offerTiers[t] {
			return fmt.Errorf("%w: tier %q", ErrInvalidBody, t)
		}
	}
	if b.DeviceCount < 1 || len(b.CodeHashes) != b.DeviceCount {
		return fmt.Errorf("%w: one code hash per device", ErrInvalidBody)
	}
	seen := map[string]bool{}
	for _, c := range b.CodeHashes {
		if !isLowerHex(c, 64) || seen[c] {
			return fmt.Errorf("%w: code hashes must be distinct SHA-256 hex", ErrInvalidBody)
		}
		seen[c] = true
	}
	if b.IssuedAtMs <= 0 || b.ExpiresAtMs < 0 {
		return fmt.Errorf("%w: offer times", ErrInvalidBody)
	}
	if b.ReplacesOfferID == b.OfferID {
		return fmt.Errorf("%w: an offer cannot replace itself", ErrInvalidBody)
	}
	return nil
}

// offerExpiry is the offer's deadline: issue time plus the policy TTL (0 = no
// limit), shortened by an explicit expires_at_ms. 0 means no deadline.
func (st *State) offerExpiry(b OfferBody) int64 {
	var at int64
	if ttl := st.Policy.OnboardingCodeTTLMs; ttl > 0 {
		at = b.IssuedAtMs + ttl
	}
	if b.ExpiresAtMs > 0 && (at == 0 || b.ExpiresAtMs < at) {
		at = b.ExpiresAtMs
	}
	return at
}

func applyOnboardingOffer(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b OfferBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if err := validOfferBody(b); err != nil {
		return nil, err
	}
	deps := depsOf(e)
	acct := st.Principals[b.Account]
	if acct == nil || (acct.CreatedIn != st.Genesis && !st.isAncestor(acct.CreatedIn, deps)) {
		return nil, fmt.Errorf("%w: unknown account", ErrNotAuthorized)
	}
	var issuer, issuerCred string
	hostMinted := false
	switch e.Signer.Kind {
	case entry.SignerCredential:
		p, c, err := st.author(e)
		if err != nil {
			return nil, err
		}
		if p.ID != st.Owner {
			return nil, fmt.Errorf("%w: only the owner issues onboarding offers", ErrNotAuthorized)
		}
		if b.CountersignedBy != "" {
			return nil, fmt.Errorf("%w: countersigned_by is for host-minted offers", ErrInvalidBody)
		}
		issuer, issuerCred = p.ID, c.ID
	case entry.SignerNode:
		if _, err := st.hostNode(e); err != nil {
			return nil, err
		}
		hostMinted = true
		if st.ownerHasPasskey(deps) {
			if !st.countersigned(e, b.CountersignedBy) {
				return nil, fmt.Errorf("%w: a host-minted offer needs the owner's countersignature", ErrNotAuthorized)
			}
		} else if b.Account != st.Owner {
			return nil, fmt.Errorf("%w: before the owner has a passkey the host may only offer the owner's own account", ErrNotAuthorized)
		} else if b.CountersignedBy != "" {
			return nil, fmt.Errorf("%w: no owner passkey to countersign with", ErrInvalidBody)
		}
	default:
		return nil, fmt.Errorf("%w: offers are signed by the owner or the host", ErrNotAuthorized)
	}
	if _, exists := st.Offers[b.OfferID]; exists {
		return nil, fmt.Errorf("%w: offer id already exists", ErrConflict)
	}
	var old *Offer
	if b.ReplacesOfferID != "" {
		old = st.Offers[b.ReplacesOfferID]
		if old == nil || !st.isAncestor(old.IssuedIn, deps) {
			return nil, fmt.Errorf("%w: replaced offer is not in the entry's causal past", ErrConflict)
		}
		if old.Account != b.Account {
			return nil, fmt.Errorf("%w: a replacement is for the same account", ErrConflict)
		}
	}
	// An offer for an adult-or-above human is a pending-class change (3.4);
	// in solo mode the owner's passkey (signing or countersigning) applies it
	// at once.
	pendingClass := acct.AccountType == AccountHuman && RankAtLeast(acct.Rank, RankAdult)
	if pendingClass && issuer != st.Owner && b.CountersignedBy == "" && st.ownerHasPasskey(deps) {
		return nil, fmt.Errorf("%w: an offer for an adult needs approval", ErrNotInGate2)
	}
	st.OfferSeq++
	st.Offers[b.OfferID] = &Offer{
		ID: b.OfferID, Account: b.Account, Issuer: issuer, IssuerCredential: issuerCred,
		AllowedTiers: append([]string{}, b.AllowedTiers...), DeviceCount: b.DeviceCount,
		ReplacesOfferID: b.ReplacesOfferID, CodeHashes: append([]string{}, b.CodeHashes...),
		IssuedAtMs: b.IssuedAtMs, ExpiresAtMs: st.offerExpiry(b), OfferSeq: st.OfferSeq,
		IssuedIn: hash, Status: OfferOpen, Used: map[string]string{},
		HostMinted: hostMinted, CountersignedBy: b.CountersignedBy,
	}
	events := []Event{{Kind: EventOfferIssued, Principal: issuer, Subject: b.OfferID}}
	if old != nil && old.Status == OfferOpen {
		old.Status = OfferSuperseded
		old.EndedIn = hash
		events = append(events, Event{Kind: EventOfferSuperseded, Principal: issuer, Subject: old.ID})
	}
	if pendingClass {
		events = append(events, Event{Kind: EventSoloApplied, Principal: issuer, Subject: b.OfferID})
	}
	return events, nil
}

func applyOnboardingRevoke(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b OfferRevokeBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	author, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	o := st.Offers[b.OfferID]
	if o == nil || !st.isAncestor(o.IssuedIn, depsOf(e)) {
		return nil, fmt.Errorf("%w: offer is not in the entry's causal past", ErrConflict)
	}
	if author.ID != st.Owner && author.ID != o.Issuer {
		return nil, fmt.Errorf("%w: only the issuer or the owner revokes an offer", ErrNotAuthorized)
	}
	if o.Status != OfferOpen {
		return nil, fmt.Errorf("%w: offer is not open", ErrConflict)
	}
	o.Status = OfferRevoked
	o.EndedIn = hash
	return []Event{{Kind: EventOfferRevoked, Principal: author.ID, Subject: o.ID}}, nil
}

func applyOnboardingUse(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b OfferUseBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.Device == "" || b.NodeTimeMs <= 0 {
		return nil, fmt.Errorf("%w: use needs a device and a node time", ErrInvalidBody)
	}
	if _, err := st.hostNode(e); err != nil {
		return nil, err
	}
	o := st.Offers[b.OfferID]
	if o == nil || !st.isAncestor(o.IssuedIn, depsOf(e)) {
		// Covers imported accounts too: they only get a passkey through an
		// offer, never from their old passphrase.
		return nil, fmt.Errorf("%w: %v", ErrNotAuthorized, ErrOfferUnknown)
	}
	if err := OfferUsable(st, b.OfferID, b.CodeHash, b.NodeTimeMs); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrConflict, err)
	}
	o.Used[b.CodeHash] = hash
	if len(o.Used) == len(o.CodeHashes) {
		o.Status = OfferUsed
		o.EndedIn = hash
	}
	return []Event{{Kind: EventOfferUsed, Principal: o.Account, Subject: o.ID, Device: b.Device}}, nil
}

func applySessionRevoke(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b SessionRevokeBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.SessionID == "" {
		return nil, fmt.Errorf("%w: empty session id", ErrInvalidBody)
	}
	author, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	if _, done := st.RevokedSessions[b.SessionID]; !done {
		st.RevokedSessions[b.SessionID] = hash
	}
	return []Event{{Kind: EventSessionRevoked, Principal: author.ID, Subject: b.SessionID}}, nil
}

func applySessionRevokeAll(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b SessionRevokeAllBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	author, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	p := st.Principals[b.Principal]
	if p == nil {
		return nil, fmt.Errorf("%w: unknown principal", ErrConflict)
	}
	if author.ID != p.ID && author.ID != st.Owner {
		return nil, fmt.Errorf("%w: only the principal or the owner revokes its sessions", ErrNotAuthorized)
	}
	// The position after this entry: every session certified up to here ends.
	st.SessionsRevokedAt[p.ID] = st.Applied + 1
	return []Event{{Kind: EventSessionsRevoked, Principal: author.ID, Subject: p.ID}}, nil
}
