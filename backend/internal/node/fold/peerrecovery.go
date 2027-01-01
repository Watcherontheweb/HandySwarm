package fold

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"skeinworks/shim/internal/node/entry"
)

// G3-35: peer recovery entries (plan 4.6, 0.5 item 6, 3.7, owner ruling 6).
// Peer recovery is instant and verifiable on every node, and nobody but the
// target ever sees the code:
//
//   - recovery.offer {target, recovery_id, code_pub, code_hash}, signed by the
//     recoverer's passkey from a personal device. The recoverer is an
//     independent peer of the target or its strictly higher creator, with
//     rank at or above the target's and a capability superset (4.5 rule 3),
//     and never the target. A minor target only by its guardian or the owner (G3-38b).
//   - recovery.register {recovery_id, credential_id, pub_cose, alg, device},
//     signed by the Ed25519 key derived from the code (peerrecover.CodeKey);
//     the fold checks the signature against the offer's code_pub. The
//     credential is not usable until bound. A second registration for the
//     same recovery id is refused: the code was already used.
//   - recovery.bind {target, recovery_id, credential_id, pub_hash}, signed by
//     the same recoverer's passkey from a personal device after typing the
//     read-back code: the named credential is active at once (never pending),
//     the target's other sessions are revoked and nothing else changes. The
//     device registers with its tagged tier, or shared (a record of its own)
//     when the node is personal to someone else; that record leaves the other
//     principal's device unchanged and never counts toward independence.
//
// The records are append-only annotations (offer, register, bind keyed by the
// recovery id); State gains no field. Nothing here reads a clock: no
// cooling-off and no elapsed time are involved.

// SignerRecoveryCode is the signer kind of recovery.register: the id is the
// hex code public key of the offer.
const SignerRecoveryCode = "recovery_code"

// Annotation kinds of this file: Subject the recovery id, Entry the entry,
// Reason the target (offer) or the credential id (register, bind).
const (
	AnnotationRecoveryOffer    = "peer_recovery.offer"
	AnnotationRecoveryRegister = "peer_recovery.register"
	AnnotationRecoveryBind     = "peer_recovery.bind"
)

// Events of this file. EventPeerRecoveryNotice goes to every pre-existing
// credential of the target (Subject the credential), EventPeerRecoveryPeerNotice
// to every user of the target's rank or higher (Subject the user).
const (
	EventPeerRecoveryOffered    = "peer_recovery.offered"
	EventPeerRecoveryRegistered = "peer_recovery.registered"
	EventPeerRecoveryBound      = "peer_recovery.bound"
	EventPeerRecoveryNotice     = "peer_recovery.notice"
	EventPeerRecoveryPeerNotice = "peer_recovery.peer_notice"
)

// peerRecoveryDeviceSuffix keys the shared device record of a peer recovery on
// a node personal to someone else.
const peerRecoveryDeviceSuffix = ":peer-recovery"

// ErrRecoveryCodeUsed refuses a second registration or bind for one recovery
// id.
var ErrRecoveryCodeUsed = errors.New("fold: recovery code already used")

// RecoveryOfferBody is the body of recovery.offer.
type RecoveryOfferBody struct {
	Target     string `json:"target"`
	RecoveryID string `json:"recovery_id"`
	CodePub    []byte `json:"code_pub"`
	CodeHash   string `json:"code_hash"`
}

// RecoveryRegisterBody is the body of recovery.register.
type RecoveryRegisterBody struct {
	RecoveryID   string         `json:"recovery_id"`
	CredentialID string         `json:"credential_id"`
	PubCOSE      []byte         `json:"pub_cose"`
	Alg          int            `json:"alg"`
	Device       RecoveryDevice `json:"device"`
}

// RecoveryBindBody is the body of recovery.bind. ContentKey is reserved for
// the new content-key generation of the bound credential (G3-41); optional
// and not read until then.
type RecoveryBindBody struct {
	Target       string          `json:"target"`
	RecoveryID   string          `json:"recovery_id"`
	CredentialID string          `json:"credential_id"`
	PubHash      string          `json:"pub_hash"`
	ContentKey   json.RawMessage `json:"content_key,omitempty"`
}

func init() {
	registerKind(KindRecoveryOffer, applyRecoveryOffer)
	registerKind(KindRecoveryRegister, applyRecoveryRegister)
	registerKind(KindRecoveryBind, applyRecoveryBind)
}

// recoveryRecord returns the annotation of kind for the recovery id; with deps
// set, only one in the causal past of an entry with those parents.
func (st *State) recoveryRecord(kind, rid string, deps []string) (AnnotationRecord, bool) {
	for _, a := range st.Annotations {
		if a.Kind != kind || a.Subject != rid {
			continue
		}
		if deps != nil && !st.isAncestor(a.Entry, deps) {
			continue
		}
		return a, true
	}
	return AnnotationRecord{}, false
}

// RecoveryOfferOf returns the body of the offer for a recovery id.
func RecoveryOfferOf(st *State, rid string) (*RecoveryOfferBody, bool) {
	a, ok := st.recoveryRecord(AnnotationRecoveryOffer, rid, nil)
	if !ok {
		return nil, false
	}
	x, ok := track(st).byHash[a.Entry]
	if !ok {
		return nil, false
	}
	var b RecoveryOfferBody
	if decodeStrict(x.Body, &b) != nil {
		return nil, false
	}
	return &b, true
}

// mayRecover checks the recoverer rule at the view: an independent peer of the
// target or its strictly higher creator, rank at or above and a capability
// superset, never the target, and no minor target.
func mayRecover(v *View, recoverer, target string) error {
	if recoverer == target {
		return fmt.Errorf("%w: the recoverer is never the principal being bound", ErrNotAuthorized)
	}
	tp, ok := v.Principal(target)
	if !ok || tp.AccountType != AccountHuman {
		return fmt.Errorf("%w: unknown target", ErrNotAuthorized)
	}
	if RankOf(v, target) == RankMinor {
		// G3-38b (plan 4.6): a minor is recovered only by one of its guardians
		// or by the owner.
		if st := v.State(); st != nil && (recoverer == st.Owner || isGuardian(st, target, recoverer)) {
			return nil
		}
		return fmt.Errorf("%w: a minor is recovered only by one of its guardians or the owner", ErrNotAuthorized)
	}
	if !RankAtLeast(RankOf(v, recoverer), RankOf(v, target)) {
		return fmt.Errorf("%w: the recoverer's rank is below the target's", ErrNotAuthorized)
	}
	if !CapabilitySuperset(v, recoverer, target) {
		return fmt.Errorf("%w: the recoverer lacks a capability the target holds", ErrNotAuthorized)
	}
	if ok, why := IndependentWhy(v, recoverer, target); !ok && !CreatorOverride(v, recoverer, target) {
		return fmt.Errorf("%w: the recoverer is not independent of the target: %s", ErrNotAuthorized, strings.Join(why, ", "))
	}
	return nil
}

func applyRecoveryOffer(st *State, e entry.Entry, hash string) ([]Event, error) {
	if !Multi(st) {
		return nil, fmt.Errorf("%w: peer recovery", ErrNotInSoloMode)
	}
	var b RecoveryOfferBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.Target == "" || b.RecoveryID == "" || len(b.CodePub) != ed25519.PublicKeySize || !isLowerHex(b.CodeHash, 64) {
		return nil, fmt.Errorf("%w: offer needs a target, a recovery id, a code key and a code hash", ErrInvalidBody)
	}
	author, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	if err := RequirePersonalDevice(st, e); err != nil {
		return nil, err
	}
	if err := mayRecover(AtParents(st, e), author.ID, b.Target); err != nil {
		return nil, err
	}
	if _, dup := st.recoveryRecord(AnnotationRecoveryOffer, b.RecoveryID, nil); dup {
		return nil, fmt.Errorf("%w: recovery id already offered", ErrConflict)
	}
	st.Annotations = append(st.Annotations, AnnotationRecord{Kind: AnnotationRecoveryOffer, Subject: b.RecoveryID, Entry: hash, Reason: b.Target})
	return []Event{{Kind: EventPeerRecoveryOffered, Principal: author.ID, Subject: b.Target}}, nil
}

// offerAt returns the offer for rid in the causal past of e, with its author.
func (st *State) offerAt(e entry.Entry, rid string) (*RecoveryOfferBody, string, bool) {
	a, ok := st.recoveryRecord(AnnotationRecoveryOffer, rid, depsOf(e))
	if !ok {
		return nil, "", false
	}
	x, ok := track(st).byHash[a.Entry]
	if !ok {
		return nil, "", false
	}
	var b RecoveryOfferBody
	if decodeStrict(x.Body, &b) != nil {
		return nil, "", false
	}
	author := ""
	if c := st.Credentials[x.Signer.ID]; x.Signer.Kind == entry.SignerCredential && c != nil {
		author = c.Principal
	}
	return &b, author, true
}

func applyRecoveryRegister(st *State, e entry.Entry, hash string) ([]Event, error) {
	if !Multi(st) {
		return nil, fmt.Errorf("%w: peer recovery", ErrNotInSoloMode)
	}
	var b RecoveryRegisterBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.RecoveryID == "" || b.CredentialID == "" || len(b.PubCOSE) == 0 || !validAlg(b.Alg) || b.Device.Node == "" {
		return nil, fmt.Errorf("%w: registration needs a recovery id, a credential and a device", ErrInvalidBody)
	}
	if b.Device.Tag != "" && !validDevTier(b.Device.Tag) {
		return nil, fmt.Errorf("%w: device tag", ErrInvalidBody)
	}
	if b.Device.TailnetID != "" && !ValidTailnetID(b.Device.TailnetID) {
		return nil, fmt.Errorf("%w: tailnet id", ErrInvalidBody)
	}
	offer, _, ok := st.offerAt(e, b.RecoveryID)
	if !ok {
		return nil, fmt.Errorf("%w: no offer for this recovery id in the entry's causal past", ErrNotAuthorized)
	}
	if !codeSigned(e, offer.CodePub) {
		return nil, fmt.Errorf("%w: registration is not signed by the offer's code key", ErrNotAuthorized)
	}
	if _, used := st.recoveryRecord(AnnotationRecoveryRegister, b.RecoveryID, nil); used {
		return nil, fmt.Errorf("%w: code already used for recovery %s", ErrRecoveryCodeUsed, b.RecoveryID)
	}
	if _, exists := st.Credentials[b.CredentialID]; exists {
		return nil, fmt.Errorf("%w: credential id already exists", ErrConflict)
	}
	st.Annotations = append(st.Annotations, AnnotationRecord{Kind: AnnotationRecoveryRegister, Subject: b.RecoveryID, Entry: hash, Reason: b.CredentialID})
	return []Event{{Kind: EventPeerRecoveryRegistered, Principal: offer.Target, Subject: b.CredentialID, Device: b.Device.Node}}, nil
}

// codeSigned reports whether e is signed, as its signer, by the code key pub
// and the signature verifies over the entry hash (which covers the new public
// key and the recovery id in the body).
func codeSigned(e entry.Entry, pub []byte) bool {
	want := entry.Signer{Kind: SignerRecoveryCode, ID: hex.EncodeToString(pub)}
	if e.Signer != want || len(pub) != ed25519.PublicKeySize {
		return false
	}
	for _, s := range e.Signatures {
		if s.Signer == want && entry.VerifyEd25519(e, s, ed25519.PublicKey(pub)) == nil {
			return true
		}
	}
	return false
}

func applyRecoveryBind(st *State, e entry.Entry, hash string) ([]Event, error) {
	if !Multi(st) {
		return nil, fmt.Errorf("%w: peer recovery", ErrNotInSoloMode)
	}
	var b RecoveryBindBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.Target == "" || b.RecoveryID == "" || b.CredentialID == "" || !isLowerHex(b.PubHash, 64) {
		return nil, fmt.Errorf("%w: bind needs a target, a recovery id, a credential and its key hash", ErrInvalidBody)
	}
	author, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	if err := RequirePersonalDevice(st, e); err != nil {
		return nil, err
	}
	offer, recoverer, ok := st.offerAt(e, b.RecoveryID)
	if !ok || offer.Target != b.Target {
		return nil, fmt.Errorf("%w: no offer for this target and recovery id in the entry's causal past", ErrNotAuthorized)
	}
	if author.ID != recoverer {
		return nil, fmt.Errorf("%w: only the recoverer who made the offer binds it", ErrNotAuthorized)
	}
	if _, used := st.recoveryRecord(AnnotationRecoveryBind, b.RecoveryID, nil); used {
		return nil, fmt.Errorf("%w: code already used: recovery %s is bound", ErrRecoveryCodeUsed, b.RecoveryID)
	}
	ra, ok := st.recoveryRecord(AnnotationRecoveryRegister, b.RecoveryID, depsOf(e))
	if !ok {
		return nil, fmt.Errorf("%w: no registration for this recovery id in the entry's causal past", ErrConflict)
	}
	rx, ok := track(st).byHash[ra.Entry]
	var reg RecoveryRegisterBody
	if !ok || decodeStrict(rx.Body, &reg) != nil {
		return nil, fmt.Errorf("%w: registration not on record", ErrConflict)
	}
	sum := sha256.Sum256(reg.PubCOSE)
	if reg.CredentialID != b.CredentialID || hex.EncodeToString(sum[:]) != b.PubHash {
		return nil, fmt.Errorf("%w: the bind names another credential or key than the registration", ErrConflict)
	}
	if err := mayRecover(AtParents(st, e), author.ID, b.Target); err != nil {
		return nil, err
	}
	if _, exists := st.Credentials[b.CredentialID]; exists {
		return nil, fmt.Errorf("%w: credential id already exists", ErrConflict)
	}
	target := st.Principals[b.Target]

	// The device: its tagged tier, or a shared record of its own when the node
	// is personal to someone else (the other registration is not touched).
	tier, id := devTierPersonal, reg.Device.Node
	if reg.Device.Tag == devTierShared {
		tier = devTierShared
	}
	if tier == devTierPersonal {
		if other := st.personalHolder(reg.Device.Node, ""); other != nil && other.Principal != target.ID {
			tier, id = devTierShared, reg.Device.Node+peerRecoveryDeviceSuffix
		}
	}
	if reg.Device.TailnetID != "" && st.tailnetHolder(reg.Device.TailnetID, id) != nil {
		return nil, fmt.Errorf("%w: tailnet id is bound to another device", ErrConflict)
	}
	var notify []string
	for cid, c := range st.Credentials {
		if c.Principal == target.ID {
			notify = append(notify, cid)
		}
	}
	sort.Strings(notify)

	d := st.Devices[id]
	if d == nil {
		d = &Device{ID: id, Node: reg.Device.Node}
		st.Devices[id] = d
	}
	d.Principal, d.Tier, d.Tag, d.Recovery, d.RegisteredIn = target.ID, tier, reg.Device.Tag, true, hash
	if reg.Device.TailnetID != "" {
		d.TailnetID = reg.Device.TailnetID
	}
	st.Credentials[b.CredentialID] = &Credential{
		ID: b.CredentialID, Principal: target.ID, PubCOSE: append([]byte{}, reg.PubCOSE...), Alg: reg.Alg,
		Device: id, Status: CredActive, AddedBy: ra.Entry, ActivatedBy: hash, NotIndependent: tier != devTierPersonal,
	}
	st.SessionsRevokedAt[target.ID] = st.Applied + 1
	st.Annotations = append(st.Annotations, AnnotationRecord{Kind: AnnotationRecoveryBind, Subject: b.RecoveryID, Entry: hash, Reason: b.CredentialID})

	events := []Event{
		{Kind: EventPeerRecoveryBound, Principal: author.ID, Subject: b.CredentialID, Device: reg.Device.Node},
		{Kind: EventSessionsRevoked, Principal: author.ID, Subject: target.ID},
	}
	for _, cid := range notify {
		events = append(events, Event{Kind: EventPeerRecoveryNotice, Principal: author.ID, Subject: cid, Device: st.Credentials[cid].Device})
	}
	var peers []string
	for pid, p := range st.Principals {
		if pid != target.ID && p.AccountType == AccountHuman && RankAtLeast(p.Rank, target.Rank) {
			peers = append(peers, pid)
		}
	}
	sort.Strings(peers)
	for _, pid := range peers {
		events = append(events, Event{Kind: EventPeerRecoveryPeerNotice, Principal: author.ID, Subject: pid})
	}
	return events, nil
}
