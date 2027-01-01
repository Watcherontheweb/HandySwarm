package fold

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/genesis"
)

// Sheet kinds (plan 3.9, 3.5). Recovery is instant: it takes effect in the
// entry that carries it.
const (
	KindSheetRotate  = "sheet.rotate"
	KindSheetRecover = "sheet.recover"
)

// Sheet generation statuses.
const (
	SheetActive  = "active"
	SheetRetired = "retired" // ended by a recovery, which carries the next generation
	SheetRevoked = "revoked" // killed by a rotation
)

// Events raised by this file. None carries key material.
const (
	EventSheetRotated   = "sheet.rotated"
	EventSheetRecovered = "sheet.recovered" // alerts every device
	// EventRecoveryPair reports a second, different sheet.recover citing the
	// same (generation, previous_recovery_hash): a duplicate pair for the
	// duplicates slice. The second entry has no other effect.
	EventRecoveryPair = "sheet.recovery_pair"
	// EventSheetOfflineVoided alerts every device that an uncovered,
	// self-admitted sheet entry was void by a newer generation (G3-23).
	EventSheetOfflineVoided = "sheet.offline_voided"
)

// Process risk classes for SheetProcessAllowed.
const (
	RiskLow    = "low"
	RiskMedium = "medium"
	RiskHigh   = "high"
)

// ErrSheetUnverified refuses medium- and high-risk process execution on a
// self-admitted sheet entry no quorum checkpoint has covered yet.
var ErrSheetUnverified = errors.New("fold: sheet entry is not yet covered by a quorum checkpoint")

// ErrGenerationRevoked refuses a sheet entry of a revoked, retired or older
// generation.
var ErrGenerationRevoked = errors.New("fold: sheet generation is revoked or superseded")

// SheetSpec describes one sheet generation: the body of sheet.rotate and the
// new_sheet of sheet.recover. Wraps is opaque to the fold.
type SheetSpec struct {
	Generation   uint32          `json:"generation"`
	SignPub      []byte          `json:"sign_pub"`
	AgeRecipient []byte          `json:"age_recipient"`
	Wraps        json.RawMessage `json:"wraps,omitempty"`
}

// RecoveryCredential is the passkey a sheet recovery binds.
type RecoveryCredential struct {
	ID      string `json:"id"`
	PubCOSE []byte `json:"pub_cose"`
	Alg     int    `json:"alg"`
}

// RecoveryDevice is the device a sheet recovery runs on.
type RecoveryDevice struct {
	Node string `json:"node"`
	Tag  string `json:"tag,omitempty"`
	// TailnetID is the tailnet stable node id the recovered device is bound to (G2-54b), under the rules of
	// device.register: validated, refused with ErrConflict when another active device holds it, and absent means
	// unbound (or, for a device already on record, unchanged).
	TailnetID string `json:"tailnet_id,omitempty"`
}

// SheetRecoverBody is the body of sheet.recover. RecoveryNonce is 32 lower
// case hex characters (the Unix milliseconds and 64 random bits); the fold
// only checks its form. In solo mode the recovered principal is the owner.
type SheetRecoverBody struct {
	Generation           uint32             `json:"generation"`
	RecoveryNonce        string             `json:"recovery_nonce"`
	PreviousRecoveryHash string             `json:"previous_recovery_hash"`
	Credential           RecoveryCredential `json:"credential"`
	Device               RecoveryDevice     `json:"device"`
	NewSheet             *SheetSpec         `json:"new_sheet"`
	// RevokeOthers is the holder's choice (G3-FX19, D109): revoke the holder's other credentials and end their sessions.
	RevokeOthers bool `json:"revoke_others,omitempty"`
}

func init() {
	registerKind(KindSheetRotate, applySheetRotate)
	registerKind(KindSheetRecover, applySheetRecover)
}

// RecoveryChainHead returns the previous_recovery_hash the next sheet.recover
// must cite: the last applied recovery, or the genesis hash before the first.
func RecoveryChainHead(st *State) string {
	if st.RecoveryHead != "" {
		return st.RecoveryHead
	}
	return st.Genesis
}

func genKey(g uint32) string { return strconv.FormatUint(uint64(g), 10) }

func recoveryKey(gen uint32, prev string) string { return genKey(gen) + "/" + prev }

// generation returns the record of generation g. The genesis generation has
// no record until a sheet entry applies; it is derived from st.Sheet without
// storing anything, so a refused entry leaves the state unchanged.
func (st *State) generation(g uint32) *SheetGeneration {
	if rec := st.SheetHistory[genKey(g)]; rec != nil {
		return rec
	}
	if g == st.Sheet.Generation && len(st.Sheet.SignPub) > 0 {
		return &SheetGeneration{Generation: g, SignPub: st.Sheet.SignPub, AgeRecipient: st.Sheet.AgeRecipient, Status: SheetActive, StartedIn: st.Genesis}
	}
	return nil
}

// sheetSignerGeneration resolves a sheet signer to its generation record.
func (st *State) sheetSignerGeneration(s entry.Signer) *SheetGeneration {
	if s.Kind != entry.SignerSheet {
		return nil
	}
	if cur := st.generation(st.Sheet.Generation); cur != nil && hex.EncodeToString(cur.SignPub) == s.ID {
		return cur
	}
	for _, g := range st.SheetHistory {
		if hex.EncodeToString(g.SignPub) == s.ID {
			return g
		}
	}
	for _, g := range st.CoSheets {
		if hex.EncodeToString(g.SignPub) == s.ID {
			return g
		}
	}
	return nil
}

func (st *State) validNextSheet(n *SheetSpec) error {
	if n == nil {
		return fmt.Errorf("%w: missing new sheet", ErrInvalidBody)
	}
	if n.Generation != st.Sheet.Generation+1 {
		return fmt.Errorf("%w: the sheet generation must increase by exactly one", ErrInvalidBody)
	}
	if len(n.SignPub) != 32 || len(n.AgeRecipient) == 0 {
		return fmt.Errorf("%w: new sheet keys", ErrInvalidBody)
	}
	if st.sheetKeyUsed(n.SignPub) {
		return fmt.Errorf("%w: new sheet key was used before", ErrConflict)
	}
	return nil
}

func (st *State) sheetKeyUsed(pub []byte) bool {
	if bytes.Equal(pub, st.Sheet.SignPub) {
		return true
	}
	for _, g := range st.SheetHistory {
		if bytes.Equal(pub, g.SignPub) {
			return true
		}
	}
	for _, g := range st.CoSheets {
		if bytes.Equal(pub, g.SignPub) {
			return true
		}
	}
	return false
}

// advanceSheet ends the current generation with status and makes n active.
func (st *State) advanceSheet(n *SheetSpec, status, hash string) {
	old := st.generation(st.Sheet.Generation)
	if old != nil {
		ended := *old
		ended.Status = status
		ended.RetiredIn = hash
		st.SheetHistory[genKey(old.Generation)] = &ended
	}
	holder := ""
	if old != nil {
		holder = old.Holder
	}
	st.SheetHistory[genKey(n.Generation)] = &SheetGeneration{
		Generation: n.Generation, SignPub: append([]byte{}, n.SignPub...), AgeRecipient: append([]byte{}, n.AgeRecipient...),
		Wraps: append(json.RawMessage{}, n.Wraps...), Status: SheetActive, StartedIn: hash, Holder: holder,
	}
	st.Sheet = genesis.SheetRef{Generation: n.Generation, SignPub: append([]byte{}, n.SignPub...), AgeRecipient: append([]byte{}, n.AgeRecipient...)}
}

// generationHolder is the principal a generation was issued to: the owner unless a holder is recorded (G3-FX16).
func (st *State) generationHolder(g *SheetGeneration) string {
	if g == nil || g.Holder == "" {
		return st.Owner
	}
	return g.Holder
}

// setSheetHolder records who holds the generation just started; the owner is stored as empty.
func (st *State) setSheetHolder(gen uint32, holder string) {
	if g := st.SheetHistory[genKey(gen)]; g != nil {
		if holder == st.Owner {
			holder = ""
		}
		g.Holder = holder
	}
}

// applySheetRotate replaces the sheet and revokes the old generation in the
// same entry. Proof of possession is either the current sheet's signature or
// two active (never pending) owner passkeys on distinct personal devices of
// the owner (G3-23, D30); one passkey alone is refused.
//
// An uncovered, self-admitted sheet entry of the generation this rotation
// supersedes that is not in the rotation's past is void (G3-23 offline
// voiding): the fold is refolded without it, so its effects (a bound
// credential, a sheet it carried) never stand, and the rotation applies.
func applySheetRotate(st *State, e entry.Entry, hash string) ([]Event, error) {
	if e.Signer.Kind == entry.SignerNode {
		return applyInitialSheet(st, e, hash)
	}
	var b SheetSpec
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	offline := st.offlineSuperseded(e, b)
	if len(offline) == 0 {
		return rotateSheet(st, e, hash, b)
	}
	set := map[string]bool{}
	for _, h := range offline {
		set[h] = true
	}
	events, err := voidAfter(st, e, hash, "offline sheet entry superseded by a newer generation",
		func(x entry.Entry) bool {
			h, err := entry.Hash(x)
			return err == nil && set[h]
		},
		func() ([]Event, error) { return rotateSheet(st, e, hash, b) })
	if err != nil {
		return nil, err
	}
	for _, h := range offline {
		if track(st).voids[h] == hash {
			events = append(events, Event{Kind: EventSheetOfflineVoided, Principal: st.Owner, Subject: h})
		}
	}
	return events, nil
}

func rotateSheet(st *State, e entry.Entry, hash string, b SheetSpec) ([]Event, error) {
	principal, device := st.Owner, ""
	sheetSigned := e.Signer.Kind == entry.SignerSheet
	if sheetSigned {
		g := st.sheetSignerGeneration(e.Signer)
		if g == nil || !st.signedBySigner(e) {
			return nil, fmt.Errorf("%w: sheet.rotate signer is not a sheet of this household", ErrNotAuthorized)
		}
		if g.Status != SheetActive || g.Generation != st.Sheet.Generation {
			return nil, ErrGenerationRevoked
		}
	} else {
		author, cred, err := st.author(e)
		if err != nil {
			return nil, err
		}
		if !st.personalOwnerPasskey(cred) || author.ID != st.Owner {
			return nil, fmt.Errorf("%w: rotation needs an active owner passkey on the owner's personal device", ErrNotAuthorized)
		}
		// G3-FX22 (trace G10): a passkey bound by the recovery that issued the current generation may rotate it
		// once, alone; any other rotation needs the second passkey.
		if !st.issuedByRecovery(cred) {
			if err := st.secondPasskey(e, cred); err != nil {
				return nil, err
			}
		}
		principal, device = author.ID, cred.Device
	}
	if err := st.validNextSheet(&b); err != nil {
		return nil, err
	}
	selfAdm := sheetSigned && st.sheetSelfAdmitted(e)
	st.advanceSheet(&b, SheetRevoked, hash)
	if !sheetSigned {
		st.setSheetHolder(b.Generation, principal)
	}
	if selfAdm {
		st.recordUnverified(e, hash)
	}
	return []Event{{Kind: EventSheetRotated, Principal: principal, Subject: genKey(b.Generation), Device: device}}, nil
}

// personalOwnerPasskey reports whether cred is an active owner passkey on a
// device personal to the owner.
func (st *State) personalOwnerPasskey(cred *Credential) bool {
	if cred == nil || cred.Principal != st.Owner || cred.Status != CredActive || cred.Device == "" {
		return false
	}
	d := st.Devices[cred.Device]
	return d != nil && d.Tier == devTierPersonal && d.Principal == st.Owner
}

// secondPasskey applies the two-credential rule (G3-23, D30): besides the
// signer's own passkey, e must carry exactly one signature by another
// credential. One passkey alone never rotates the sheet.
// issuedByRecovery reports whether cred was bound by the sheet.recover entry that started the current generation.
func (st *State) issuedByRecovery(cred *Credential) bool {
	g := st.generation(st.Sheet.Generation)
	return cred.SheetBound && g != nil && g.Status == SheetActive && g.StartedIn != "" && g.StartedIn == cred.AddedBy
}

func (st *State) secondPasskey(e entry.Entry, cred *Credential) error {
	var others []string
	for _, s := range e.Signatures {
		if s.Signer.Kind == entry.SignerCredential && len(s.Sig) > 0 && s.Signer.ID != cred.ID {
			others = append(others, s.Signer.ID)
		}
	}
	if len(others) == 0 {
		return fmt.Errorf("%w: one passkey alone cannot rotate the sheet; it needs a second passkey on another personal device or the sheet", ErrNotAuthorized)
	}
	if len(others) > 1 {
		return fmt.Errorf("%w: rotation carries more than two credentials", ErrNotAuthorized)
	}
	other := others[0]
	c2 := st.Credentials[other]
	if !st.personalOwnerPasskey(c2) {
		return fmt.Errorf("%w: the second credential is not an active owner passkey on a personal device", ErrNotAuthorized)
	}
	d1, d2 := st.Devices[cred.Device], st.Devices[c2.Device]
	if c2.Device == cred.Device || d1.Node == d2.Node {
		return fmt.Errorf("%w: the two credentials must sit on distinct personal devices", ErrNotAuthorized)
	}
	return nil
}

func validRecoverBody(b SheetRecoverBody) error {
	if !isLowerHex(b.RecoveryNonce, 32) {
		return fmt.Errorf("%w: recovery nonce", ErrInvalidBody)
	}
	if b.PreviousRecoveryHash == "" || b.Credential.ID == "" || len(b.Credential.PubCOSE) == 0 || !validAlg(b.Credential.Alg) {
		return fmt.Errorf("%w: recovery credential or previous hash", ErrInvalidBody)
	}
	if b.Device.Node == "" {
		return fmt.Errorf("%w: recovery device", ErrInvalidBody)
	}
	if b.Device.Tag != "" && !validDevTier(b.Device.Tag) {
		return fmt.Errorf("%w: device tag", ErrInvalidBody)
	}
	if b.Device.TailnetID != "" && !ValidTailnetID(b.Device.TailnetID) {
		return fmt.Errorf("%w: tailnet id", ErrInvalidBody)
	}
	return nil
}

// applySheetRecover binds a new, active passkey for the owner on the recovery
// device and moves the sheet to the generation the entry carries.
func applySheetRecover(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b SheetRecoverBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if err := validRecoverBody(b); err != nil {
		return nil, err
	}
	signerGen := st.sheetSignerGeneration(e.Signer)
	if signerGen == nil || !st.signedBySigner(e) {
		return nil, fmt.Errorf("%w: sheet.recover is signed by the sheet", ErrNotAuthorized)
	}
	co := st.isCoSheet(signerGen)
	selfAdm := !co && st.sheetSelfAdmitted(e)
	key := recoveryKey(b.Generation, b.PreviousRecoveryHash)
	if prior, seen := st.RecoveryKeys[key]; !co && seen && signerGen.Generation == b.Generation {
		// A second recovery from the same point: record the pair only.
		hashes := append(append([]string{}, prior...), hash)
		sort.Strings(hashes)
		st.RecoveryKeys[key] = hashes
		return []Event{{Kind: EventRecoveryPair, Principal: st.Owner, Subject: key}}, nil
	}
	if co {
		// A co-owner's own backupKey (G3-FX17): its chain is its own generation line, started by the entry that issued it.
		if signerGen.Status != SheetActive {
			return nil, ErrGenerationRevoked
		}
		if b.Generation != signerGen.Generation {
			return nil, fmt.Errorf("%w: recovery names generation %d, active is %d", ErrInvalidBody, b.Generation, signerGen.Generation)
		}
		if b.PreviousRecoveryHash != signerGen.StartedIn {
			return nil, fmt.Errorf("%w: previous_recovery_hash is not the start of this backupKey generation", ErrConflict)
		}
		if err := st.validCoSheet(b.NewSheet, signerGen.Generation+1); err != nil {
			return nil, err
		}
	} else {
		if signerGen.Status != SheetActive || signerGen.Generation != st.Sheet.Generation || b.Generation < st.Sheet.Generation {
			return nil, ErrGenerationRevoked
		}
		if b.Generation != st.Sheet.Generation {
			return nil, fmt.Errorf("%w: recovery names generation %d, active is %d", ErrInvalidBody, b.Generation, st.Sheet.Generation)
		}
		if b.PreviousRecoveryHash != RecoveryChainHead(st) {
			return nil, fmt.Errorf("%w: previous_recovery_hash is not the recovery chain head", ErrConflict)
		}
		if err := st.validNextSheet(b.NewSheet); err != nil {
			return nil, err
		}
	}
	if _, exists := st.Credentials[b.Credential.ID]; exists {
		return nil, fmt.Errorf("%w: credential id already exists", ErrConflict)
	}
	owner := st.Principals[st.generationHolder(signerGen)]
	if owner == nil {
		return nil, fmt.Errorf("%w: no holder for the sheet generation", ErrConflict)
	}

	// The device, by the recovery rule of the devices slice: personal unless
	// tagged shared; a node personal to someone else gives a shared record of
	// its own and leaves that registration as it is.
	tier := devTierPersonal
	if b.Device.Tag == devTierShared {
		tier = devTierShared
	}
	id := b.Device.Node
	if tier == devTierPersonal {
		if other := st.personalHolder(b.Device.Node, ""); other != nil && other.Principal != owner.ID {
			tier = devTierShared
			id = b.Device.Node + recoveryDeviceSuffix
		}
	}
	// An id another active device holds is refused before anything changes (G2-54b).
	if b.Device.TailnetID != "" && st.tailnetHolder(b.Device.TailnetID, id) != nil {
		return nil, fmt.Errorf("%w: tailnet id is bound to another device", ErrConflict)
	}
	st.setNodeTier(st.nodeFor(b.Device.Node), tier)
	d := st.Devices[id]
	if d == nil {
		d = &Device{ID: id, Node: b.Device.Node}
		st.Devices[id] = d
	}
	d.Principal, d.Tier, d.Tag, d.Recovery, d.RegisteredIn = owner.ID, tier, b.Device.Tag, true, hash
	if b.Device.TailnetID != "" {
		d.TailnetID = b.Device.TailnetID
	}

	st.Credentials[b.Credential.ID] = &Credential{
		ID: b.Credential.ID, Principal: owner.ID, PubCOSE: append([]byte{}, b.Credential.PubCOSE...), Alg: b.Credential.Alg,
		Device: id, Status: CredActive, AddedBy: hash, ActivatedBy: hash, SheetBound: true,
		NotIndependent: tier != devTierPersonal,
	}
	if b.RevokeOthers {
		for id, c := range st.Credentials {
			if c.Principal == owner.ID && id != b.Credential.ID && (c.Status == CredActive || c.Status == CredPending) {
				c.Status = CredRevoked
			}
		}
		st.SessionsRevokedAt[owner.ID] = st.Applied + 1
	}
	if co {
		holder := signerGen.Holder
		st.endCoSheet(signerGen, SheetRetired, hash)
		st.addCoSheet(holder, b.NewSheet, hash)
		st.openRecoveryNotices(hash, owner.ID, b, signerGen.Generation, b.NewSheet.Generation)
		return []Event{{Kind: EventSheetRecovered, Principal: owner.ID, Subject: b.Credential.ID, Device: b.Device.Node}}, nil
	}
	st.advanceSheet(b.NewSheet, SheetRetired, hash)
	st.RecoveryHead = hash
	st.RecoveryKeys[key] = []string{hash}
	if selfAdm {
		st.recordUnverified(e, hash)
	}
	st.openRecoveryNotices(hash, owner.ID, b, signerGen.Generation, b.NewSheet.Generation)
	return []Event{{Kind: EventSheetRecovered, Principal: owner.ID, Subject: b.Credential.ID, Device: b.Device.Node}}, nil
}

// signedBySigner reports whether the entry carries a signature by its own
// signer; the bytes are checked by the Verifier.
func (st *State) signedBySigner(e entry.Entry) bool {
	for _, s := range e.Signatures {
		if s.Signer == e.Signer && len(s.Sig) > 0 {
			return true
		}
	}
	return false
}

// sheetSelfAdmitted reports whether the sheet entry e is self-admitted: it
// carries the D10 self-admission marker, or the node that admitted it is not
// an active trusted node of the household. An entry with no admission (Gate 2
// form) is not tracked.
func (st *State) sheetSelfAdmitted(e entry.Entry) bool {
	if selfAdmitted(e) {
		return true
	}
	if e.Admission == nil {
		return false
	}
	n := st.Nodes[e.Admission.Node]
	return n == nil || n.Status != "" || n.Tier != TierTrusted
}

// recordUnverified records a self-admitted sheet entry. It is covered when the
// cover hook (G3-08) reports a covering quorum checkpoint as it applies; an
// entry carrying the self-admission marker is held by the Folder until then.
func (st *State) recordUnverified(e entry.Entry, hash string) {
	_, covered := coveringHeads(st, e)
	st.UnverifiedSheet[hash] = &UnverifiedSheetRecord{Entry: hash, SelfAdmitted: true, Covered: covered}
}

// Unverified reports whether hash is a self-admitted sheet entry that no
// quorum checkpoint covered: the freshness and dispatch checks treat it as
// unverified.
func Unverified(st *State, hash string) bool {
	rec := st.UnverifiedSheet[hash]
	return rec != nil && rec.SelfAdmitted && !rec.Covered
}

// SheetProcessAllowed refuses medium- and high-risk process execution that
// rests on an unverified sheet entry; low risk is allowed.
func SheetProcessAllowed(st *State, hash, risk string) error {
	switch risk {
	case RiskLow:
		return nil
	case RiskMedium, RiskHigh:
		if Unverified(st, hash) {
			return fmt.Errorf("%w: %s-risk process", ErrSheetUnverified, risk)
		}
		return nil
	}
	return fmt.Errorf("%w: unknown process risk", ErrInvalidBody)
}

// offlineSuperseded lists the uncovered, self-admitted sheet entries that the
// rotation e supersedes: signed by the generation e rotates away from (its
// sheet signer, or the generation before the one it carries) and not in e's
// past. voidAfter skips any that are ancestors or already void.
func (st *State) offlineSuperseded(e entry.Entry, b SheetSpec) []string {
	tr := track(st)
	deps := depsOf(e)
	var out []string
	for h, rec := range st.UnverifiedSheet {
		if !rec.SelfAdmitted || rec.Covered {
			continue
		}
		x, ok := tr.byHash[h]
		if !ok || st.isAncestor(h, deps) {
			continue
		}
		g := st.sheetSignerGeneration(x.Signer)
		if g == nil {
			continue
		}
		if e.Signer.Kind == entry.SignerSheet {
			if hex.EncodeToString(g.SignPub) != e.Signer.ID {
				continue
			}
		} else {
			// G3-FX18 (D108): only a backupKey-signed entry may void a backupKey entry; a two-passkey
			// rotation never does.
			continue
		}
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}
