package fold

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"skeinworks/shim/internal/node/entry"
)

// Device entry kinds (plan 3.7, Gate 2 solo mode).
const (
	KindDeviceRegister = "device.register"
	KindDevicePromote  = "device.promote"
	KindDeviceTierSet  = "device.tier_set"
)

// Events raised by this file. None carries key material.
const (
	EventDeviceRegistered = "device.registered"
	EventDevicePromoted   = "device.promoted"
	EventDeviceTierSet    = "device.tier_set"
	// EventDevicePersonalVoid: a personal registration or tier change lost to
	// a concurrent one on the same node (G3-31c) and applied with no effect.
	EventDevicePersonalVoid = "device.personal_void"
)

// Device tiers. The wire values are "personal" and "shared". These names are
// unexported and distinct from the tier constants owned by state.go so that
// nothing there is redeclared here.
const (
	devTierPersonal = "personal"
	devTierShared   = "shared"
)

// Node tiers. In solo mode every node is trusted unless it is marked shared.
const (
	nodeTierTrusted = "trusted"
	nodeTierShared  = "shared"
)

// TagMinorUsed is a tag Gate 2 refuses: solo mode has no minors.
const TagMinorUsed = "minor_used"

// sheetRecoverPrefix marks the sheet-recovery entry kind. The recovery flag is
// derived from the kind, never from the body, so a client cannot ask for it.
const sheetRecoverPrefix = "sheet.recover"

// recoveryDeviceSuffix keys the device record a sheet recovery creates when
// the node is already personal to another principal.
const recoveryDeviceSuffix = ":sheet-recovery"

// Authority kinds that must be countersigned from a personal device.
const (
	kindGrantIssue = "grant.issue"
	kindRankChange = "rank.change"
	kindRoleGrant  = "role.grant"
	kindRoleRevoke = "role.revoke"
)

// ErrUnregisteredDevice refuses anything an unregistered device may not
// produce.
var ErrUnregisteredDevice = errors.New("fold: unregistered device")

// DeviceRegisterBody is the body of device.register. Recovery is not part of
// the body: the fold sets the recovery flag only for the sheet-recovery kind.
type DeviceRegisterBody struct {
	Node      string `json:"node"`
	Tier      string `json:"tier"`
	Tag       string `json:"tag,omitempty"`
	Principal string `json:"principal"`
	// TailnetID is the tailnet stable node id the device enrolls with (G2-54). Optional: an entry without it still
	// folds and leaves the device unbound. A re-enrolment that carries one replaces the old binding; one that
	// carries none leaves it as it was.
	TailnetID string `json:"tailnet_id,omitempty"`
}

// maxTailnetIDLen bounds a tailnet id. Real ones are short; the bound keeps a hostile body small.
const maxTailnetIDLen = 128

// ValidTailnetID reports whether id can be bound as a tailnet id: printable ASCII without spaces, 1 to 128 bytes.
func ValidTailnetID(id string) bool {
	if id == "" || len(id) > maxTailnetIDLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		if c := id[i]; c <= ' ' || c >= 0x7f {
			return false
		}
	}
	return true
}

// deviceActive reports whether a device may act: it has an owner and has not been revoked.
func deviceActive(d *Device) bool {
	return d != nil && d.Principal != "" && (d.Status == "" || d.Status == "active")
}

// DeviceByTailnet resolves a tailnet stable node id to the one active device bound to it (G2-54). Anything else
// is refused: an empty or unknown id, a revoked or ownerless device, a quarantined node, and an id held by more
// than one active device (the fold never produces that, but a state that does must not pick one).
func (st *State) DeviceByTailnet(tailnetID string) (*Device, bool) {
	if st == nil || tailnetID == "" {
		return nil, false
	}
	var found *Device
	for _, d := range st.Devices {
		if d == nil || d.TailnetID != tailnetID || !deviceActive(d) {
			continue
		}
		if found != nil {
			return nil, false
		}
		found = d
	}
	if found == nil {
		return nil, false
	}
	if n := st.Nodes[found.Node]; n != nil && n.Status != "" {
		return nil, false
	}
	return found, true
}

// tailnetHolder returns an active device other than except that holds tailnetID, in device id order.
func (st *State) tailnetHolder(tailnetID, except string) *Device {
	ids := make([]string, 0, len(st.Devices))
	for id, d := range st.Devices {
		if d != nil && id != except && d.TailnetID == tailnetID && deviceActive(d) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	sort.Strings(ids)
	return st.Devices[ids[0]]
}

// DevicePromoteBody promotes a shared device to personal. Cosigner names the
// credential that co-signs the promotion.
type DevicePromoteBody struct {
	Device   string `json:"device"`
	Cosigner string `json:"cosigner"`
}

// DeviceTierSetBody sets the tier of a registered device.
type DeviceTierSetBody struct {
	Device string `json:"device"`
	Tier   string `json:"tier"`
}

func init() {
	registerKind(KindDeviceRegister, applyDeviceRegister)
	registerKind(KindDevicePromote, applyDevicePromote)
	registerKind(KindDeviceTierSet, applyDeviceTierSet)
}

// isSheetRecovery reports whether the entry is the sheet-recovery ceremony.
func isSheetRecovery(e entry.Entry) bool {
	return strings.HasPrefix(e.Kind, sheetRecoverPrefix)
}

func validDevTier(t string) bool { return t == devTierPersonal || t == devTierShared }

// requestedTier applies the tag rule: a tag always wins over the requested
// tier, and an untagged device registers as shared.
func requestedTier(b DeviceRegisterBody) (string, error) {
	if b.Tag != "" {
		if b.Tag == TagMinorUsed {
			return "", fmt.Errorf("%w: %s", ErrNotInGate2, TagMinorUsed)
		}
		if !validDevTier(b.Tag) {
			return "", fmt.Errorf("%w: device tag", ErrInvalidBody)
		}
		return b.Tag, nil
	}
	if b.Tier != "" && !validDevTier(b.Tier) {
		return "", fmt.Errorf("%w: device tier", ErrInvalidBody)
	}
	return devTierShared, nil
}

// nodeFor returns the node record, creating it trusted when new.
func (st *State) nodeFor(id string) *Node {
	if st.Nodes == nil {
		st.Nodes = map[string]*Node{}
	}
	n := st.Nodes[id]
	if n == nil {
		n = &Node{Tier: nodeTierTrusted}
		st.Nodes[id] = n
	}
	return n
}

// setNodeTier keeps the node tier in step with the device tier: a shared
// device marks its node shared, a personal device leaves it trusted.
func (st *State) setNodeTier(n *Node, tier string) {
	if n == nil {
		return
	}
	if tier == devTierShared {
		n.Tier = nodeTierShared
		return
	}
	if n.Tier != nodeTierShared {
		n.Tier = nodeTierTrusted
	}
}

// personalHolder returns the device that is personal on node for a principal
// other than except, or nil when no other principal holds it. The scan is
// ordered by device id so the fold never depends on map order.
func (st *State) personalHolder(node, except string) *Device {
	ids := make([]string, 0, len(st.Devices))
	for id, d := range st.Devices {
		if d == nil || d.Node != node || d.Tier != devTierPersonal {
			continue
		}
		if d.ID == except || d.Principal == except {
			continue
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return nil
	}
	sort.Strings(ids)
	return st.Devices[ids[0]]
}

// RegisterGenesisDevice marks the genesis device of a principal as personal.
// The genesis device is the only device that exists before any entry.
func RegisterGenesisDevice(st *State, principal, node string) error {
	if st == nil || principal == "" || node == "" {
		return fmt.Errorf("%w: genesis device", ErrInvalidBody)
	}
	p := st.Principals[principal]
	if p == nil {
		return fmt.Errorf("%w: unknown principal", ErrNotAuthorized)
	}
	if st.Devices == nil {
		st.Devices = map[string]*Device{}
	}
	st.setNodeTier(st.nodeFor(node), devTierPersonal)
	st.Devices[node] = &Device{ID: node, Node: node, Principal: p.ID, Tier: devTierPersonal}
	return nil
}

func applyDeviceRegister(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b DeviceRegisterBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if b.Node == "" || b.Principal == "" {
		return nil, fmt.Errorf("%w: node and principal", ErrInvalidBody)
	}
	if b.TailnetID != "" && !ValidTailnetID(b.TailnetID) {
		return nil, fmt.Errorf("%w: tailnet id", ErrInvalidBody)
	}
	tier, err := requestedTier(b)
	if err != nil {
		return nil, err
	}
	p := st.Principals[b.Principal]
	if p == nil || (p.CreatedIn != st.Genesis && !st.isAncestor(p.CreatedIn, depsOf(e))) {
		return nil, fmt.Errorf("%w: unknown principal", ErrNotAuthorized)
	}
	recovery := isSheetRecovery(e)
	// The signer must be an active credential (never pending or revoked, and
	// not a node, sheet or session key). The sheet-recovery kind is the one
	// ceremony whose signer is the sheet.
	if !recovery {
		author, _, aerr := st.author(e)
		if aerr != nil {
			return nil, aerr
		}
		if author.ID != p.ID {
			return nil, fmt.Errorf("%w: registering a device for another person", ErrNotAuthorized)
		}
	}
	id := b.Node
	if tier == devTierPersonal && !recovery {
		lose, err := st.resolvePersonal(b.Node, p.ID, "", e, hash)
		if err != nil {
			return nil, err
		}
		if lose {
			return []Event{{Kind: EventDevicePersonalVoid, Principal: p.ID, Subject: b.Node, Device: b.Node}}, nil
		}
	}
	if tier == devTierPersonal {
		if other := st.personalHolder(b.Node, ""); other != nil && other.Principal != p.ID {
			if !recovery {
				return nil, fmt.Errorf("%w: node is personal to another principal", ErrConflict)
			}
			// Inside a sheet recovery the device lands shared and the first
			// principal's registration is left unchanged.
			tier = devTierShared
			id = b.Node + recoveryDeviceSuffix
		}
	}
	if st.Devices == nil {
		st.Devices = map[string]*Device{}
	}
	// A tailnet id binds to one active device. A claim on an id another active device holds is refused outright,
	// so the fold never holds an id twice (G2-54).
	if b.TailnetID != "" {
		if other := st.tailnetHolder(b.TailnetID, id); other != nil {
			return nil, fmt.Errorf("%w: tailnet id is bound to another device", ErrConflict)
		}
	}
	st.setNodeTier(st.nodeFor(b.Node), tier)
	d := st.Devices[id]
	created := d == nil
	if d == nil {
		d = &Device{ID: id, Node: b.Node, Principal: p.ID, Tier: tier, RegisteredIn: hash}
		st.Devices[id] = d
	} else {
		d.Principal = p.ID
		d.Tier = tier
	}
	if b.TailnetID != "" {
		d.TailnetID = b.TailnetID
	}
	kind := EventDeviceRegistered
	if !created {
		kind = EventDevicePromoted
	}
	return []Event{{Kind: kind, Principal: p.ID, Subject: d.ID, Device: d.Node}}, nil
}

func applyDevicePromote(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b DevicePromoteBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	author, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	d := st.Devices[b.Device]
	if d == nil {
		return nil, fmt.Errorf("%w: no such device", ErrConflict)
	}
	if d.Tier == devTierPersonal {
		return nil, fmt.Errorf("%w: device is already personal", ErrConflict)
	}
	if !st.hasPersonalCoSignature(e, author.ID, b.Cosigner) {
		return nil, fmt.Errorf("%w: promotion needs a co-signature by an active personal device", ErrNotAuthorized)
	}
	if d.Principal != author.ID {
		// Another person's device: a peer-approved pending change (G3-31c).
		return passMulti(st, MultiPeerApproval, e, hash, "promoting another person's device")
	}
	return st.changeDeviceTier(d.ID, devTierPersonal, e, hash, author.ID)
}

// changeDeviceTier sets a device tier for a promotion or tier change; e and
// hash are the entry whose causal past judges a personal conflict and the
// entry recorded as PromotedIn.
func (st *State) changeDeviceTier(id, tier string, e entry.Entry, hash, by string) ([]Event, error) {
	d := st.Devices[id]
	if d == nil {
		return nil, fmt.Errorf("%w: no such device", ErrConflict)
	}
	if d.Tier == tier {
		return nil, fmt.Errorf("%w: device already carries that tier", ErrConflict)
	}
	if tier == devTierPersonal {
		lose, err := st.resolvePersonal(d.Node, d.Principal, d.ID, e, hash)
		if err != nil {
			return nil, err
		}
		if lose {
			return []Event{{Kind: EventDevicePersonalVoid, Principal: by, Subject: d.ID, Device: d.Node}}, nil
		}
	}
	st.setNodeTier(st.nodeFor(d.Node), tier)
	d.Tier, d.PromotedIn = tier, hash
	kind := EventDeviceTierSet
	if tier == devTierPersonal {
		kind = EventDevicePromoted
	}
	return []Event{{Kind: kind, Principal: by, Subject: d.ID, Device: d.Node}}, nil
}

// personalSince is the entry that made a device personal.
func personalSince(d *Device) string {
	if d.PromotedIn != "" {
		return d.PromotedIn
	}
	return d.RegisteredIn
}

// resolvePersonal applies the one-node-personal-to-one-principal rule at the
// causal view (G3-31c). A personal holder of node for another principal whose
// personal entry is in e's causal past (or predates any entry) refuses e with
// ErrConflict, as does one whose entry is not on record. A concurrent holder is resolved by entry hash on every node
// alike: the smaller hash wins. lose reports that e lost (it then applies
// with no effect); when e wins, each concurrent holder is put back as if its
// entry had had no effect.
func (st *State) resolvePersonal(node, principal, exceptID string, e entry.Entry, hash string) (lose bool, err error) {
	var others []*Device
	ids := make([]string, 0)
	for id, d := range st.Devices {
		if d != nil && d.Node == node && d.Tier == devTierPersonal && id != exceptID && d.Principal != principal {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	deps := depsOf(e)
	for _, id := range ids {
		o := st.Devices[id]
		since := personalSince(o)
		_, folded := st.PosOf(since)
		if since == "" || since == st.Genesis || !folded || since == hash || st.isAncestor(since, deps) {
			return false, fmt.Errorf("%w: node is personal to another principal", ErrConflict)
		}
		if hash > since {
			lose = true
		}
		others = append(others, o)
	}
	if lose {
		return true, nil
	}
	for _, o := range others {
		st.undoPersonal(o, personalSince(o))
	}
	return false, nil
}

// undoPersonal puts a device back as it was before the entry since made it
// personal: a registration is removed, a tier change goes back to shared with
// the previous tier change recorded.
func (st *State) undoPersonal(d *Device, since string) {
	if d.RegisteredIn == since && d.PromotedIn == "" {
		delete(st.Devices, d.ID)
		return
	}
	d.Tier, d.PromotedIn = devTierShared, st.prevTierChange(d.ID, since)
}

// prevTierChange returns the last applied tier change of a device other than
// skip (an own change, or the approval of a pending one), or "".
func (st *State) prevTierChange(id, skip string) string {
	best, bestPos := "", uint64(0)
	consider := func(h string) {
		if h == "" || h == skip {
			return
		}
		if pos, ok := st.PosOf(h); ok && (best == "" || pos > bestPos) {
			best, bestPos = h, pos
		}
	}
	for h, x := range track(st).byHash {
		var dev string
		switch x.Kind {
		case KindDevicePromote:
			var b DevicePromoteBody
			if decodeStrict(x.Body, &b) != nil {
				continue
			}
			dev = b.Device
		case KindDeviceTierSet:
			var b DeviceTierSetBody
			if decodeStrict(x.Body, &b) != nil {
				continue
			}
			dev = b.Device
		default:
			continue
		}
		if dev != id {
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
	return best
}

func applyDeviceTierSet(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b DeviceTierSetBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	author, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	if !validDevTier(b.Tier) {
		return nil, fmt.Errorf("%w: device tier", ErrInvalidBody)
	}
	d := st.Devices[b.Device]
	if d == nil {
		return nil, fmt.Errorf("%w: no such device", ErrConflict)
	}
	if d.Tier == b.Tier {
		return nil, fmt.Errorf("%w: device already carries that tier", ErrConflict)
	}
	if d.Principal != author.ID {
		// Another person's device: a peer-approved pending change (G3-31c).
		return passMulti(st, MultiPeerApproval, e, hash, "setting the tier of another person's device")
	}
	return st.changeDeviceTier(d.ID, b.Tier, e, hash, author.ID)
}

// hasPersonalCoSignature reports whether the entry carries a signature by an
// active (never pending) credential of the person that is attached to an
// existing personal device of the same person.
func (st *State) hasPersonalCoSignature(e entry.Entry, principal, cosigner string) bool {
	for _, s := range e.Signatures {
		if s.Signer.Kind != entry.SignerCredential {
			continue
		}
		if cosigner != "" && s.Signer.ID != cosigner {
			continue
		}
		c := st.Credentials[s.Signer.ID]
		if c == nil || c.Status != CredActive || c.Principal != principal {
			continue
		}
		d := st.Devices[c.Device]
		if d != nil && d.Tier == devTierPersonal && d.Principal == principal {
			return true
		}
	}
	return false
}

// ClientRecord is the record a serving node signs for a client entry. It is
// carried inside the node countersignature: the signature bytes are the
// canonical record JSON followed by the Ed25519 signature over record || kind
// || body.
type ClientRecord struct {
	ClientNode string `json:"client_node"`
	Tier       string `json:"tier"`
	Principal  string `json:"principal"`
}

// nodeKeys holds the serving-node public keys. It is package level because
// State is owned by another slice.
var nodeKeys = map[string]ed25519.PublicKey{}

// RegisterNodeKey records the public key of a serving node.
func RegisterNodeKey(node string, pub ed25519.PublicKey) { nodeKeys[node] = pub }

// LookupNodeKey returns the public key of a serving node.
func LookupNodeKey(node string) (ed25519.PublicKey, bool) {
	k, ok := nodeKeys[node]
	return k, ok
}

func recordPayload(r ClientRecord, e entry.Entry) []byte {
	rec, err := json.Marshal(r)
	if err != nil {
		return nil
	}
	out := make([]byte, 0, len(rec)+len(e.Kind)+len(e.Body)+2)
	out = append(out, rec...)
	out = append(out, 0xff)
	out = append(out, e.Kind...)
	out = append(out, 0xff)
	out = append(out, e.Body...)
	return out
}

// SignClientRecord attaches a node countersignature carrying r.
func SignClientRecord(e *entry.Entry, r ClientRecord, priv ed25519.PrivateKey) error {
	if e == nil || len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("%w: client record", ErrInvalidBody)
	}
	rec, err := json.Marshal(r)
	if err != nil {
		return err
	}
	payload := recordPayload(r, *e)
	if payload == nil {
		return fmt.Errorf("%w: client record", ErrInvalidBody)
	}
	sig := ed25519.Sign(priv, payload)
	wire := make([]byte, 0, len(rec)+len(sig))
	wire = append(wire, rec...)
	wire = append(wire, sig...)
	e.Signatures = append(e.Signatures, entry.Signature{
		Signer: entry.Signer{Kind: entry.SignerNode, ID: r.ClientNode},
		Sig:    wire,
	})
	return nil
}

// clientRecordFrom extracts and verifies the node countersignature.
func clientRecordFrom(e entry.Entry) (*ClientRecord, error) {
	for _, s := range e.Signatures {
		if s.Signer.Kind != entry.SignerNode {
			continue
		}
		if len(s.Sig) <= ed25519.SignatureSize {
			return nil, fmt.Errorf("%w: client record signature", ErrInvalidBody)
		}
		cut := len(s.Sig) - ed25519.SignatureSize
		rec, sig := s.Sig[:cut], s.Sig[cut:]
		var r ClientRecord
		if err := json.Unmarshal(rec, &r); err != nil {
			return nil, fmt.Errorf("%w: client record", ErrInvalidBody)
		}
		if r.ClientNode == "" || r.ClientNode != s.Signer.ID {
			return nil, fmt.Errorf("%w: client record node", ErrInvalidBody)
		}
		pub, ok := LookupNodeKey(r.ClientNode)
		if !ok {
			return nil, fmt.Errorf("%w: unknown serving node", ErrNotAuthorized)
		}
		payload := recordPayload(r, e)
		if payload == nil || !ed25519.Verify(pub, payload, sig) {
			return nil, fmt.Errorf("%w: client record signature", ErrNotAuthorized)
		}
		out := r
		return &out, nil
	}
	return nil, nil
}

// ceremonyKind reports the only two entries an unregistered device may
// produce: the credential registration ceremony and the sheet recovery
// ceremony.
func ceremonyKind(kind string) bool {
	return kind == KindCredentialAdd || strings.HasPrefix(kind, sheetRecoverPrefix)
}

// personalKinds are the entries that must be countersigned from a device that
// is registered as personal to the signer: every approval, every recovery
// other than the sheet ceremony, every rank or role authority entry and
// grant.issue.
func personalKinds(kind string) bool {
	switch kind {
	case KindCredentialApprove, kindGrantIssue, kindRankChange, kindRoleGrant, kindRoleRevoke, KindPeerApprove, KindChangeObjection:
		return true
	}
	return strings.Contains(kind, "recover")
}

// sharedOKKinds are the power-reducing entries a shared device may produce.
func sharedOKKinds(kind string) bool {
	return kind == KindGrantReduce || kind == KindGrantRevoke
}

// RequirePersonalDevice enforces the client-record rule of plan 3.4. Every
// approval, recovery other than the sheet ceremony, rank or role authority
// entry and grant.issue must carry a node-countersigned client record naming a
// device that is registered as personal to the person who signs it. A shared
// or unregistered device is refused; grant.reduce and grant.revoke may come
// from a shared device. The credential.add registration ceremony and the sheet
// recovery ceremony are the only entries an unregistered device may produce.
func RequirePersonalDevice(st *State, e entry.Entry) error {
	if ceremonyKind(e.Kind) {
		return nil
	}
	r, err := clientRecordFrom(e)
	if err != nil {
		return err
	}
	if r == nil {
		return fmt.Errorf("%w: %s carries no client record", ErrUnregisteredDevice, e.Kind)
	}
	d := st.Devices[r.ClientNode]
	if d == nil {
		return fmt.Errorf("%w: %s names an unregistered device", ErrUnregisteredDevice, e.Kind)
	}
	if personalKinds(e.Kind) {
		if d.Tier != devTierPersonal || d.Principal == "" {
			return fmt.Errorf("%w: %s needs a personal device", ErrUnregisteredDevice, e.Kind)
		}
		if author, _, aerr := st.author(e); aerr == nil && author != nil && author.ID != d.Principal {
			return fmt.Errorf("%w: device is personal to another person", ErrNotAuthorized)
		}
		if r.Principal != "" && r.Principal != d.Principal {
			return fmt.Errorf("%w: client record principal", ErrNotAuthorized)
		}
		return nil
	}
	if d.Tier == devTierShared && !sharedOKKinds(e.Kind) {
		return fmt.Errorf("%w: %s needs a personal device", ErrUnregisteredDevice, e.Kind)
	}
	return nil
}
