// check.go holds the verifier-side guarantees of household conversations
// (G3-51): the per-recipient slot self-check against the published
// commitment, the signed mismatch notice to the guardians, the rule that a
// notice by itself triggers nothing, the guardian-signed re-wrap entry that
// does trigger it, the re-wrap a guardian-link entry carries to a newly added
// guardian, the decrypted-list-versus-joins comparison, and the recipient-side
// write policy.
//
// Every function here is pure: it reads no clock, no network and no store, so
// three nodes that see the same values in any order reach the same state hash.
package guardian

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// CheckVersion is the version of every structure in this file.
const CheckVersion = 1

// Entry kinds carried by the checks in this file. They are report kinds, not
// authority kinds: nothing here commits to a log.
const (
	KindMismatchNotice = "guardian.mismatch_notice"
	KindRewrapEntry    = "guardian.rewrap"
	KindGuardianRewrap = "guardian.guardian_rewrap"
	KindListMismatch   = "guardian.list_mismatch"
	KindDropReport     = "guardian.drop_report"
)

// Refusal reasons. They are stable strings so a projection can key on them.
const (
	ReasonStaleEpoch   = "stale_epoch"
	ReasonUnknownEpoch = "unknown_epoch"
	ReasonDisallowed   = "disallowed_author"
	ReasonForeign      = "foreign_conversation"
	ReasonNoEpoch      = "no_epoch"
)

// Refusals of the checks themselves.
var (
	ErrBadVersion        = errors.New("guardian: check version is not supported")
	ErrBadKind           = errors.New("guardian: entry kind is not one this check accepts")
	ErrNoCommitment      = errors.New("guardian: no published commitment")
	ErrBadCommitment     = errors.New("guardian: commitment is not hex")
	ErrIncompleteSlot    = errors.New("guardian: the slot is missing a field")
	ErrBadKey            = errors.New("guardian: bad signing key")
	ErrBadSignature      = errors.New("guardian: signature does not verify")
	ErrNoSignerKey       = errors.New("guardian: no key for the signer")
	ErrNoMismatch        = errors.New("guardian: the entry cites no mismatch")
	ErrNoEpoch           = errors.New("guardian: the entry cites no epoch")
	ErrEpochMismatch     = errors.New("guardian: the entry cites another epoch")
	ErrConversationDiff  = errors.New("guardian: the entry cites another conversation")
	ErrNotListed         = errors.New("guardian: the signer is not a listed guardian")
	ErrNotGuardianSource = errors.New("guardian: a new guardian's re-wrap must be carried by an existing guardian or the owner")
	ErrAlreadyGuardian   = errors.New("guardian: the guardian is already listed")
	ErrBadMinor          = errors.New("guardian: a guardian re-wrap needs the minor it is for")
	ErrBadNewGuardian    = errors.New("guardian: a guardian re-wrap needs the guardian it adds")
)

// normHex normalises a hex string so two nodes compare the same bytes.
func normHex(s string) (string, error) {
	t := strings.TrimSpace(s)
	if t == "" {
		return "", nil
	}
	b, err := hex.DecodeString(t)
	if err != nil {
		return "", fmt.Errorf("%w: %s", ErrBadCommitment, ErrBadCommitment.Error())
	}
	return hex.EncodeToString(b), nil
}

// signBytes signs preimage with priv.
func signBytes(preimage []byte, priv ed25519.PrivateKey) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, ErrBadKey
	}
	return ed25519.Sign(priv, preimage), nil
}

// verifyBytes checks sig over preimage with pub.
func verifyBytes(preimage, sig []byte, pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: bad public key", ErrBadSignature)
	}
	if len(sig) == 0 {
		return ErrBadSignature
	}
	if !ed25519.Verify(pub, preimage, sig) {
		return ErrBadSignature
	}
	return nil
}

// marshal is the canonical encoding of a preimage.
func marshal(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("guardian: marshal: %w", err)
	}
	return raw, nil
}

// sortedCopy returns a sorted copy of in, leaving the caller's slice alone.
func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

// SlotCheck is one recipient's own slot for one conversation epoch: the
// commitment the recipient computed from the slot it holds.
type SlotCheck struct {
	Conversation string `json:"conversation"`
	Epoch        uint64 `json:"epoch"`
	Recipient    string `json:"recipient"`
	Node         string `json:"node"`
	Commitment   string `json:"commitment"`
}

// MismatchNotice is the signed notice a recipient sends to the guardians when
// its own slot does not match the published commitment. It is a report: on its
// own it triggers nothing.
type MismatchNotice struct {
	Version      int      `json:"v"`
	Kind         string   `json:"kind"`
	Conversation string   `json:"conversation"`
	Epoch        uint64   `json:"epoch"`
	Recipient    string   `json:"recipient"`
	Node         string   `json:"node"`
	Published    string   `json:"published"`
	Observed     string   `json:"observed"`
	Guardians    []string `json:"guardians"`
	SignedBy     string   `json:"signed_by"`
	Signature    []byte   `json:"signature"`
}

// mismatchPreimage is what the recipient's node key signs.
func mismatchPreimage(n MismatchNotice) ([]byte, error) {
	n.Version = CheckVersion
	n.Kind = KindMismatchNotice
	n.Guardians = sortedCopy(n.Guardians)
	n.Signature = nil
	return marshal(n)
}

// SelfCheck compares one recipient's own slot with the published commitment of
// the conversation epoch. It returns the signed mismatch notice for the
// guardians and whether the slot mismatched; a matching slot yields ok false
// and a zero notice. The notice names the guardians the recipient is entitled
// to report to and is signed by the recipient's node key.
func SelfCheck(slot SlotCheck, commitment string, guardians []string, priv ed25519.PrivateKey) (MismatchNotice, bool, error) {
	if slot.Conversation == "" || slot.Recipient == "" || slot.Node == "" {
		return MismatchNotice{}, false, ErrIncompleteSlot
	}
	if slot.Epoch == 0 {
		return MismatchNotice{}, false, ErrNoEpoch
	}
	published, err := normHex(commitment)
	if err != nil {
		return MismatchNotice{}, false, err
	}
	if published == "" {
		return MismatchNotice{}, false, ErrNoCommitment
	}
	observed, err := normHex(slot.Commitment)
	if err != nil {
		return MismatchNotice{}, false, err
	}
	if observed == "" {
		return MismatchNotice{}, false, ErrIncompleteSlot
	}
	n := MismatchNotice{
		Version:      CheckVersion,
		Kind:         KindMismatchNotice,
		Conversation: slot.Conversation,
		Epoch:        slot.Epoch,
		Recipient:    slot.Recipient,
		Node:         slot.Node,
		Published:    published,
		Observed:     observed,
		Guardians:    sortedCopy(guardians),
		SignedBy:     slot.Node,
	}
	if observed == published {
		return MismatchNotice{}, false, nil
	}
	pre, err := mismatchPreimage(n)
	if err != nil {
		return MismatchNotice{}, false, err
	}
	n.Signature, err = signBytes(pre, priv)
	if err != nil {
		return MismatchNotice{}, false, err
	}
	return n, true, nil
}

// VerifyMismatchNotice checks that n is a well formed notice signed by the
// node key of pub. It does not check that the signer is entitled to report:
// that is the guardians' view, not this function.
func VerifyMismatchNotice(n MismatchNotice, pub ed25519.PublicKey) error {
	if n.Version != CheckVersion {
		return ErrBadVersion
	}
	if n.Kind != KindMismatchNotice {
		return ErrBadKind
	}
	if n.Conversation == "" || n.Recipient == "" || n.Node == "" || n.SignedBy == "" {
		return ErrIncompleteSlot
	}
	if n.Epoch == 0 {
		return ErrNoEpoch
	}
	if n.Published == "" || n.Observed == "" {
		return ErrIncompleteSlot
	}
	if n.Published == n.Observed {
		return fmt.Errorf("%w: the notice reports a slot that matches", ErrIncompleteSlot)
	}
	pre, err := mismatchPreimage(n)
	if err != nil {
		return err
	}
	return verifyBytes(pre, n.Signature, pub)
}

// NoticeAloneTriggers reports whether a mismatch notice, on its own, may
// trigger a re-wrap. It never does: only a listed guardian's signed entry
// citing the epoch and the mismatch does.
func NoticeAloneTriggers(n MismatchNotice) bool {
	return false
}

// View is what a node knows about one conversation when it checks entries: the
// conversation, the epoch in force, the minor the conversation belongs to
// (empty for an adult conversation) and the listed guardians with their keys.
type View struct {
	Conversation string
	Epoch        uint64
	Minor        string
	Guardians    []string
	Key          func(guardian string) (ed25519.PublicKey, bool)
	// GuardianFor names the guardian a trusted node writes for. It is
	// optional: without it a node writes for the first listed guardian.
	GuardianFor func(node string) (string, bool)
}

// Listed reports whether guardian is on this conversation's list.
func (v View) Listed(guardian string) bool {
	if guardian == "" {
		return false
	}
	for _, g := range v.Guardians {
		if g == guardian {
			return true
		}
	}
	return false
}

// Adult reports whether the conversation has no guardians, so any participant
// may rotate at once.
func (v View) Adult() bool { return len(v.Guardians) == 0 }

// GuardianOf names the guardian a node writes for. The view carries the
// mapping; without one the node writes for the first listed guardian.
func (v View) GuardianOf(node string) string {
	if v.GuardianFor != nil {
		if g, ok := v.GuardianFor(node); ok {
			return g
		}
	}
	if len(v.Guardians) > 0 {
		return v.Guardians[0]
	}
	return ""
}

// RewrapEntry is the entry a listed guardian's trusted node writes to trigger
// the re-wrap of a minor's conversation. Any trusted node of any listed
// guardian may write it.
type RewrapEntry struct {
	Version      int    `json:"v"`
	Kind         string `json:"kind"`
	Conversation string `json:"conversation"`
	Epoch        uint64 `json:"epoch"`
	Mismatch     string `json:"mismatch"`
	Guardian     string `json:"guardian"`
	Node         string `json:"node"`
	Signature    []byte `json:"signature"`
}

// rewrapPreimage is what the guardian signs.
func rewrapPreimage(e RewrapEntry) ([]byte, error) {
	e.Version = CheckVersion
	e.Kind = KindRewrapEntry
	e.Signature = nil
	return marshal(e)
}

// NewRewrapEntry builds and signs the re-wrap entry a listed guardian's trusted
// node writes. It refuses when the guardian is not listed on the view, when
// the view names no epoch, or when no mismatch is cited.
func NewRewrapEntry(view View, mismatch, node string, priv ed25519.PrivateKey) (RewrapEntry, error) {
	if view.Conversation == "" {
		return RewrapEntry{}, ErrConversationDiff
	}
	if view.Epoch == 0 {
		return RewrapEntry{}, ErrNoEpoch
	}
	if !view.Listed(view.GuardianOf(node)) {
		return RewrapEntry{}, ErrNotListed
	}
	m, err := normHex(mismatch)
	if err != nil {
		return RewrapEntry{}, err
	}
	if m == "" {
		return RewrapEntry{}, ErrNoMismatch
	}
	if node == "" {
		return RewrapEntry{}, ErrIncompleteSlot
	}
	e := RewrapEntry{
		Version:      CheckVersion,
		Kind:         KindRewrapEntry,
		Conversation: view.Conversation,
		Epoch:        view.Epoch,
		Mismatch:     m,
		Guardian:     view.GuardianOf(node),
		Node:         node,
	}
	pre, err := rewrapPreimage(e)
	if err != nil {
		return RewrapEntry{}, err
	}
	e.Signature, err = signBytes(pre, priv)
	if err != nil {
		return RewrapEntry{}, err
	}
	return e, nil
}

// RewrapTrigger reports whether e triggers the re-wrap: a listed guardian's
// signed entry citing this conversation, this epoch and a mismatch. A
// recipient's notice, an unlisted signer, a stale epoch and an entry that
// cites no mismatch all fail.
func RewrapTrigger(view View, e RewrapEntry) bool {
	ok, _ := RewrapTriggerWhy(view, e)
	return ok
}

// RewrapTriggerWhy is RewrapTrigger with the reason it refused, for a report.
func RewrapTriggerWhy(view View, e RewrapEntry) (bool, string) {
	if e.Version != CheckVersion {
		return false, ErrBadVersion.Error()
	}
	if e.Kind != KindRewrapEntry {
		return false, ErrBadKind.Error()
	}
	if view.Conversation == "" || e.Conversation != view.Conversation {
		return false, ErrConversationDiff.Error()
	}
	if view.Epoch == 0 {
		return false, ErrNoEpoch.Error()
	}
	if e.Epoch != view.Epoch {
		return false, ErrEpochMismatch.Error()
	}
	if e.Mismatch == "" {
		return false, ErrNoMismatch.Error()
	}
	if e.Node == "" {
		return false, ErrIncompleteSlot.Error()
	}
	if !view.Listed(e.Guardian) {
		return false, ErrNotListed.Error()
	}
	if view.Key == nil {
		return false, ErrNoSignerKey.Error()
	}
	pub, ok := view.Key(e.Guardian)
	if !ok {
		return false, ErrNoSignerKey.Error()
	}
	pre, err := rewrapPreimage(e)
	if err != nil {
		return false, err.Error()
	}
	if err := verifyBytes(pre, e.Signature, pub); err != nil {
		return false, err.Error()
	}
	return true, ""
}

// LinkSource is the authority that may carry a new guardian's re-wrap: an
// existing listed guardian or the owner.
type LinkSource struct {
	Guardians []string
	Owner     string
}

// MayCarry reports whether principal may carry the re-wrap.
func (s LinkSource) MayCarry(principal string) bool {
	if principal == "" {
		return false
	}
	if principal == s.Owner {
		return true
	}
	for _, g := range s.Guardians {
		if g == principal {
			return true
		}
	}
	return false
}

// GuardianRewrap is what a guardian-link entry that adds a guardian carries:
// the re-wrap of the earlier conversation-open lists and the live epoch keys
// of that minor to the new guardian.
type GuardianRewrap struct {
	Version       int      `json:"v"`
	Kind          string   `json:"kind"`
	Minor         string   `json:"minor"`
	NewGuardian   string   `json:"new_guardian"`
	CarriedBy     string   `json:"carried_by"`
	FromNode      string   `json:"from_node"`
	Conversations []string `json:"conversations"`
	Epochs        []uint64 `json:"epochs"`
	Signature     []byte   `json:"signature"`
}

// guardianRewrapPreimage is what the carrier signs.
func guardianRewrapPreimage(r GuardianRewrap) ([]byte, error) {
	r.Version = CheckVersion
	r.Kind = KindGuardianRewrap
	r.Conversations = sortedCopy(r.Conversations)
	epochs := append([]uint64(nil), r.Epochs...)
	sort.Slice(epochs, func(i, j int) bool { return epochs[i] < epochs[j] })
	r.Epochs = epochs
	r.Signature = nil
	return marshal(r)
}

// NewGuardianRewrap builds and signs the re-wrap a guardian-link entry carries.
// The carrier must be an existing listed guardian or the owner, and the new
// guardian must not already be listed.
func NewGuardianRewrap(src LinkSource, minor, newGuardian, carriedBy, fromNode string, conversations []string, epochs []uint64, priv ed25519.PrivateKey) (GuardianRewrap, error) {
	if minor == "" {
		return GuardianRewrap{}, ErrBadMinor
	}
	if newGuardian == "" {
		return GuardianRewrap{}, ErrBadNewGuardian
	}
	if fromNode == "" {
		return GuardianRewrap{}, ErrIncompleteSlot
	}
	if !src.MayCarry(carriedBy) {
		return GuardianRewrap{}, ErrNotGuardianSource
	}
	for _, g := range src.Guardians {
		if g == newGuardian {
			return GuardianRewrap{}, ErrAlreadyGuardian
		}
	}
	r := GuardianRewrap{
		Version:       CheckVersion,
		Kind:          KindGuardianRewrap,
		Minor:         minor,
		NewGuardian:   newGuardian,
		CarriedBy:     carriedBy,
		FromNode:      fromNode,
		Conversations: sortedCopy(conversations),
		Epochs:        append([]uint64(nil), epochs...),
	}
	pre, err := guardianRewrapPreimage(r)
	if err != nil {
		return GuardianRewrap{}, err
	}
	r.Signature, err = signBytes(pre, priv)
	if err != nil {
		return GuardianRewrap{}, err
	}
	return r, nil
}

// VerifyGuardianRewrap checks that r is well formed, that its carrier may
// carry it and that its signature verifies with the carrier's key.
func VerifyGuardianRewrap(r GuardianRewrap, src LinkSource, pub ed25519.PublicKey) error {
	if r.Version != CheckVersion {
		return ErrBadVersion
	}
	if r.Kind != KindGuardianRewrap {
		return ErrBadKind
	}
	if r.Minor == "" || r.NewGuardian == "" || r.CarriedBy == "" || r.FromNode == "" {
		return ErrIncompleteSlot
	}
	if !src.MayCarry(r.CarriedBy) {
		return ErrNotGuardianSource
	}
	pre, err := guardianRewrapPreimage(r)
	if err != nil {
		return err
	}
	return verifyBytes(pre, r.Signature, pub)
}

// Covers reports whether the re-wrap gives the new guardian the earlier
// conversation-open list of conversation at epoch.
func (r GuardianRewrap) Covers(conversation string, epoch uint64) bool {
	for _, c := range r.Conversations {
		if c != conversation {
			continue
		}
		if len(r.Epochs) == 0 {
			return true
		}
		for _, e := range r.Epochs {
			if e == epoch {
				return true
			}
		}
	}
	return false
}

// SlotRow is one row of a decrypted conversation-open list, an epoch-join
// entry or an observed author.
type SlotRow struct {
	Conversation string `json:"conversation"`
	Epoch        uint64 `json:"epoch"`
	Member       string `json:"member"`
}

// JoinCheck is what a guardian's node compares: the decrypted list, the
// epoch-join entries it observed and the authors it observed.
type JoinCheck struct {
	Conversation string
	Guardian     string
	Node         string
	List         []SlotRow
	Joins        []SlotRow
	Authors      []SlotRow
}

// ListMismatch is the signed report a guardian's node sends when a decrypted
// list does not match the joins and the authors.
type ListMismatch struct {
	Version      int       `json:"v"`
	Kind         string    `json:"kind"`
	Conversation string    `json:"conversation"`
	Guardian     string    `json:"guardian"`
	Node         string    `json:"node"`
	Missing      []SlotRow `json:"missing,omitempty"`
	Extra        []SlotRow `json:"extra,omitempty"`
	Unknown      []SlotRow `json:"unknown,omitempty"`
	Signature    []byte    `json:"signature"`
}

// listPreimage is what the guardian's node key signs.
func listPreimage(m ListMismatch) ([]byte, error) {
	m.Version = CheckVersion
	m.Kind = KindListMismatch
	m.Missing = sortRows(m.Missing)
	m.Extra = sortRows(m.Extra)
	m.Unknown = sortRows(m.Unknown)
	m.Signature = nil
	return marshal(m)
}

// sortRows returns a deterministically ordered copy of rows.
func sortRows(rows []SlotRow) []SlotRow {
	out := append([]SlotRow(nil), rows...)
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Conversation != b.Conversation {
			return a.Conversation < b.Conversation
		}
		if a.Epoch != b.Epoch {
			return a.Epoch < b.Epoch
		}
		return a.Member < b.Member
	})
	return out
}

// ListVsJoins compares each decrypted list with the epoch-join entries and the
// authors the guardian's node observed. It returns the signed report and
// whether anything mismatched.
func ListVsJoins(c JoinCheck, priv ed25519.PrivateKey) (ListMismatch, bool, error) {
	if c.Conversation == "" || c.Guardian == "" || c.Node == "" {
		return ListMismatch{}, false, ErrIncompleteSlot
	}
	list := map[SlotRow]bool{}
	for _, r := range c.List {
		if r.Conversation == "" || r.Member == "" {
			return ListMismatch{}, false, ErrIncompleteSlot
		}
		list[r] = true
	}
	joined := map[SlotRow]bool{}
	for _, r := range c.Joins {
		if r.Conversation == "" || r.Member == "" {
			return ListMismatch{}, false, ErrIncompleteSlot
		}
		joined[r] = true
	}
	m := ListMismatch{
		Version:      CheckVersion,
		Kind:         KindListMismatch,
		Conversation: c.Conversation,
		Guardian:     c.Guardian,
		Node:         c.Node,
	}
	for r := range list {
		if !joined[r] {
			m.Missing = append(m.Missing, r)
		}
	}
	for r := range joined {
		if !list[r] {
			m.Extra = append(m.Extra, r)
		}
	}
	for _, r := range c.Authors {
		if r.Member == "" {
			return ListMismatch{}, false, ErrIncompleteSlot
		}
		row := SlotRow{Conversation: r.Conversation, Epoch: r.Epoch, Member: r.Member}
		if !list[row] {
			m.Unknown = append(m.Unknown, row)
		}
	}
	m.Missing = sortRows(m.Missing)
	m.Extra = sortRows(m.Extra)
	m.Unknown = sortRows(m.Unknown)
	if len(m.Missing) == 0 && len(m.Extra) == 0 && len(m.Unknown) == 0 {
		return ListMismatch{}, false, nil
	}
	pre, err := listPreimage(m)
	if err != nil {
		return ListMismatch{}, false, err
	}
	m.Signature, err = signBytes(pre, priv)
	if err != nil {
		return ListMismatch{}, false, err
	}
	return m, true, nil
}

// VerifyListMismatch checks that the report is well formed and signed.
func VerifyListMismatch(m ListMismatch, pub ed25519.PublicKey) error {
	if m.Version != CheckVersion {
		return ErrBadVersion
	}
	if m.Kind != KindListMismatch {
		return ErrBadKind
	}
	if m.Conversation == "" || m.Guardian == "" || m.Node == "" {
		return ErrIncompleteSlot
	}
	if len(m.Missing) == 0 && len(m.Extra) == 0 && len(m.Unknown) == 0 {
		return fmt.Errorf("%w: the report names nothing", ErrIncompleteSlot)
	}
	pre, err := listPreimage(m)
	if err != nil {
		return err
	}
	return verifyBytes(pre, m.Signature, pub)
}

// Policy is the write policy of one conversation epoch, enforced by every
// recipient node and by the guardians' trusted nodes.
type Policy struct {
	Conversation string
	Epoch        uint64
	Minor        string
	Guardians    []string
	Allowed      []string
}

// PolicyEntry is the entry a recipient is about to accept.
type PolicyEntry struct {
	Conversation string
	Epoch        uint64
	Author       string
	Hash         string
}

// Enforcement is what a recipient does with an entry: drop it, report it to
// the guardians and refuse it in the minor-used node's own projection.
type Enforcement struct {
	Accept bool
	Drop   bool
	Report bool
	Refuse bool
	Reason string
}

// RotateAllowed reports whether e may rotate the epoch of p. In an adult
// conversation, with no guardians listed, any participant may rotate at once;
// in a minor's conversation only the minor itself or a listed guardian may.
func RotateAllowed(p Policy, e PolicyEntry) bool {
	if p.Conversation == "" || e.Conversation != p.Conversation {
		return false
	}
	if e.Author == "" {
		return false
	}
	if len(p.Guardians) == 0 {
		return true
	}
	if p.Minor != "" && e.Author == p.Minor {
		return true
	}
	for _, g := range p.Guardians {
		if g == e.Author {
			return true
		}
	}
	return false
}

// Enforce applies the policy to one entry. A disallowed entry is dropped by
// recipients, reported to the guardians and refused by the minor-used node's
// own projection.
func Enforce(p Policy, e PolicyEntry) Enforcement {
	if p.Conversation == "" {
		return Enforcement{Drop: true, Report: true, Refuse: true, Reason: ReasonForeign}
	}
	if e.Conversation != p.Conversation {
		return Enforcement{Drop: true, Report: true, Refuse: true, Reason: ReasonForeign}
	}
	if p.Epoch == 0 {
		return Enforcement{Drop: true, Report: true, Refuse: true, Reason: ReasonNoEpoch}
	}
	if e.Epoch != p.Epoch {
		return Enforcement{Drop: true, Report: true, Refuse: true, Reason: ReasonStaleEpoch}
	}
	if RotateAllowed(p, e) {
		return Enforcement{Accept: true}
	}
	for _, a := range p.Allowed {
		if a == e.Author {
			return Enforcement{Accept: true}
		}
	}
	return Enforcement{Drop: true, Report: true, Refuse: true, Reason: ReasonDisallowed}
}

// DropReport is the signed report a recipient sends to the guardians when it
// dropped an entry.
type DropReport struct {
	Version      int    `json:"v"`
	Kind         string `json:"kind"`
	Conversation string `json:"conversation"`
	Epoch        uint64 `json:"epoch"`
	Entry        string `json:"entry"`
	Author       string `json:"author"`
	Reason       string `json:"reason"`
	Node         string `json:"node"`
	Signature    []byte `json:"signature"`
}

// dropPreimage is what the recipient's node key signs.
func dropPreimage(r DropReport) ([]byte, error) {
	r.Version = CheckVersion
	r.Kind = KindDropReport
	r.Signature = nil
	return marshal(r)
}

// NewDropReport builds and signs the report a recipient sends to the guardians
// for an entry it dropped.
func NewDropReport(node string, p Policy, e PolicyEntry, en Enforcement, priv ed25519.PrivateKey) (DropReport, error) {
	if node == "" {
		return DropReport{}, ErrIncompleteSlot
	}
	if !en.Drop {
		return DropReport{}, ErrIncompleteSlot
	}
	r := DropReport{
		Version:      CheckVersion,
		Kind:         KindDropReport,
		Conversation: p.Conversation,
		Epoch:        p.Epoch,
		Entry:        e.Hash,
		Author:       e.Author,
		Reason:       en.Reason,
		Node:         node,
	}
	pre, err := dropPreimage(r)
	if err != nil {
		return DropReport{}, err
	}
	r.Signature, err = signBytes(pre, priv)
	if err != nil {
		return DropReport{}, err
	}
	return r, nil
}

// VerifyDropReport checks that the report is well formed and signed.
func VerifyDropReport(r DropReport, pub ed25519.PublicKey) error {
	if r.Version != CheckVersion {
		return ErrBadVersion
	}
	if r.Kind != KindDropReport {
		return ErrBadKind
	}
	if r.Node == "" || r.Reason == "" {
		return ErrIncompleteSlot
	}
	pre, err := dropPreimage(r)
	if err != nil {
		return err
	}
	return verifyBytes(pre, r.Signature, pub)
}
