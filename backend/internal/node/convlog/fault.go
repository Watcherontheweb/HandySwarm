package convlog

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"

	"skeinworks/shim/internal/node/canon"
	"skeinworks/shim/internal/node/contentcrypto"
)

// FaultNoticeVersion is the version of the fault notice plaintext.
const FaultNoticeVersion = 1

const faultNoticeDomain = "skein-conv-fault-notice-v1:"
const faultEntryDomain = "skein-conv-fault-entry-v1:"
const faultStateDomain = "skein-conv-projection-v1:"

// Refusals and outcomes this file adds. Every one has its own negative test.
var (
	ErrBadNotice           = errors.New("convlog: fault notice does not decrypt")
	ErrQuarantinedKey      = errors.New("convlog: sends under a quarantined epoch signing key are refused")
	ErrDuplicateFaultEntry = errors.New("convlog: entry hash is already in the projection")
	ErrBadFaultEntry       = errors.New("convlog: fault entry hash does not match its bytes")
)

// Notice is the plaintext of a fault notice. It names the accused entry and the
// epoch signing key that sealed it.
type Notice struct {
	V        int    `json:"v"`
	Entry    string `json:"entry"`
	EpochKey string `json:"epoch_key"`
	Accuser  string `json:"accuser"`
	Reason   string `json:"reason"`
}

// FaultNotice is what a recipient publishes: the accused entry hash and the
// notice encrypted to that recipient's own epoch key.
type FaultNotice struct {
	Entry           string `json:"entry"`
	EncryptedNotice []byte `json:"encrypted_notice"`
}

// FaultEntry is one entry as a recipient's projection holds it: the envelope
// facts needed to place it in the causal order, the epoch signing key that
// sealed it, and the inner signature the author's browser made.
type FaultEntry struct {
	Hash       string    `json:"hash,omitempty"`
	Seq        uint64    `json:"seq"`
	EpochKey   string    `json:"epoch_key"`
	Parents    []string  `json:"parents,omitempty"`
	Author     string    `json:"author"`
	SessionPub []byte    `json:"session_pub,omitempty"`
	InnerSig   Signature `json:"inner_sig"`
}

// Quarantine is one epoch signing key quarantined from a faulty entry onward.
type Quarantine struct {
	EpochKey string      `json:"epoch_key"`
	From     string      `json:"from"`
	Seq      uint64      `json:"seq"`
	Notice   FaultNotice `json:"notice"`
}

// FalseFault is an accusation that failed. It is recorded and changes nothing
// else.
type FalseFault struct {
	Notice FaultNotice `json:"notice"`
	Reason string      `json:"reason"`
}

// FaultResult says what a fault proof did.
type FaultResult struct {
	True        bool     `json:"true"`
	Quarantined bool     `json:"quarantined"`
	Dropped     []string `json:"dropped,omitempty"`
	Reason      string   `json:"reason,omitempty"`
	RecordedIn  string   `json:"recorded_in,omitempty"`
}

// SealFaultEntry fills an entry hash from the entry's canonical bytes and
// refuses an entry whose stated hash is not the one its bytes give.
func SealFaultEntry(e FaultEntry) (FaultEntry, error) {
	if e.Parents == nil {
		e.Parents = []string{}
	}
	stated := e.Hash
	e.Hash = ""
	raw, err := canon.Marshal(e)
	if err != nil {
		return FaultEntry{}, fmt.Errorf("convlog: fault entry: %w", err)
	}
	sum, err := canon.EntryHash(faultEntryDomain, raw)
	if err != nil {
		return FaultEntry{}, fmt.Errorf("convlog: fault entry: %w", err)
	}
	h := hex.EncodeToString(sum[:])
	if stated != "" && stated != h {
		return FaultEntry{}, ErrBadFaultEntry
	}
	e.Hash = h
	return e, nil
}

// EncryptNotice encrypts a fault notice to one recipient's own epoch key. The
// accused entry hash is bound in as associated data, so a notice cannot be
// moved onto another entry.
func EncryptNotice(key [contentcrypto.KeySize]byte, n Notice, rnd io.Reader) (FaultNotice, error) {
	if n.V == 0 {
		n.V = FaultNoticeVersion
	}
	if n.Entry == "" {
		return FaultNotice{}, errors.New("convlog: fault notice names no entry")
	}
	if n.EpochKey == "" {
		return FaultNotice{}, errors.New("convlog: fault notice names no epoch signing key")
	}
	var nonce [contentcrypto.NonceSize]byte
	if _, err := io.ReadFull(rnd, nonce[:]); err != nil {
		return FaultNotice{}, fmt.Errorf("convlog: fault notice nonce: %w", err)
	}
	raw, err := canon.Marshal(n)
	if err != nil {
		return FaultNotice{}, fmt.Errorf("convlog: fault notice: %w", err)
	}
	ct, err := contentcrypto.Seal(key, nonce, contentcrypto.PadBody(raw), []byte(faultNoticeDomain+n.Entry))
	if err != nil {
		return FaultNotice{}, fmt.Errorf("convlog: fault notice: %w", err)
	}
	out := make([]byte, 0, len(nonce)+len(ct))
	out = append(out, nonce[:]...)
	out = append(out, ct...)
	return FaultNotice{Entry: n.Entry, EncryptedNotice: out}, nil
}

// DecryptNotice decrypts a fault notice with the verifier's own epoch key.
func DecryptNotice(key [contentcrypto.KeySize]byte, fn FaultNotice) (Notice, error) {
	if len(fn.EncryptedNotice) <= contentcrypto.NonceSize {
		return Notice{}, fmt.Errorf("%w: notice is too short", ErrBadNotice)
	}
	var nonce [contentcrypto.NonceSize]byte
	copy(nonce[:], fn.EncryptedNotice[:contentcrypto.NonceSize])
	ct := fn.EncryptedNotice[contentcrypto.NonceSize:]
	raw, err := contentcrypto.Open(key, contentcrypto.Commitment(key), nonce, ct, []byte(faultNoticeDomain+fn.Entry))
	if err != nil {
		return Notice{}, fmt.Errorf("%w: %v", ErrBadNotice, err)
	}
	unpadded, err := contentcrypto.UnpadBody(raw)
	if err != nil {
		return Notice{}, fmt.Errorf("%w: %v", ErrBadNotice, err)
	}
	var n Notice
	if err := json.Unmarshal(unpadded, &n); err != nil {
		return Notice{}, fmt.Errorf("%w: %v", ErrBadNotice, err)
	}
	if n.V != FaultNoticeVersion {
		return Notice{}, fmt.Errorf("%w: notice version %d", ErrBadNotice, n.V)
	}
	if n.Entry != fn.Entry {
		return Notice{}, fmt.Errorf("%w: notice names another entry", ErrBadNotice)
	}
	return n, nil
}

// Projection is a recipient's view of the conversation log: the entries that
// arrived, the epoch signing keys a verified fault quarantined, the accusations
// that failed, and the entries a quarantine dropped.
type Projection struct {
	entries     map[string]*FaultEntry
	order       []string
	quarantined map[string]*Quarantine
	falseFaults []FalseFault
	dropped     map[string]string
}

// NewProjection returns an empty projection.
func NewProjection() *Projection {
	return &Projection{
		entries:     map[string]*FaultEntry{},
		order:       []string{},
		quarantined: map[string]*Quarantine{},
		falseFaults: []FalseFault{},
		dropped:     map[string]string{},
	}
}

// Add stores an entry that arrived. It refuses an entry whose hash does not
// match its bytes, a duplicate hash, and a send under a quarantined epoch
// signing key from the faulty entry onward. It does not judge the inner
// signature: Accept is the strict content rule, and a fault proof is raised
// against an entry the projection holds.
func (p *Projection) Add(e FaultEntry) error {
	if p == nil {
		return errors.New("convlog: nil projection")
	}
	sealed, err := SealFaultEntry(e)
	if err != nil {
		return err
	}
	if _, ok := p.entries[sealed.Hash]; ok {
		return fmt.Errorf("%w: %s", ErrDuplicateFaultEntry, sealed.Hash)
	}
	if err := p.sendAllowed(sealed); err != nil {
		return err
	}
	entry := sealed
	p.entries[entry.Hash] = &entry
	p.order = append(p.order, entry.Hash)
	return nil
}

// Accept stores an entry only if the inner signature the entry carries verifies
// against the session certificate the authority projection holds for its
// author. An entry whose inner signature the browser did not make is refused.
func (p *Projection) Accept(e FaultEntry, auth InnerAuthority) error {
	if auth == nil {
		return errors.New("convlog: no authority projection")
	}
	if err := VerifyInnerFor(auth, e.Inner(), e.InnerSig); err != nil {
		return err
	}
	return p.Add(e)
}

func (p *Projection) sendAllowed(e FaultEntry) error {
	q, ok := p.quarantined[e.EpochKey]
	if !ok {
		return nil
	}
	if e.Seq >= q.Seq {
		return fmt.Errorf("%w: %s from sequence %d", ErrQuarantinedKey, e.EpochKey, q.Seq)
	}
	return nil
}

// CanSend reports whether a new send under an epoch signing key is allowed.
func (p *Projection) CanSend(epochKey string) error {
	if p == nil {
		return errors.New("convlog: nil projection")
	}
	if _, ok := p.quarantined[epochKey]; ok {
		return fmt.Errorf("%w: %s", ErrQuarantinedKey, epochKey)
	}
	return nil
}

// Quarantined reports whether an epoch signing key is quarantined.
func (p *Projection) Quarantined(epochKey string) (Quarantine, bool) {
	q, ok := p.quarantined[epochKey]
	if !ok {
		return Quarantine{}, false
	}
	return *q, true
}

// VerifyFault verifies a fault notice by decrypting it with the verifier's own
// epoch key. A true fault quarantines the accused epoch signing key from the
// faulty entry onward and drops that entry and its causal descendants by that
// key. A false accusation is recorded and changes nothing else.
func (p *Projection) VerifyFault(fn FaultNotice, key [contentcrypto.KeySize]byte) (FaultResult, error) {
	if p == nil {
		return FaultResult{}, errors.New("convlog: nil projection")
	}
	n, err := DecryptNotice(key, fn)
	if err != nil {
		return FaultResult{}, err
	}
	entry, ok := p.entries[n.Entry]
	if !ok {
		return p.recordFalse(fn, "the projection does not hold the accused entry"), nil
	}
	if entry.EpochKey != n.EpochKey {
		return p.recordFalse(fn, "the accused epoch signing key is not the one that sealed the entry"), nil
	}
	if innerVerifies(entry) {
		return p.recordFalse(fn, "the inner signature of the accused entry verifies"), nil
	}
	p.quarantine(entry, fn)
	return FaultResult{
		True:        true,
		Quarantined: true,
		Dropped:     p.Dropped(),
		Reason:      "the inner signature of the accused entry does not verify",
	}, nil
}

func (p *Projection) recordFalse(fn FaultNotice, reason string) FaultResult {
	p.falseFaults = append(p.falseFaults, FalseFault{Notice: fn, Reason: reason})
	return FaultResult{True: false, Reason: reason, RecordedIn: fn.Entry}
}

func (p *Projection) quarantine(entry *FaultEntry, fn FaultNotice) {
	p.quarantined[entry.EpochKey] = &Quarantine{
		EpochKey: entry.EpochKey,
		From:     entry.Hash,
		Seq:      entry.Seq,
		Notice:   fn,
	}
	p.drop(entry.Hash, "the entry a verified fault accused")
	p.dropDescendants(entry.EpochKey, entry.Hash)
}

func (p *Projection) drop(hash, reason string) {
	if _, ok := p.entries[hash]; !ok {
		return
	}
	delete(p.entries, hash)
	p.dropped[hash] = reason
	kept := p.order[:0]
	for _, h := range p.order {
		if h != hash {
			kept = append(kept, h)
		}
	}
	p.order = kept
}

// dropDescendants drops every entry that causally descends from from and was
// sealed by the quarantined key. Entries by another key stay: a participant may
// rotate at once and keep talking under a fresh key.
func (p *Projection) dropDescendants(epochKey, from string) {
	for {
		var next []string
		for hash, e := range p.entries {
			if e.EpochKey != epochKey {
				continue
			}
			for _, parent := range e.Parents {
				if parent == from {
					next = append(next, hash)
					break
				}
			}
		}
		if len(next) == 0 {
			return
		}
		sort.Strings(next)
		for _, hash := range next {
			p.drop(hash, "a causal descendant of a quarantined entry by the same key")
		}
	}
}

// faultInnerBody is the body the inner signature of a projection entry covers. It names the author and the sequence
// number only, so the signature does not depend on the entry hash (which covers the signature).
func faultInnerBody(author string, seq uint64) []byte {
	return []byte(fmt.Sprintf("fault-entry|%s|%d", author, seq))
}

// Inner returns the inner plaintext an entry's inner signature covers.
func (e FaultEntry) Inner() Inner {
	return Inner{
		V:          InnerVersion,
		Author:     e.Author,
		SessionPub: e.SessionPub,
		ClaimedMs:  int64(e.Seq),
		Body:       faultInnerBody(e.Author, e.Seq),
	}
}

// innerVerifies reports whether an entry's inner signature verifies against the
// session key the entry claims.
func innerVerifies(e *FaultEntry) bool {
	if len(e.InnerSig.Sig) == 0 {
		return false
	}
	if len(e.SessionPub) != ed25519.PublicKeySize {
		return false
	}
	cert := InnerCert{Principal: e.Author, SessionPub: e.SessionPub}
	return VerifyInner(e.Inner(), e.InnerSig, cert) == nil
}

// Entry returns one entry the projection holds.
func (p *Projection) Entry(hash string) (FaultEntry, bool) {
	e, ok := p.entries[hash]
	if !ok {
		return FaultEntry{}, false
	}
	return *e, true
}

// Entries returns the entries the projection holds, in arrival order.
func (p *Projection) Entries() []FaultEntry {
	out := make([]FaultEntry, 0, len(p.order))
	for _, h := range p.order {
		if e, ok := p.entries[h]; ok {
			out = append(out, *e)
		}
	}
	return out
}

// Dropped lists, sorted, the entry hashes a quarantine dropped.
func (p *Projection) Dropped() []string {
	out := make([]string, 0, len(p.dropped))
	for h := range p.dropped {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// Quarantines lists, sorted by epoch signing key, every quarantine.
func (p *Projection) Quarantines() []Quarantine {
	keys := make([]string, 0, len(p.quarantined))
	for k := range p.quarantined {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]Quarantine, 0, len(keys))
	for _, k := range keys {
		out = append(out, *p.quarantined[k])
	}
	return out
}

// FalseFaults lists the accusations that failed, in the order they arrived.
func (p *Projection) FalseFaults() []FalseFault {
	return append([]FalseFault(nil), p.falseFaults...)
}

// StateHash is the canonical hash of everything the projection holds. Two
// recipients that saw the same entries land on the same hash whatever order the
// entries arrived in, and a rebuild from genesis lands on the same hash.
func (p *Projection) StateHash() (string, error) {
	entries := p.Entries()
	sort.Slice(entries, func(i, j int) bool { return entries[i].Hash < entries[j].Hash })
	falseFaults := append([]FalseFault(nil), p.falseFaults...)
	sort.SliceStable(falseFaults, func(i, j int) bool {
		if falseFaults[i].Notice.Entry != falseFaults[j].Notice.Entry {
			return falseFaults[i].Notice.Entry < falseFaults[j].Notice.Entry
		}
		return falseFaults[i].Reason < falseFaults[j].Reason
	})
	raw, err := canon.Marshal(projectionState{
		Entries:     entries,
		Quarantines: p.Quarantines(),
		Dropped:     p.Dropped(),
		FalseFaults: falseFaults,
	})
	if err != nil {
		return "", fmt.Errorf("convlog: projection state hash: %w", err)
	}
	sum, err := canon.EntryHash(faultStateDomain, raw)
	if err != nil {
		return "", fmt.Errorf("convlog: projection state hash: %w", err)
	}
	return hex.EncodeToString(sum[:]), nil
}

type projectionState struct {
	Entries     []FaultEntry `json:"entries"`
	Quarantines []Quarantine `json:"quarantines"`
	Dropped     []string     `json:"dropped"`
	FalseFaults []FalseFault `json:"false_faults"`
}
