// Package convlog holds the encrypted conversation log. This file is the epoch
// life cycle inside it (G3-43): an epoch is opened with a symmetric key wrapped
// to every recipient's current content-key generation, recipients publish their
// own epoch signing keys by joining lazily, a rotation closes the old epoch,
// and the rules that decide which epoch is active and what may still be posted
// into a closed one.
//
// Nothing here reads the wall clock, writes a log line or keeps a secret: the
// epoch key is only ever returned to a caller that unwrapped it, and error
// strings name a rule, never a key.
package convlog

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"

	"skeinworks/shim/internal/node/canon"
	"skeinworks/shim/internal/node/contentcrypto"
)

// The entry kinds of the epoch life cycle (KindEpochCreate, KindEpochJoin) are
// declared with the other conversation log kinds in entry.go; this file only
// reads them.

// Join signer kinds. A human recipient's epoch join is signed by its session
// key; an agent recipient's is signed by its model host node key.
const (
	JoinBySession = "session"
	JoinByNode    = "node"
)

// Refusal rules of the epoch life cycle. Every one has its own negative test.
var (
	ErrEpochUnknown      = errors.New("convlog: unknown epoch")
	ErrEpochClosed       = errors.New("convlog: epoch is closed")
	ErrNoOpenEpoch       = errors.New("convlog: the conversation has no open epoch")
	ErrEpochAlreadyOpen  = errors.New("convlog: the conversation already has an open epoch")
	ErrNotRecipient      = errors.New("convlog: recipient is not in the epoch")
	ErrNoSlot            = errors.New("convlog: recipient has no slot in the epoch")
	ErrStaleGeneration   = errors.New("convlog: epoch slot wraps a generation the recipient has superseded")
	ErrBadCommitment     = errors.New("convlog: unwrapped epoch key does not match the epoch commitment")
	ErrJoinBadSignature  = errors.New("convlog: epoch join is not signed by the joining session key")
	ErrNodeKeyJoin       = errors.New("convlog: a human recipient's epoch join is signed by a node key")
	ErrAgentHostKey      = errors.New("convlog: an agent recipient's epoch join is not signed by its model host node key")
	ErrSessionUnknown    = errors.New("convlog: the joining session is not in the authority projection")
	ErrSessionMismatch   = errors.New("convlog: the joining session does not belong to the recipient")
	ErrSigningPubTaken   = errors.New("convlog: epoch signing key is already published by another recipient")
	ErrClosedEpochEntry  = errors.New("convlog: entry in a closed epoch is not a causal ancestor of the rotation")
	ErrAuthorityPredates = errors.New("convlog: content entry authority head predates its epoch authority head")
	ErrBadRotation       = errors.New("convlog: rotation entry hash is not usable")
	ErrBadEpochRecord    = errors.New("convlog: epoch record is not usable")
)

// SessionCert is what the authority projection knows about one session. The
// epoch rules only ever read it: a human's join is checked against the session
// certificate, never against a node key.
type SessionCert struct {
	Session    string
	Principal  string
	Human      bool
	SessionPub []byte
}

// Authority is the slice of the household authority the epoch rules need. The
// production adapter reads the current fold view: CurrentGeneration is
// fold.CurrentGeneration for the recipient, PendingGeneration is
// fold.PendingGeneration, Ancestor is fold.IsAncestor, Session comes from the
// session certificates in the projection and HostKey from the agent host record.
type Authority interface {
	// CurrentGeneration returns the recipient's current published content-key
	// generation and the recipient public key it was published with. ok is
	// false when the recipient has no published generation, which gives it an
	// empty slot.
	CurrentGeneration(recipient string) (generation uint32, recipientPub []byte, ok bool)
	// PendingGeneration returns the recipient's pending generation, if any. It
	// is never wrapped: an epoch only ever wraps the current generation.
	PendingGeneration(recipient string) (uint32, bool)
	// Session returns the session certificate of a session id.
	Session(sessionID string) (SessionCert, bool)
	// HostKey returns the model host node key of an agent participant. ok is
	// true only for an agent participant.
	HostKey(agent string) (pub []byte, ok bool)
	// Ancestor reports whether anc is in the causal past of desc.
	Ancestor(anc, desc string) bool
}

// EpochSlot is one padded slot of an epoch's key wrap. Wrap is empty when the
// recipient's generation is unpublished; a padding slot carries a dummy wrap so
// the slot count never leaks how many recipients an epoch has.
type EpochSlot struct {
	Recipient  string `json:"recipient,omitempty"`
	Generation uint32 `json:"generation,omitempty"`
	Wrap       []byte `json:"wrap,omitempty"`
	Padding    bool   `json:"padding,omitempty"`
}

// Epoch is one epoch record. It lists no signing keys: every recipient
// publishes its own epoch signing key in an epoch-join entry, and nobody holds
// another recipient's private signing key.
type Epoch struct {
	Epoch         uint64      `json:"epoch"`
	Conversation  string      `json:"conversation"`
	AuthorityHead string      `json:"authority_head"`
	Commitment    string      `json:"commitment"`
	Slots         []EpochSlot `json:"slots"`
	Closed        bool        `json:"closed,omitempty"`
	ClosedBy      string      `json:"closed_by,omitempty"`
}

// Hash is the canonical hash of the epoch record, as lower case hex.
func (e Epoch) Hash() (string, error) {
	raw, err := canon.Marshal(e)
	if err != nil {
		return "", fmt.Errorf("convlog: epoch hash: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// JoinSigner names the key that signed an epoch join.
type JoinSigner struct {
	Kind string `json:"kind"` // session or node
	ID   string `json:"id"`
}

// EpochJoin is one epoch-join entry: a recipient publishes the Ed25519 public
// key it generated for this epoch, signed by its session key (a human) or by
// its model host node key (an agent).
type EpochJoin struct {
	Epoch      uint64     `json:"epoch"`
	Recipient  string     `json:"recipient"`
	Session    string     `json:"session"`
	SignedBy   JoinSigner `json:"signed_by"`
	SigningPub []byte     `json:"signing_pub"`
	Sig        []byte     `json:"sig"`
}

// JoinPreimage is the canonical bytes an epoch join signature covers.
func JoinPreimage(conv string, j EpochJoin) []byte {
	type pre struct {
		Domain     string `json:"domain"`
		Conv       string `json:"conv"`
		Epoch      uint64 `json:"epoch"`
		Recipient  string `json:"recipient"`
		Session    string `json:"session"`
		SignedBy   string `json:"signed_by"`
		SigningPub []byte `json:"signing_pub"`
	}
	p := pre{
		Domain:     "skein-convlog-epoch-join-v1:",
		Conv:       conv,
		Epoch:      j.Epoch,
		Recipient:  j.Recipient,
		Session:    j.Session,
		SignedBy:   j.SignedBy.Kind + "/" + j.SignedBy.ID,
		SigningPub: j.SigningPub,
	}
	raw, err := canon.Marshal(p)
	if err != nil {
		return []byte("skein-convlog-epoch-join-v1:unmarshalable")
	}
	return raw
}

// SignEpochJoin signs the join preimage with priv and fills j.Sig.
func SignEpochJoin(conv string, j *EpochJoin, priv ed25519.PrivateKey) error {
	if j == nil {
		return errors.New("convlog: nil epoch join")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("convlog: bad ed25519 private key")
	}
	j.Sig = ed25519.Sign(priv, JoinPreimage(conv, *j))
	return nil
}

// VerifyEpochJoinSignature checks j.Sig against pub over the join preimage.
func VerifyEpochJoinSignature(conv string, j EpochJoin, pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: bad public key length", ErrJoinBadSignature)
	}
	if !ed25519.Verify(pub, JoinPreimage(conv, j), j.Sig) {
		return ErrJoinBadSignature
	}
	return nil
}

// rotationRec is one recorded rotation: the epoch it closed and the epoch it
// opened.
type rotationRec struct {
	Closed uint64
	Open   uint64
}

// Book is the epoch life cycle of one conversation log. It is safe for
// concurrent use: three nodes that see the same rotations in different orders
// converge on the same active epoch.
type Book struct {
	mu        sync.Mutex
	conv      string
	epochs    map[uint64]*Epoch
	joins     map[uint64]map[string]*EpochJoin
	rotations map[string]rotationRec
	closed    map[uint64]bool
	head      uint64
	open      bool
}

// NewBook returns an empty epoch book for a conversation.
func NewBook(conversation string) *Book {
	return &Book{
		conv:      conversation,
		epochs:    map[uint64]*Epoch{},
		joins:     map[uint64]map[string]*EpochJoin{},
		rotations: map[string]rotationRec{},
		closed:    map[uint64]bool{},
	}
}

// Conversation returns the conversation this book belongs to.
func (b *Book) Conversation() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.conv
}

// Create opens epoch 1. authorityHead is the authority head the epoch starts
// from: a content entry posted into the epoch must not predate it.
func (b *Book) Create(auth Authority, authorityHead string, recipients []string, rnd io.Reader) (Epoch, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.open {
		return Epoch{}, ErrEpochAlreadyOpen
	}
	return b.createLocked(auth, 1, authorityHead, recipients, rnd)
}

// Rotate closes the epoch named by closes with the rotation entry and opens the
// next one. A rotation that arrives for an epoch another rotation already
// closed is recorded as concurrent: the successor epoch is the one the first
// rotation opened, so both rotations stay decryptable and the lower entry hash
// is active.
func (b *Book) Rotate(auth Authority, rotation string, closes uint64, recipients []string, rnd io.Reader) (Epoch, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := checkRotation(rotation); err != nil {
		return Epoch{}, err
	}
	if !b.open {
		return Epoch{}, ErrNoOpenEpoch
	}
	cur, ok := b.epochs[closes]
	if !ok {
		return Epoch{}, ErrEpochUnknown
	}
	if next, ok := b.epochs[closes+1]; ok {
		b.rotations[rotation] = rotationRec{Closed: closes, Open: next.Epoch}
		return *next, nil
	}
	if !b.closed[closes] {
		closed := *cur
		closed.Closed = true
		closed.ClosedBy = rotation
		b.epochs[closes] = &closed
		b.closed[closes] = true
	}
	b.rotations[rotation] = rotationRec{Closed: closes, Open: closes + 1}
	next, err := b.createLocked(auth, closes+1, rotation, recipients, rnd)
	if err != nil {
		return Epoch{}, err
	}
	if next.Epoch > b.head {
		b.head = next.Epoch
	}
	b.open = true
	return next, nil
}

// ApplyEpoch records an epoch.create entry received from the log. It is
// idempotent: a node that already holds the epoch keeps the record it has.
func (b *Book) ApplyEpoch(e Epoch) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if e.Epoch == 0 || e.Conversation != "" && e.Conversation != b.conv {
		return ErrBadEpochRecord
	}
	if _, ok := b.epochs[e.Epoch]; ok {
		return nil
	}
	rec := e
	b.epochs[e.Epoch] = &rec
	if _, ok := b.joins[e.Epoch]; !ok {
		b.joins[e.Epoch] = map[string]*EpochJoin{}
	}
	if e.Epoch > b.head {
		b.head = e.Epoch
		b.open = true
	}
	return nil
}

// ApplyRotation records a rotation entry received from the log. The rotation
// closes the epoch its successor names; a concurrent rotation of the same epoch
// is recorded without disturbing the successor the first rotation opened.
func (b *Book) ApplyRotation(rotation string, next Epoch) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := checkRotation(rotation); err != nil {
		return err
	}
	if next.Epoch == 0 || next.Epoch == 1 {
		return ErrBadEpochRecord
	}
	closes := next.Epoch - 1
	if !b.open {
		return ErrNoOpenEpoch
	}
	if cur, ok := b.epochs[closes]; ok && (!b.closed[closes] || rotation < cur.ClosedBy) {
		// Among concurrent rotations of one epoch the lowest entry hash is the recorded closer, whatever the arrival order.
		closed := *cur
		closed.Closed = true
		closed.ClosedBy = rotation
		b.epochs[closes] = &closed
		b.closed[closes] = true
	}
	b.rotations[rotation] = rotationRec{Closed: closes, Open: next.Epoch}
	if _, ok := b.epochs[next.Epoch]; !ok {
		rec := next
		b.epochs[next.Epoch] = &rec
		b.joins[next.Epoch] = map[string]*EpochJoin{}
	}
	if next.Epoch > b.head {
		b.head = next.Epoch
	}
	b.open = true
	return nil
}

// Active returns the epoch that is open for posting. Among concurrent rotations
// of one epoch the lowest entry hash is active, and every rotation of that epoch
// stays decryptable.
func (b *Book) Active() (uint64, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.open {
		return 0, false
	}
	return b.head, true
}

// ActiveRotation returns the lowest rotation entry hash that closed an epoch.
func (b *Book) ActiveRotation(closed uint64) (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.lowestRotation(closed)
}

// Closed reports whether an epoch was closed by a rotation.
func (b *Book) Closed(epoch uint64) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.epochs[epoch]; !ok {
		return false, ErrEpochUnknown
	}
	return b.closed[epoch], nil
}

// Epoch returns one epoch record.
func (b *Book) Epoch(epoch uint64) (Epoch, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	e, ok := b.epochs[epoch]
	if !ok {
		return Epoch{}, ErrEpochUnknown
	}
	return *e, nil
}

// Epochs lists every epoch this book holds, in epoch order.
func (b *Book) Epochs() []Epoch {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]Epoch, 0, len(b.epochs))
	for _, e := range b.epochs {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Epoch < out[j].Epoch })
	return out
}

// Join records an epoch-join entry. A human recipient's join must be signed by
// its session key, checked against the session certificate in the authority
// projection; an agent participant's join is signed by its model host node key.
// A node key never signs for a human, and nobody holds another recipient's
// private signing key.
func (b *Book) Join(auth Authority, j EpochJoin) (EpochJoin, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	e, ok := b.epochs[j.Epoch]
	if !ok {
		return EpochJoin{}, ErrEpochUnknown
	}
	if b.closed[j.Epoch] {
		return EpochJoin{}, ErrEpochClosed
	}
	if _, ok := b.slotFor(e, j.Recipient); !ok {
		return EpochJoin{}, ErrNotRecipient
	}
	if len(j.SigningPub) != ed25519.PublicKeySize {
		return EpochJoin{}, fmt.Errorf("%w: bad epoch signing key length", ErrJoinBadSignature)
	}
	cert, certOK := auth.Session(j.Session)
	if certOK && cert.Principal != j.Recipient {
		return EpochJoin{}, ErrSessionMismatch
	}
	host, isAgent := auth.HostKey(j.Recipient)
	var pub []byte
	if isAgent {
		if j.SignedBy.Kind != JoinByNode {
			return EpochJoin{}, ErrAgentHostKey
		}
		pub = host
	} else {
		if !certOK {
			return EpochJoin{}, ErrSessionUnknown
		}
		if !cert.Human {
			return EpochJoin{}, ErrAgentHostKey
		}
		if j.SignedBy.Kind == JoinByNode {
			return EpochJoin{}, ErrNodeKeyJoin
		}
		if j.SignedBy.Kind != JoinBySession || j.SignedBy.ID != j.Session {
			return EpochJoin{}, ErrJoinBadSignature
		}
		pub = cert.SessionPub
	}
	if err := VerifyEpochJoinSignature(b.conv, j, pub); err != nil {
		return EpochJoin{}, err
	}
	joined := b.joins[j.Epoch]
	if joined == nil {
		joined = map[string]*EpochJoin{}
		b.joins[j.Epoch] = joined
	}
	for other, rec := range joined {
		if other != j.Recipient && hex.EncodeToString(rec.SigningPub) == hex.EncodeToString(j.SigningPub) {
			return EpochJoin{}, ErrSigningPubTaken
		}
	}
	rec := j
	joined[j.Recipient] = &rec
	return rec, nil
}

// Joins lists the epoch-join entries of one epoch, ordered by recipient.
func (b *Book) Joins(epoch uint64) []EpochJoin {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := []EpochJoin{}
	for _, rec := range b.joins[epoch] {
		out = append(out, *rec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Recipient < out[j].Recipient })
	return out
}

// JoinOf returns the epoch-join entry of one recipient in one epoch.
func (b *Book) JoinOf(epoch uint64, recipient string) (EpochJoin, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rec, ok := b.joins[epoch][recipient]
	if !ok {
		return EpochJoin{}, false
	}
	return *rec, true
}

// AcceptEntry applies the two rules that decide whether an entry may be posted
// into an epoch: a content entry's authority head must not predate its epoch's
// authority head, and an entry posted into a closed epoch must be a causal
// ancestor of the rotation that closed it.
func (b *Book) AcceptEntry(auth Authority, epoch uint64, entryHash, authorityHead string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	e, ok := b.epochs[epoch]
	if !ok {
		return ErrEpochUnknown
	}
	if e.AuthorityHead != "" && authorityHead != e.AuthorityHead && !auth.Ancestor(e.AuthorityHead, authorityHead) {
		return ErrAuthorityPredates
	}
	if !b.closed[epoch] {
		return nil
	}
	rotation, ok := b.lowestRotation(epoch)
	if !ok {
		return ErrEpochClosed
	}
	if !auth.Ancestor(rotation, entryHash) {
		return ErrClosedEpochEntry
	}
	return nil
}

// UnwrapEpochKey returns the epoch key to a recipient that holds its slot. It
// refuses a slot that wraps a generation the recipient has superseded, so a
// late joiner verifies the epoch before it posts.
func (b *Book) UnwrapEpochKey(auth Authority, epoch uint64, recipient string, priv []byte) ([contentcrypto.KeySize]byte, error) {
	var key [contentcrypto.KeySize]byte
	b.mu.Lock()
	e, ok := b.epochs[epoch]
	b.mu.Unlock()
	if !ok {
		return key, ErrEpochUnknown
	}
	slot, ok := b.slotFor(e, recipient)
	if !ok {
		return key, ErrNoSlot
	}
	if len(slot.Wrap) == 0 {
		return key, ErrNoSlot
	}
	cur, _, published := auth.CurrentGeneration(recipient)
	if published && slot.Generation != cur {
		return key, ErrStaleGeneration
	}
	opened, err := contentcrypto.Unwrap(priv, slot.Wrap, epochInfo(b.conv, epoch))
	if err != nil {
		return key, err
	}
	if contentcrypto.Commitment(opened) != mustCommitment(e.Commitment) {
		return key, ErrBadCommitment
	}
	return opened, nil
}

// StateHash is the canonical hash of the whole epoch book: every epoch record
// and every join entry. Three nodes that saw the same rotations in different
// orders agree on it.
func (b *Book) StateHash() (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	type snapshot struct {
		Conv      string                 `json:"conv"`
		Head      uint64                 `json:"head"`
		Open      bool                   `json:"open"`
		Epochs    []Epoch                `json:"epochs"`
		Joins     map[string][]EpochJoin `json:"joins"`
		Rotations map[string]rotationRec `json:"rotations"`
	}
	snap := snapshot{
		Conv:      b.conv,
		Head:      b.head,
		Open:      b.open,
		Epochs:    []Epoch{},
		Joins:     map[string][]EpochJoin{},
		Rotations: map[string]rotationRec{},
	}
	for _, e := range b.epochs {
		snap.Epochs = append(snap.Epochs, *e)
	}
	sort.Slice(snap.Epochs, func(i, j int) bool { return snap.Epochs[i].Epoch < snap.Epochs[j].Epoch })
	for epoch, joined := range b.joins {
		key := fmt.Sprintf("%d", epoch)
		list := []EpochJoin{}
		for _, rec := range joined {
			list = append(list, *rec)
		}
		sort.Slice(list, func(i, j int) bool { return list[i].Recipient < list[j].Recipient })
		snap.Joins[key] = list
	}
	for hash, rec := range b.rotations {
		snap.Rotations[hash] = rec
	}
	raw, err := canon.Marshal(snap)
	if err != nil {
		return "", fmt.Errorf("convlog: book hash: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// createLocked opens one epoch. Slots are padded to a common count and each
// recipient is wrapped to its CURRENT content-key generation only: a pending
// generation is never wrapped, and a recipient with no published generation gets
// an empty slot.
func (b *Book) createLocked(auth Authority, epoch uint64, authorityHead string, recipients []string, rnd io.Reader) (Epoch, error) {
	uniq := uniqueSorted(recipients)
	target, err := contentcrypto.PadSlots(len(uniq))
	if err != nil {
		return Epoch{}, err
	}
	var key [contentcrypto.KeySize]byte
	if _, err := io.ReadFull(rnd, key[:]); err != nil {
		return Epoch{}, fmt.Errorf("convlog: epoch key: %w", err)
	}
	e := &Epoch{
		Epoch:         epoch,
		Conversation:  b.conv,
		AuthorityHead: authorityHead,
		Commitment:    hex.EncodeToString(commitmentBytes(contentcrypto.Commitment(key))[:]),
		Slots:         make([]EpochSlot, 0, target),
	}
	for _, r := range uniq {
		gen, pub, published := auth.CurrentGeneration(r)
		slot := EpochSlot{Recipient: r}
		if published && len(pub) > 0 {
			wrapped, err := contentcrypto.Wrap(pub, key, epochInfo(b.conv, epoch))
			if err != nil {
				return Epoch{}, fmt.Errorf("convlog: epoch wrap: %w", err)
			}
			slot.Generation = gen
			slot.Wrap = wrapped
		}
		e.Slots = append(e.Slots, slot)
	}
	for len(e.Slots) < target {
		dummy, err := contentcrypto.DummyWrap()
		if err != nil {
			return Epoch{}, fmt.Errorf("convlog: padding: %w", err)
		}
		e.Slots = append(e.Slots, EpochSlot{Wrap: dummy, Padding: true})
	}
	b.epochs[epoch] = e
	b.joins[epoch] = map[string]*EpochJoin{}
	if !b.open {
		b.head = epoch
		b.open = true
	}
	return *e, nil
}

// slotFor returns the slot of one recipient.
func (b *Book) slotFor(e *Epoch, recipient string) (EpochSlot, bool) {
	for _, s := range e.Slots {
		if !s.Padding && s.Recipient == recipient {
			return s, true
		}
	}
	return EpochSlot{}, false
}

// lowestRotation returns the lowest rotation entry hash that closed an epoch.
func (b *Book) lowestRotation(epoch uint64) (string, bool) {
	best := ""
	found := false
	for hash, rec := range b.rotations {
		if rec.Closed != epoch {
			continue
		}
		if !found || hash < best {
			best = hash
			found = true
		}
	}
	return best, found
}

// checkRotation refuses a rotation hash that is not a hex digest.
func checkRotation(rotation string) error {
	if len(rotation) == 0 {
		return ErrBadRotation
	}
	if _, err := hex.DecodeString(rotation); err != nil {
		return ErrBadRotation
	}
	return nil
}

// epochInfo is the wrap info binding a wrap to one conversation and epoch.
func epochInfo(conv string, epoch uint64) []byte {
	return []byte(fmt.Sprintf("skein-convlog-epoch-v1:%s:%d", conv, epoch))
}

// uniqueSorted returns the sorted, de-duplicated recipient list.
func uniqueSorted(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, r := range in {
		if r == "" || seen[r] {
			continue
		}
		seen[r] = true
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// commitmentBytes is a helper for callers that hold a commitment as hex.
func commitmentBytes(c [contentcrypto.CommitmentSize]byte) []byte { return c[:] }

// mustCommitment decodes a hex commitment. An undecodable commitment fails the
// commitment check rather than panicking.
func mustCommitment(hexCommitment string) [contentcrypto.CommitmentSize]byte {
	var out [contentcrypto.CommitmentSize]byte
	raw, err := hex.DecodeString(hexCommitment)
	if err != nil || len(raw) != len(out) {
		return out
	}
	copy(out[:], raw)
	return out
}
