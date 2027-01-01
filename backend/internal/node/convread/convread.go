// Package convread is the serving node's side of reading and posting in
// conversations (G3-48).
//
// At sign-in the browser unlocks the person's content key and hands the node
// the epoch keys of the conversations it may show, each wrapped to a session
// key the browser generated for this session. The node holds that session key
// and the unwrapped epoch keys in memory only, for the session only: never on
// disk, never in a log, never in an error string. The session manager zeroes
// them on sign-out, on session end, on idle lock (G2-50: the lock suspends, so
// the keys go with it) and on revocation, through session.KeyZeroer.
//
// The node decrypts and the GUI renders server-side; the serving node is in
// the reader's trusted computing base. Plaintext is held only in this process's
// memory for a live reader session and is returned to the GUI process over the
// Unix socket.
package convread

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"sync"

	"skeinworks/shim/internal/node/contentcrypto"
	"skeinworks/shim/internal/node/session"
)

// Refusals of this package. Compare with errors.Is.
var (
	// ErrZeroed reports a session whose epoch keys were zeroed (sign-out, end,
	// idle lock or revocation). Nothing is read or posted for it.
	ErrZeroed = errors.New("convread: the session's keys are zeroed")
	// ErrNoSession reports a session the node holds no ring for.
	ErrNoSession = errors.New("convread: no ring for this session")
	// ErrNotLoaded reports a session that has not been handed its wrapped epoch
	// keys yet.
	ErrNotLoaded = errors.New("convread: the session's epoch keys are not loaded")
	// ErrBadWrap reports a wrap that does not open under the session-held key.
	ErrBadWrap = errors.New("convread: a wrapped epoch key does not open")
	// ErrNotEntitled reports a session that may not show the conversation.
	ErrNotEntitled = errors.New("convread: the session is not entitled to this conversation")
	// ErrCut reports an entry or an epoch the rotation cut (G3-44) hides.
	ErrCut = errors.New("convread: the epoch is cut")
	// ErrInner reports an inner record that does not verify.
	ErrInner = errors.New("convread: the inner record does not verify")
	// ErrBadRecord reports a sealed record the node cannot use.
	ErrBadRecord = errors.New("convread: malformed sealed record")
)

// InnerVersion is the version of the inner record this package writes.
const InnerVersion = 1

const (
	wrapDomain   = "skein-conv-wrap-v1"
	innerDomain  = "skein-conv-inner-v1"
	sealedDomain = "skein-conv-sealed-v1"
	// wrapNonceBytes is the AES-GCM nonce size of a wrap.
	wrapNonceBytes = 12
	// contentNonceBytes is the nonce size contentcrypto.Seal and Open take.
	contentNonceBytes = contentcrypto.NonceSize
)

// Inner is the message record the sender signs and the epoch key encrypts.
type Inner struct {
	Version   int    `json:"v"`
	Principal string `json:"principal"`
	SessionID string `json:"session_id"`
	MessageID string `json:"message_id"`
	SentAtMs  int64  `json:"sent_at_ms"`
	Body      string `json:"body"`
}

// Signature is the sender's inner signature over InnerPreimage.
type Signature struct {
	Alg string `json:"alg"`
	Sig []byte `json:"sig"`
}

// Sealed is one encrypted conversation record as the node's log holds it. It
// carries no plaintext: only the commitment, the nonce and the ciphertext.
type Sealed struct {
	Conversation string `json:"conversation"`
	Epoch        uint64 `json:"epoch"`
	Seq          int64  `json:"seq"`
	Commitment   string `json:"commitment"`
	Nonce        string `json:"nonce"`
	Ciphertext   string `json:"ciphertext"`
}

// Plain is one decrypted record on its way to the GUI process. It exists only
// in memory, only for a live reader session.
type Plain struct {
	Conversation string `json:"conversation"`
	Epoch        uint64 `json:"epoch"`
	Seq          int64  `json:"seq"`
	Inner        Inner  `json:"inner"`
}

// WrappedEpochKey is one epoch key as the browser hands it over: wrapped to
// the session-held key, so the node can only open it for this session.
type WrappedEpochKey struct {
	Conversation string `json:"conversation"`
	Epoch        uint64 `json:"epoch"`
	Nonce        string `json:"nonce"`
	Ciphertext   string `json:"ciphertext"`
}

// InnerAuthority names the public key a principal's inner signatures must
// verify under (G3-45).
type InnerAuthority interface {
	Authority(principal string) (ed25519.PublicKey, bool)
}

// InnerAuthorityFunc adapts a function to InnerAuthority.
type InnerAuthorityFunc func(principal string) (ed25519.PublicKey, bool)

// Authority implements InnerAuthority.
func (f InnerAuthorityFunc) Authority(principal string) (ed25519.PublicKey, bool) {
	return f(principal)
}

// Log is the node's encrypted conversation log. It holds sealed records only.
// Append returns the sequence number the record holds after the store assigned
// one.
type Log interface {
	Since(conversation string, after int64) ([]Sealed, error)
	Append(s Sealed) (int64, error)
}

// Cutter answers whether the rotation cut (G3-44) hides an epoch.
type Cutter interface {
	Cut(conversation string, epoch uint64)
	IsCut(conversation string, epoch uint64) bool
}

// Entitlements answers whether a session may show a conversation.
type Entitlements interface {
	Allow(sessionID, conversation string)
	Entitled(sessionID, conversation string) bool
}

// innerPreimage is what an inner signature covers.
func innerPreimage(in Inner) ([]byte, error) {
	raw, err := json.Marshal(in)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInner, err)
	}
	return append([]byte(innerDomain+":"), raw...), nil
}

// SignInner signs in with priv over the inner record.
func SignInner(in *Inner, priv ed25519.PrivateKey) (Signature, error) {
	if in == nil {
		return Signature{}, fmt.Errorf("%w: no inner record", ErrInner)
	}
	if len(priv) != ed25519.PrivateKeySize {
		return Signature{}, fmt.Errorf("%w: bad signing key", ErrInner)
	}
	pre, err := innerPreimage(*in)
	if err != nil {
		return Signature{}, err
	}
	return Signature{Alg: "ed25519", Sig: ed25519.Sign(priv, pre)}, nil
}

// verifyInner checks sig against the authority's key for in.Principal.
func verifyInner(auth InnerAuthority, in Inner, sig Signature) error {
	if auth == nil {
		return nil // no authority configured: nothing to check against
	}
	if sig.Alg != "ed25519" || len(sig.Sig) != ed25519.SignatureSize {
		return ErrInner
	}
	pub, ok := auth.Authority(in.Principal)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return ErrInner
	}
	pre, err := innerPreimage(in)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, pre, sig.Sig) {
		return ErrInner
	}
	return nil
}

// sealedAAD binds a sealed record to its conversation and epoch.
func sealedAAD(conversation string, epoch uint64) []byte {
	return []byte(sealedDomain + ":" + conversation + ":" + strconv.FormatUint(epoch, 10))
}

// Seal encrypts in under the epoch key. It returns the record the log holds;
// the caller sets Seq.
func Seal(conversation string, epoch uint64, key [contentcrypto.KeySize]byte, in Inner, sig Signature) (Sealed, error) {
	if conversation == "" {
		return Sealed{}, fmt.Errorf("%w: no conversation", ErrBadRecord)
	}
	payload, err := json.Marshal(struct {
		Inner Inner     `json:"inner"`
		Sig   Signature `json:"sig"`
	}{Inner: in, Sig: sig})
	if err != nil {
		return Sealed{}, fmt.Errorf("%w: %v", ErrBadRecord, err)
	}
	var nonce [contentNonceBytes]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return Sealed{}, fmt.Errorf("%w: %v", ErrBadRecord, err)
	}
	ct, err := contentcrypto.Seal(key, nonce, payload, sealedAAD(conversation, epoch))
	if err != nil {
		return Sealed{}, fmt.Errorf("%w: %v", ErrBadRecord, err)
	}
	commit := contentcrypto.Commitment(key)
	return Sealed{
		Conversation: conversation,
		Epoch:        epoch,
		Commitment:   hex.EncodeToString(commit[:]),
		Nonce:        hex.EncodeToString(nonce[:]),
		Ciphertext:   hex.EncodeToString(ct),
	}, nil
}

// openSealed decrypts one record under the epoch key and checks its
// commitment. A record that does not open is refused, never returned.
func openSealed(key [contentcrypto.KeySize]byte, s Sealed) (Inner, Signature, error) {
	commit, err := hex.DecodeString(s.Commitment)
	if err != nil || len(commit) != contentcrypto.CommitmentSize {
		return Inner{}, Signature{}, ErrBadRecord
	}
	want := contentcrypto.Commitment(key)
	if subtle.ConstantTimeCompare(commit, want[:]) != 1 {
		return Inner{}, Signature{}, ErrBadRecord
	}
	nonceRaw, err := hex.DecodeString(s.Nonce)
	if err != nil || len(nonceRaw) != contentNonceBytes {
		return Inner{}, Signature{}, ErrBadRecord
	}
	var nonce [contentNonceBytes]byte
	copy(nonce[:], nonceRaw)
	ct, err := hex.DecodeString(s.Ciphertext)
	if err != nil {
		return Inner{}, Signature{}, ErrBadRecord
	}
	payload, err := contentcrypto.Open(key, want, nonce, ct, sealedAAD(s.Conversation, s.Epoch))
	if err != nil {
		return Inner{}, Signature{}, ErrBadRecord
	}
	var out struct {
		Inner Inner     `json:"inner"`
		Sig   Signature `json:"sig"`
	}
	if err := json.Unmarshal(payload, &out); err != nil {
		return Inner{}, Signature{}, ErrBadRecord
	}
	if out.Inner.Version != InnerVersion {
		return Inner{}, Signature{}, ErrInner
	}
	return out.Inner, out.Sig, nil
}

// wrapKey derives the wrap key for one epoch key of one conversation. It is
// never stored and never leaves this function.
func wrapKey(sk [contentcrypto.KeySize]byte, conversation string, epoch uint64) []byte {
	mac := sha256.New()
	_, _ = mac.Write([]byte(wrapDomain))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write(sk[:])
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(conversation))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(strconv.FormatUint(epoch, 10)))
	sum := mac.Sum(nil)
	out := make([]byte, len(sum))
	copy(out, sum)
	return out
}

// WrapEpochKey wraps one epoch key to the session-held key sk.
func WrapEpochKey(sk [contentcrypto.KeySize]byte, conversation string, epoch uint64, key [contentcrypto.KeySize]byte) (WrappedEpochKey, error) {
	if conversation == "" {
		return WrappedEpochKey{}, fmt.Errorf("%w: no conversation", ErrBadWrap)
	}
	block, err := aes.NewCipher(wrapKey(sk, conversation, epoch))
	if err != nil {
		return WrappedEpochKey{}, fmt.Errorf("%w: %v", ErrBadWrap, err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return WrappedEpochKey{}, fmt.Errorf("%w: %v", ErrBadWrap, err)
	}
	var nonce [wrapNonceBytes]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return WrappedEpochKey{}, fmt.Errorf("%w: %v", ErrBadWrap, err)
	}
	ct := gcm.Seal(nil, nonce[:], key[:], sealedAAD(conversation, epoch))
	return WrappedEpochKey{
		Conversation: conversation,
		Epoch:        epoch,
		Nonce:        hex.EncodeToString(nonce[:]),
		Ciphertext:   hex.EncodeToString(ct),
	}, nil
}

// unwrapKey opens one wrap under the session-held key.
func unwrapKey(sk [contentcrypto.KeySize]byte, w WrappedEpochKey) ([contentcrypto.KeySize]byte, error) {
	var key [contentcrypto.KeySize]byte
	if w.Conversation == "" || w.Epoch == 0 {
		return key, ErrBadWrap
	}
	nonceRaw, err := hex.DecodeString(w.Nonce)
	if err != nil || len(nonceRaw) != wrapNonceBytes {
		return key, ErrBadWrap
	}
	ct, err := hex.DecodeString(w.Ciphertext)
	if err != nil {
		return key, ErrBadWrap
	}
	block, err := aes.NewCipher(wrapKey(sk, w.Conversation, w.Epoch))
	if err != nil {
		return key, ErrBadWrap
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return key, ErrBadWrap
	}
	var nonce [wrapNonceBytes]byte
	copy(nonce[:], nonceRaw)
	plain, err := gcm.Open(nil, nonce[:], ct, sealedAAD(w.Conversation, w.Epoch))
	if err != nil || len(plain) != contentcrypto.KeySize {
		return key, ErrBadWrap
	}
	copy(key[:], plain)
	return key, nil
}

// sessionKeys are the epoch keys one session may show, in memory only.
type sessionKeys struct {
	conv   map[string]map[uint64][contentcrypto.KeySize]byte
	loaded bool
}

// KeyRing holds one session's session-held key and the epoch keys unwrapped
// from it. It is memory only: nothing here is written anywhere, and Zero
// overwrites every byte it held.
type KeyRing struct {
	mu       sync.Mutex
	sk       [contentcrypto.KeySize]byte
	sessions map[string]*sessionKeys
	zeroed   bool
}

// NewKeyRing returns a ring holding the session key sk, with no epoch keys yet.
func NewKeyRing(sk [contentcrypto.KeySize]byte) *KeyRing {
	return &KeyRing{sk: sk, sessions: map[string]*sessionKeys{}}
}

// Load unwraps wraps with the session-held key and keeps the epoch keys for
// sessionID. A wrap that does not open refuses the whole load and leaves the
// ring as it was.
func (r *KeyRing) Load(sessionID string, wraps []WrappedEpochKey) error {
	if r == nil {
		return ErrZeroed
	}
	if sessionID == "" {
		return ErrNoSession
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.zeroed {
		return ErrZeroed
	}
	next := map[string]map[uint64][contentcrypto.KeySize]byte{}
	for _, w := range wraps {
		key, err := unwrapKey(r.sk, w)
		if err != nil {
			return ErrBadWrap
		}
		epochs, ok := next[w.Conversation]
		if !ok {
			epochs = map[uint64][contentcrypto.KeySize]byte{}
			next[w.Conversation] = epochs
		}
		epochs[w.Epoch] = key
	}
	sk, ok := r.sessions[sessionID]
	if !ok {
		sk = &sessionKeys{}
		r.sessions[sessionID] = sk
	}
	sk.conv = next
	sk.loaded = true
	return nil
}

// Loaded reports whether this ring holds any loaded session's epoch keys.
func (r *KeyRing) Loaded() bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.zeroed {
		return false
	}
	for _, sk := range r.sessions {
		if sk.loaded {
			return true
		}
	}
	return false
}

// Zeroed reports whether the ring's keys were zeroed.
func (r *KeyRing) Zeroed() bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.zeroed
}

// EpochKey returns the epoch key of one conversation and epoch, and whether it
// is held. The key is zeroed when it is not held.
func (r *KeyRing) EpochKey(sessionID, conversation string, epoch uint64) ([contentcrypto.KeySize]byte, bool) {
	var key [contentcrypto.KeySize]byte
	if r == nil {
		return key, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.zeroed {
		return key, false
	}
	sk, ok := r.sessions[sessionID]
	if !ok || !sk.loaded {
		return key, false
	}
	epochs, ok := sk.conv[conversation]
	if !ok {
		return key, false
	}
	k, ok := epochs[epoch]
	if !ok {
		return key, false
	}
	return k, true
}

// Zero overwrites every byte this ring held for sessionID and forgets it. It
// is what the session manager calls on sign-out, end, idle lock and revocation.
func (r *KeyRing) Zero(sessionID string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if sk, ok := r.sessions[sessionID]; ok {
		for _, epochs := range sk.conv {
			for e, k := range epochs {
				epochs[e] = zeroKey(k)
				delete(epochs, e)
			}
		}
		sk.conv = map[string]map[uint64][contentcrypto.KeySize]byte{}
		sk.loaded = false
		delete(r.sessions, sessionID)
	}
	if len(r.sessions) == 0 {
		r.sk = zeroKey(r.sk)
		r.zeroed = true
	}
}

func zeroKey(k [contentcrypto.KeySize]byte) [contentcrypto.KeySize]byte {
	var out [contentcrypto.KeySize]byte
	copy(out[:], k[:])
	for i := range out {
		out[i] = 0
	}
	return out
}

// RingSet holds the rings of the live sessions. It is the session.KeyZeroer
// the session manager zeroes on sign-out, end, idle lock and revocation.
type RingSet struct {
	mu    sync.Mutex
	rings map[string]*KeyRing
}

var _ session.KeyZeroer = (*RingSet)(nil)

// NewRingSet returns an empty set.
func NewRingSet() *RingSet { return &RingSet{rings: map[string]*KeyRing{}} }

// Put registers ring for sessionID.
func (rs *RingSet) Put(sessionID string, r *KeyRing) {
	if rs == nil || sessionID == "" || r == nil {
		return
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.rings[sessionID] = r
}

// Get returns the ring of sessionID.
func (rs *RingSet) Get(sessionID string) (*KeyRing, bool) {
	if rs == nil {
		return nil, false
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	r, ok := rs.rings[sessionID]
	return r, ok
}

// EpochKey returns the epoch key of one conversation and epoch of sessionID,
// and whether the ring holds it.
func (rs *RingSet) EpochKey(sessionID, conversation string, epoch uint64) ([contentcrypto.KeySize]byte, bool) {
	var key [contentcrypto.KeySize]byte
	if rs == nil {
		return key, false
	}
	rs.mu.Lock()
	r, ok := rs.rings[sessionID]
	rs.mu.Unlock()
	if !ok {
		return key, false
	}
	return r.EpochKey(sessionID, conversation, epoch)
}

// Sessions lists the sessions the set holds a ring for, sorted.
func (rs *RingSet) Sessions() []string {
	if rs == nil {
		return nil
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	out := make([]string, 0, len(rs.rings))
	for id := range rs.rings {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Zero zeroes the ring of sessionID. The session manager calls it on sign-out,
// on session end, on idle lock (G2-50) and on revocation.
func (rs *RingSet) Zero(sessionID string) {
	if rs == nil {
		return
	}
	rs.mu.Lock()
	r, ok := rs.rings[sessionID]
	rs.mu.Unlock()
	if ok {
		r.Zero(sessionID)
	}
}

// MemoryStore is an in-memory encrypted conversation log. It holds sealed
// records only; no plaintext ever reaches it.
type MemoryStore struct {
	mu  sync.Mutex
	by  map[string][]Sealed
	seq map[string]int64
}

// NewMemoryStore returns an empty store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{by: map[string][]Sealed{}, seq: map[string]int64{}}
}

// Append adds one sealed record and returns the sequence number it holds. A
// record with no sequence number takes the next one for its conversation.
func (m *MemoryStore) Append(s Sealed) (int64, error) {
	if m == nil {
		return 0, ErrBadRecord
	}
	if s.Conversation == "" {
		return 0, ErrBadRecord
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if s.Seq == 0 {
		m.seq[s.Conversation]++
		s.Seq = m.seq[s.Conversation]
	}
	if s.Seq > m.seq[s.Conversation] {
		m.seq[s.Conversation] = s.Seq
	}
	m.by[s.Conversation] = append(m.by[s.Conversation], s)
	return s.Seq, nil
}

// Since returns the sealed records of one conversation after a sequence
// number, in order.
func (m *MemoryStore) Since(conversation string, after int64) ([]Sealed, error) {
	if m == nil {
		return nil, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	all := m.by[conversation]
	out := make([]Sealed, 0, len(all))
	for _, s := range all {
		if s.Seq > after {
			out = append(out, s)
		}
	}
	return out, nil
}

// EntitlementTable is the node's record of which session may show which
// conversation.
type EntitlementTable struct {
	mu   sync.Mutex
	conv map[string]map[string]bool
}

// NewEntitlementTable returns a table that entitles nothing.
func NewEntitlementTable() *EntitlementTable {
	return &EntitlementTable{conv: map[string]map[string]bool{}}
}

// Allow entitles sessionID to show conversation.
func (e *EntitlementTable) Allow(sessionID, conversation string) {
	if e == nil || sessionID == "" || conversation == "" {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	set, ok := e.conv[sessionID]
	if !ok {
		set = map[string]bool{}
		e.conv[sessionID] = set
	}
	set[conversation] = true
}

// Entitled reports whether sessionID may show conversation.
func (e *EntitlementTable) Entitled(sessionID, conversation string) bool {
	if e == nil {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.conv[sessionID][conversation]
}

// CutTable is the node's record of the rotation cuts (G3-44): an epoch a cut
// hides is never shown and never posted into.
type CutTable struct {
	mu   sync.Mutex
	cuts map[string]map[uint64]bool
}

// NewCutTable returns a table with no cuts.
func NewCutTable() *CutTable { return &CutTable{cuts: map[string]map[uint64]bool{}} }

// Cut hides one epoch of one conversation.
func (c *CutTable) Cut(conversation string, epoch uint64) {
	if c == nil || conversation == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	set, ok := c.cuts[conversation]
	if !ok {
		set = map[uint64]bool{}
		c.cuts[conversation] = set
	}
	set[epoch] = true
}

// IsCut reports whether the rotation cut hides this epoch.
func (c *CutTable) IsCut(conversation string, epoch uint64) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cuts[conversation][epoch]
}

// Config wires the reader. Rings, Store and Ent are required; Cut and Inner
// are optional and, when absent, hide nothing and check no inner signature.
type Config struct {
	Rings *RingSet
	Store Log
	Cut   Cutter
	Ent   Entitlements
	Inner InnerAuthority
}

// Reader decrypts and appends conversation records for entitled sessions.
type Reader struct {
	cfg Config
}

// New returns the reader for cfg.
func New(cfg Config) (*Reader, error) {
	if cfg.Rings == nil || cfg.Store == nil || cfg.Ent == nil {
		return nil, errors.New("convread: the reader needs rings, a log and an entitlement table")
	}
	return &Reader{cfg: cfg}, nil
}

// Read decrypts the records of one conversation the session may show, after a
// sequence number. Records the cut hides, records that do not open, records
// with a wrong commitment and records whose inner signature does not verify
// are dropped, never returned.
func (r *Reader) Read(sessionID, conversation string, since int64) ([]Plain, error) {
	if r == nil {
		return nil, ErrZeroed
	}
	if err := r.check(sessionID, conversation); err != nil {
		return nil, err
	}
	recs, err := r.cfg.Store.Since(conversation, since)
	if err != nil {
		return nil, err
	}
	out := []Plain{}
	for _, s := range latestBySeq(recs) {
		if r.cfg.Cut != nil && r.cfg.Cut.IsCut(conversation, s.Epoch) {
			continue
		}
		key, ok := r.cfg.Rings.EpochKey(sessionID, conversation, s.Epoch)
		if !ok {
			continue
		}
		in, sig, err := openSealed(key, s)
		if err != nil {
			continue
		}
		if err := verifyInner(r.cfg.Inner, in, sig); err != nil {
			continue
		}
		out = append(out, Plain{Conversation: conversation, Epoch: s.Epoch, Seq: s.Seq, Inner: in})
	}
	return out, nil
}

// Post checks an inner-signed, sealed record and appends it to the log. It
// returns the sequence number the record holds.
func (r *Reader) Post(sessionID string, in Inner, sig Signature, s Sealed) (int64, error) {
	if r == nil {
		return 0, ErrZeroed
	}
	if err := r.check(sessionID, s.Conversation); err != nil {
		return 0, err
	}
	if r.cfg.Cut != nil && r.cfg.Cut.IsCut(s.Conversation, s.Epoch) {
		return 0, ErrCut
	}
	key, ok := r.cfg.Rings.EpochKey(sessionID, s.Conversation, s.Epoch)
	if !ok {
		return 0, ErrNotLoaded
	}
	if err := verifyInner(r.cfg.Inner, in, sig); err != nil {
		return 0, err
	}
	if _, _, err := openSealed(key, s); err != nil {
		return 0, ErrBadRecord
	}
	seq, err := r.cfg.Store.Append(s)
	if err != nil {
		return 0, err
	}
	return seq, nil
}

// check runs the session rules every call goes through first: a ring exists,
// its keys are not zeroed, they are loaded, and the session may show the
// conversation.
func (r *Reader) check(sessionID, conversation string) error {
	if sessionID == "" || conversation == "" {
		return ErrNoSession
	}
	ring, ok := r.cfg.Rings.Get(sessionID)
	if !ok || ring == nil {
		return ErrNoSession
	}
	if ring.Zeroed() {
		return ErrZeroed
	}
	if !ring.Loaded() {
		return ErrNotLoaded
	}
	if !r.cfg.Ent.Entitled(sessionID, conversation) {
		return ErrNotEntitled
	}
	return nil
}

// latestBySeq keeps, per sequence number, the last record the log holds at it:
// a sequence number carries one message, and a rewritten record cannot shadow
// the copy the reader checks. The result is sorted by sequence number.
func latestBySeq(recs []Sealed) []Sealed {
	if len(recs) == 0 {
		return nil
	}
	bySeq := map[int64]Sealed{}
	order := make([]int64, 0, len(recs))
	for _, s := range recs {
		if _, ok := bySeq[s.Seq]; !ok {
			order = append(order, s.Seq)
		}
		bySeq[s.Seq] = s
	}
	sort.Slice(order, func(i, j int) bool { return order[i] < order[j] })
	out := make([]Sealed, 0, len(order))
	for _, seq := range order {
		out = append(out, bySeq[seq])
	}
	return out
}

// discardReader is unused; it keeps io imported for future stream readers.
var _ = io.Discard
