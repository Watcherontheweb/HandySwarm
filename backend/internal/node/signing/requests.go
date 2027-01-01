// Package signing holds the request flow of plan 3.2 as pure state.
//
// A signing page is tied to the requester by a chain of three values that the
// node builds itself:
//
//	session key proof  ->  request id + single-use nonce  ->  page credential
//
// Nothing in this package speaks HTTP, renders a page or reads a wall clock.
// Time is injected, randomness is injected, and the proof-of-possession check
// is an interface the caller supplies. The only data the node trusts from the
// GUI is the request id and the nonce it handed out; the canonical entry that
// the page later decodes is the one the node was given at Open.
//
// Power-removing expiry (owner ruling item 7): every request carries
// expiry.Limit{NotAfterMs: openedAt + ttl}. A zero ttl means "no limit of that
// kind", so the request never expires on its own. Time only ever takes
// authority away: an expired request refuses every call and never comes back.
package signing

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"sync"
	"time"

	"skeinworks/shim/internal/node/expiry"
)

const (
	// DefaultSigningRequestTTLMs is the power-removing lifetime of a signing
	// request. It mirrors policy.SigningRequestTTLMs; the value is kept here so
	// this package stays free of extra imports and tests stay deterministic.
	DefaultSigningRequestTTLMs int64 = 24 * 60 * 60 * 1000

	requestIDBytes = 16
	nonceBytes     = 32

	requestBytesTag = "shim/signing-request/v1\n"
	credentialTag   = "shim/page-credential/v1\n"
	confirmTag      = "shim/confirm6/v1\n"

	confirmLen = 6
)

// confirmAlphabet is a 32 symbol alphabet with no ambiguous characters.
const confirmAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

var (
	// ErrNoCredential is returned by every call that does not hold a live page
	// credential for exactly that client node and tab.
	ErrNoCredential = errors.New("signing: no credential")
	// ErrInvalidPoP is returned when the session-key proof-of-possession fails.
	ErrInvalidPoP = errors.New("signing: session key proof failed")
	// ErrInvalidArgument is returned for empty or unusable inputs at Open.
	ErrInvalidArgument = errors.New("signing: invalid argument")
	// ErrRandomSource is returned when the injected randomness fails.
	ErrRandomSource = errors.New("signing: random source failed")
	// ErrNoRequest is returned by Result for a request id the store never opened.
	ErrNoRequest = errors.New("signing: no such request")
	// ErrRequestCancelled is returned by Result for a request the page cancelled.
	ErrRequestCancelled = errors.New("signing: request cancelled")
	// ErrRequestExpired is returned by Result for a request that died unsigned.
	ErrRequestExpired = errors.New("signing: request expired")
)

// PoP is the session-key proof-of-possession check. Verify reports whether sig
// is a valid signature by the private half of sessionPub over requestBytes.
type PoP interface {
	Verify(sessionPub []byte, requestBytes []byte, sig []byte) error
}

// RequestView is what a signing page may see once it holds a live credential.
type RequestView struct {
	RequestID  string
	ClientNode string
	Tab        string
	// Entry is the node-built canonical entry. It is a copy; the page decodes
	// this and nothing the GUI supplied.
	Entry      []byte
	Confirm    string
	NotAfterMs int64
}

type requestState int

const (
	stateOpen requestState = iota
	stateSubmitted
	stateCancelled
)

type request struct {
	id          string
	sessionPub  []byte
	clientNode  string
	entry       []byte
	openedAt    int64
	limit       expiry.Limit
	state       requestState
	nonce       string
	nonceUsed   bool
	nonceTab    string
	credential  string
	signedEntry []byte
}

type nonceRecord struct {
	requestID  string
	sessionPub []byte
	clientNode string
}

type credentialRecord struct {
	requestID  string
	clientNode string
	tab        string
}

// Store is the signing request state machine. It is safe for concurrent use.
type Store struct {
	mu       sync.Mutex
	clock    func() int64
	rnd      io.Reader
	pop      PoP
	ttlMs    int64
	requests map[string]*request
	nonces   map[string]*nonceRecord
	creds    map[string]*credentialRecord
}

// NewStore creates a store with the default request lifetime.
func NewStore(clock func() int64, rnd io.Reader, pop PoP) *Store {
	return NewStoreWithTTL(clock, rnd, pop, DefaultSigningRequestTTLMs)
}

// NewStoreWithTTL creates a store whose requests die after ttlMs milliseconds.
// A ttlMs of zero or less means the request never expires on its own.
func NewStoreWithTTL(clock func() int64, rnd io.Reader, pop PoP, ttlMs int64) *Store {
	if clock == nil {
		clock = func() int64 { return time.Now().UnixMilli() }
	}
	if rnd == nil {
		rnd = rand.Reader
	}
	if ttlMs < 0 {
		ttlMs = 0
	}
	return &Store{
		clock:    clock,
		rnd:      rnd,
		pop:      pop,
		ttlMs:    ttlMs,
		requests: make(map[string]*request),
		nonces:   make(map[string]*nonceRecord),
		creds:    make(map[string]*credentialRecord),
	}
}

// RequestBytes returns the exact bytes a session key must sign to prove
// possession for a request. The layout binds the session key, the client node
// and the canonical entry together, so a proof made for one of them is never
// valid for another.
func RequestBytes(sessionPub []byte, clientNode string, canonicalEntry []byte) []byte {
	out := make([]byte, 0, len(requestBytesTag)+len(sessionPub)+len(clientNode)+len(canonicalEntry)+2)
	out = append(out, requestBytesTag...)
	out = append(out, sessionPub...)
	out = append(out, 0)
	out = append(out, clientNode...)
	out = append(out, 0)
	out = append(out, canonicalEntry...)
	return out
}

// Open checks the session-key proof-of-possession over the request bytes and
// then returns a fresh request id and a single-use 256-bit nonce bound to
// (sessionPub, clientNode, requestID). Nothing else about the request is
// influenced by GUI-supplied data.
func (s *Store) Open(sessionPub []byte, clientNode string, canonicalEntry []byte, sig []byte) (string, string, error) {
	if s == nil {
		return "", "", ErrNoCredential
	}
	if len(sessionPub) == 0 || clientNode == "" || len(canonicalEntry) == 0 || len(sig) == 0 {
		return "", "", ErrInvalidArgument
	}
	if s.pop == nil {
		return "", "", ErrInvalidPoP
	}
	body := RequestBytes(sessionPub, clientNode, canonicalEntry)
	if err := s.pop.Verify(sessionPub, body, sig); err != nil {
		return "", "", ErrInvalidPoP
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	requestID, err := s.randomHexLocked(requestIDBytes)
	if err != nil {
		return "", "", err
	}
	nonce, err := s.randomHexLocked(nonceBytes)
	if err != nil {
		return "", "", err
	}

	now := s.clock()
	r := &request{
		id:         requestID,
		sessionPub: append([]byte(nil), sessionPub...),
		clientNode: clientNode,
		entry:      append([]byte(nil), canonicalEntry...),
		openedAt:   now,
		limit:      expiry.Limit{NotAfterMs: now + s.ttlMs},
		state:      stateOpen,
		nonce:      nonce,
	}
	if s.ttlMs <= 0 {
		r.limit = expiry.Limit{}
	}
	s.requests[r.id] = r
	s.nonces[nonce] = &nonceRecord{
		requestID:  r.id,
		sessionPub: append([]byte(nil), sessionPub...),
		clientNode: clientNode,
	}
	return r.id, nonce, nil
}

// Exchange turns a single-use nonce into a page credential. The nonce is
// consumed on first use only when the client node matches. Repeating the same
// (nonce, clientNode, tab) returns the same credential until the request is
// submitted, cancelled or expired. A different tab, a different client node or
// a nonce already consumed by another tab returns ErrNoCredential and changes
// nothing.
func (s *Store) Exchange(nonce, clientNode, tab string) (string, error) {
	if s == nil {
		return "", ErrNoCredential
	}
	if nonce == "" || clientNode == "" || tab == "" {
		return "", ErrNoCredential
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	nr := s.nonces[nonce]
	if nr == nil {
		return "", ErrNoCredential
	}
	r := s.requests[nr.requestID]
	if r == nil || !s.liveLocked(r) {
		return "", ErrNoCredential
	}
	if r.clientNode != clientNode || nr.clientNode != clientNode {
		return "", ErrNoCredential
	}
	if r.nonceUsed {
		if r.nonceTab != tab {
			return "", ErrNoCredential
		}
	} else {
		r.nonceUsed = true
		r.nonceTab = tab
	}
	if r.credential == "" {
		r.credential = credentialFor(r.id, r.nonce, clientNode, tab)
		s.creds[r.credential] = &credentialRecord{
			requestID:  r.id,
			clientNode: clientNode,
			tab:        tab,
		}
	}
	return r.credential, nil
}

// Request returns the entry bytes and the confirm code for a live credential
// that belongs to exactly that client node and tab. Anything else is
// ErrNoCredential.
func (s *Store) Request(credential, clientNode, tab string) (RequestView, error) {
	if s == nil {
		return RequestView{}, ErrNoCredential
	}
	if credential == "" || clientNode == "" || tab == "" {
		return RequestView{}, ErrNoCredential
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	cr := s.creds[credential]
	if cr == nil {
		return RequestView{}, ErrNoCredential
	}
	r := s.requests[cr.requestID]
	if r == nil || !s.liveLocked(r) {
		return RequestView{}, ErrNoCredential
	}
	if r.credential != credential || cr.clientNode != clientNode || cr.tab != tab {
		return RequestView{}, ErrNoCredential
	}
	if r.clientNode != clientNode || r.nonceTab != tab {
		return RequestView{}, ErrNoCredential
	}
	return RequestView{
		RequestID:  r.id,
		ClientNode: r.clientNode,
		Tab:        tab,
		Entry:      append([]byte(nil), r.entry...),
		Confirm:    confirm6(r.entry, r.id),
		NotAfterMs: r.limit.NotAfterMs,
	}, nil
}

// Submit kills the credential and closes the request. The signed entry is kept
// as given; verifying it is not this package's job.
func (s *Store) Submit(credential, clientNode, tab string, signedEntry []byte) error {
	return s.close(credential, clientNode, tab, stateSubmitted, signedEntry)
}

// Cancel kills the credential and closes the request without a submission.
func (s *Store) Cancel(credential, clientNode, tab string) error {
	return s.close(credential, clientNode, tab, stateCancelled, nil)
}

func (s *Store) close(credential, clientNode, tab string, next requestState, signedEntry []byte) error {
	if s == nil {
		return ErrNoCredential
	}
	if credential == "" || clientNode == "" || tab == "" {
		return ErrNoCredential
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	cr := s.creds[credential]
	if cr == nil {
		return ErrNoCredential
	}
	r := s.requests[cr.requestID]
	if r == nil || !s.liveLocked(r) {
		return ErrNoCredential
	}
	if r.credential != credential || cr.clientNode != clientNode || cr.tab != tab {
		return ErrNoCredential
	}
	r.state = next
	if next == stateSubmitted {
		r.signedEntry = append([]byte(nil), signedEntry...)
	}
	s.killLocked(r)
	return nil
}

// Result reports the outcome of a request to the node that opened it. While
// the request is open and live, done is false. Once submitted, it returns a
// copy of the signed bytes with done true, for as long as the store lives. A
// cancelled request answers ErrRequestCancelled and an expired one
// ErrRequestExpired, both with done true. Expiry is read from the injected
// clock when Result is called; nothing waits.
func (s *Store) Result(requestID string) (signed []byte, done bool, err error) {
	if s == nil {
		return nil, false, ErrNoRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.requests[requestID]
	if r == nil {
		return nil, false, ErrNoRequest
	}
	switch {
	case r.state == stateSubmitted:
		return append([]byte(nil), r.signedEntry...), true, nil
	case r.state == stateCancelled:
		return nil, true, ErrRequestCancelled
	case !s.liveLocked(r):
		return nil, true, ErrRequestExpired
	}
	return nil, false, nil
}

// liveLocked reports whether the request may still do anything. An entry that
// is not open is never in force, and an expired entry is never in force; time
// only removes authority, it never adds it.
func (s *Store) liveLocked(r *request) bool {
	valid := r.state == stateOpen
	return expiry.Effective(valid, r.limit, s.clock(), r.openedAt)
}

// killLocked removes every credential and nonce view of a closed request.
func (s *Store) killLocked(r *request) {
	if r.credential != "" {
		delete(s.creds, r.credential)
		r.credential = ""
	}
	delete(s.nonces, r.nonce)
}

func (s *Store) randomHexLocked(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := io.ReadFull(s.rnd, buf); err != nil {
		return "", ErrRandomSource
	}
	return hex.EncodeToString(buf), nil
}

func credentialFor(requestID, nonce, clientNode, tab string) string {
	h := sha256.New()
	h.Write([]byte(credentialTag))
	h.Write([]byte(requestID))
	h.Write([]byte{0})
	h.Write([]byte(nonce))
	h.Write([]byte{0})
	h.Write([]byte(clientNode))
	h.Write([]byte{0})
	h.Write([]byte(tab))
	return hex.EncodeToString(h.Sum(nil))
}

// confirm6 is the six character readback code shown to the owner. It is a pure
// function of the canonical entry and the request id, so the same entry always
// reads back the same code and a different entry never does.
func confirm6(entry []byte, requestID string) string {
	h := sha256.New()
	h.Write([]byte(confirmTag))
	h.Write([]byte(requestID))
	h.Write([]byte{0})
	h.Write(entry)
	sum := h.Sum(nil)
	v := uint32(sum[0])<<24 | uint32(sum[1])<<16 | uint32(sum[2])<<8 | uint32(sum[3])
	out := make([]byte, confirmLen)
	for i := 0; i < confirmLen; i++ {
		out[i] = confirmAlphabet[(v>>(25-5*i))&31]
	}
	return string(out)
}
