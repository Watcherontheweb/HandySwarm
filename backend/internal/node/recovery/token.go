package recovery

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"net/url"
	"strings"
	"sync"

	"skeinworks/shim/internal/node/expiry"
	"skeinworks/shim/internal/node/genesis"
)

// TokenBytes is the size of a ceremony token: 256 bits.
const TokenBytes = 32

// tokenFragmentKey names the token in the address fragment. The fragment is
// never sent to a server, so the token stays out of request lines and logs.
const tokenFragmentKey = "t"

// Errors of the ceremony token store. None of them repeats a token.
var (
	// ErrTokenUnknown: the store never issued this token.
	ErrTokenUnknown = errors.New("recovery: unknown ceremony token")
	// ErrTokenUsed: the token was already presented once. It is dead for good.
	ErrTokenUsed = errors.New("recovery: ceremony token already used")
	// ErrTokenExpired: the token reached its limit. It is dead for good.
	ErrTokenExpired = errors.New("recovery: ceremony token expired")
	// ErrTokenRequest: the token was presented for another recovery request.
	// The presentation kills it.
	ErrTokenRequest = errors.New("recovery: ceremony token belongs to another request")
	// ErrTokenIssue: no token could be issued (empty or repeated request id, or
	// the random source failed).
	ErrTokenIssue = errors.New("recovery: cannot issue a ceremony token")
	// ErrCeremonyURL: the ceremony address is not an https address carrying
	// the token in its fragment.
	ErrCeremonyURL = errors.New("recovery: unusable ceremony address")
)

type tokenRecord struct {
	requestID string
	limit     expiry.Limit
	issuedMs  int64
	dead      error // nil while the token may still be presented
}

// TokenStore holds the single-use ceremony tokens of the node. A token is bound
// to one recovery request id, may be presented once, and dies at its limit.
// Time only removes power here: a dead token never comes back, and the store
// never forgets the latest clock reading it saw, so a clock that steps back
// cannot revive a token that a later reading already ended.
//
// Only the SHA-256 of each token is kept, so a dump of the store cannot be
// replayed. The store is safe for concurrent use.
type TokenStore struct {
	mu       sync.Mutex
	clock    Clock
	rnd      io.Reader
	ttlMs    int64
	latestMs int64
	byHash   map[[sha256.Size]byte]*tokenRecord
	requests map[string]bool
}

// NewTokenStore returns a store whose tokens live for p.SigningRequestTTLMs
// milliseconds (0 means no time limit; single use still applies).
func NewTokenStore(p genesis.Policy, clock Clock, rnd io.Reader) (*TokenStore, error) {
	if clock == nil || rnd == nil {
		return nil, ErrMissingDep
	}
	ttl := p.SigningRequestTTLMs
	if ttl < 0 {
		ttl = 0
	}
	return &TokenStore{
		clock:    clock,
		rnd:      rnd,
		ttlMs:    ttl,
		byHash:   map[[sha256.Size]byte]*tokenRecord{},
		requests: map[string]bool{},
	}, nil
}

// now is the latest clock reading the store has seen; it never goes back.
func (s *TokenStore) now() int64 {
	if t := s.clock(); t > s.latestMs {
		s.latestMs = t
	}
	return s.latestMs
}

// Issue returns a fresh 256-bit token, as 64 lower case hex characters, bound
// to requestID. A request gets one token only.
func (s *TokenStore) Issue(requestID string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if requestID == "" || s.requests[requestID] {
		return "", ErrTokenIssue
	}
	raw := make([]byte, TokenBytes)
	if _, err := io.ReadFull(s.rnd, raw); err != nil {
		return "", ErrTokenIssue
	}
	tok := hex.EncodeToString(raw)
	clear(raw)
	h := sha256.Sum256([]byte(tok))
	if _, dup := s.byHash[h]; dup {
		return "", ErrTokenIssue
	}
	now := s.now()
	rec := &tokenRecord{requestID: requestID, issuedMs: now}
	if s.ttlMs > 0 {
		rec.limit = expiry.Limit{NotAfterMs: now + s.ttlMs}
	}
	s.byHash[h] = rec
	s.requests[requestID] = true
	return tok, nil
}

// Redeem presents token for requestID. It succeeds at most once per token. A
// presentation for another request, after the limit, or after a first
// presentation fails, and every presentation of a live token, good or bad,
// kills it.
func (s *TokenStore) Redeem(token, requestID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.byHash[sha256.Sum256([]byte(token))]
	if rec == nil {
		return ErrTokenUnknown
	}
	if rec.dead != nil {
		return rec.dead
	}
	if expiry.Expired(rec.limit, s.now(), rec.issuedMs) {
		rec.dead = ErrTokenExpired
		return ErrTokenExpired
	}
	if subtle.ConstantTimeCompare([]byte(rec.requestID), []byte(requestID)) != 1 {
		rec.dead = ErrTokenUsed
		return ErrTokenRequest
	}
	rec.dead = ErrTokenUsed
	return nil
}

// CeremonyURL puts token into the fragment of base. base must be an absolute
// https address without a fragment.
func CeremonyURL(base, token string) (string, error) {
	u, err := url.Parse(base)
	if err != nil || !secureScheme(u) || u.Host == "" || u.Fragment != "" || strings.Contains(base, "#") {
		return "", ErrCeremonyURL
	}
	if !validToken(token) {
		return "", ErrCeremonyURL
	}
	return base + "#" + tokenFragmentKey + "=" + token, nil
}

// TokenFromURL returns the token an address carries in its fragment. It refuses
// an address that is not https or that carries the token anywhere else, where a
// server or a proxy would see it.
func TokenFromURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || !secureScheme(u) || u.Host == "" {
		return "", ErrCeremonyURL
	}
	v, err := url.ParseQuery(u.Fragment)
	if err != nil {
		return "", ErrCeremonyURL
	}
	tok := v.Get(tokenFragmentKey)
	if !validToken(tok) || strings.Contains(u.Path, tok) || strings.Contains(u.RawQuery, tok) || u.User != nil {
		return "", ErrCeremonyURL
	}
	return tok, nil
}

func validToken(t string) bool {
	if len(t) != 2*TokenBytes {
		return false
	}
	for _, c := range t {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// secureScheme accepts https, and plain http only for the loopback name "localhost" or a name under ".localhost" (a
// development node on one machine; browsers resolve those to this machine and treat them as secure contexts). Any
// other http address is refused.
func secureScheme(u *url.URL) bool {
	h := strings.ToLower(u.Hostname())
	return u.Scheme == "https" || (u.Scheme == "http" && (h == "localhost" || strings.HasSuffix(h, ".localhost")))
}
