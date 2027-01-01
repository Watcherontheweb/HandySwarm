package nodelink

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"

	"skeinworks/shim/internal/node/peer"
)

// handshakeDomain is the domain prefix of the mutual challenge.
const handshakeDomain = "skein-nodelink-v1:"

// Header names of the node-to-node handshake.
const (
	// HeaderNode names the caller's enrolled node id.
	HeaderNode = "X-Skein-Node"
	// HeaderNonce carries a challenge nonce: the server issues it in its
	// challenge reply, the caller echoes the nonce it signed in the proof.
	HeaderNonce = "X-Skein-Nonce"
	// HeaderProof carries the caller's node signature, lower case hex.
	HeaderProof = "X-Skein-Proof"
	// HeaderServerNode names the responding node.
	HeaderServerNode = "X-Skein-Server-Node"
	// HeaderServerProof carries the responding node's signature, lower case hex.
	HeaderServerProof = "X-Skein-Server-Proof"
)

// NonceBytes is the length of a challenge nonce.
const NonceBytes = 16

// maxPendingNonces bounds the challenge table: the oldest entry is dropped
// when it is full. Nothing here expires a nonce by age, so the table cannot
// grow without bound and no clock is read.
const maxPendingNonces = 1024

// Errors reported by this package. Compare with errors.Is.
var (
	// ErrBucket reports a caller over its token bucket. The bucket is spent
	// before any expensive check (R4).
	ErrBucket = errors.New("nodelink: peer is over its bucket")
	// ErrNoPin reports a node id the authority log does not pin, or one whose
	// pin is retired, quarantined or revoked.
	ErrNoPin = errors.New("nodelink: node has no pin")
	// ErrWhoisMismatch reports a tailnet identity that is not the pinned one.
	ErrWhoisMismatch = errors.New("nodelink: tailnet identity does not match the pin")
	// ErrChallenge reports a handshake that did not follow the challenge.
	ErrChallenge = errors.New("nodelink: handshake challenge is missing")
	// ErrBadProof reports a node signature that does not verify.
	ErrBadProof = errors.New("nodelink: node signature does not verify")
	// ErrNonceUnknown reports a proof signed over a nonce this node did not
	// issue, or one that was already spent.
	ErrNonceUnknown = errors.New("nodelink: challenge nonce is unknown or spent")
	// ErrServerMismatch reports a responder whose node id is not the pinned one.
	ErrServerMismatch = errors.New("nodelink: responder is not the pinned node")
)

// Preimage returns the bytes a node signature covers: the domain, the
// household, the node id and the nonce, in that order.
func Preimage(household, node string, nonce []byte) []byte {
	return []byte(handshakeDomain + household + "\n" + node + "\n" + hex.EncodeToString(nonce))
}

// Whois resolves the remote address of a request to the caller's tailnet
// identity. The production wiring (G3-56) adapts peer.Identify over the
// embedded node's whois to this interface; tests use a fake.
type Whois interface {
	Lookup(ctx context.Context, remoteAddr string) (string, error)
}

// Listener is how a node exposes its node-to-node port. The real wiring
// (G3-56) uses the embedded node's Listen; tests use loopback fakes.
type Listener interface {
	Listen(addr string) (net.Listener, error)
}

// Serve places the handler on the listener and returns the listener.
func Serve(l Listener, addr string, h http.Handler) (net.Listener, error) {
	if l == nil {
		return nil, errors.New("nodelink: nil listener")
	}
	ln, err := l.Listen(addr)
	if err != nil {
		return nil, err
	}
	if ln == nil {
		return nil, errors.New("nodelink: listener returned no listener")
	}
	go func() { _ = http.Serve(ln, h) }()
	return ln, nil
}

// ServerConfig configures the server side of the link.
type ServerConfig struct {
	// Household is the household id covered by the challenge.
	Household string
	// Node is this node's enrolled node id and Key its node key.
	Node string
	Key  ed25519.PrivateKey
	// Pins returns the pins of the authority log. It is called per request so
	// a retirement or a re-enrolment takes effect at once.
	Pins func() map[string]Pin
	// Whois resolves the caller's tailnet identity. Required.
	Whois Whois
	// Bucket is the per-peer token bucket, spent before any expensive check.
	// When nil a default bucket is used.
	Bucket *peer.Bucket
	// Next is the handler reached by an accepted caller. Required.
	Next http.Handler
}

// Server wraps an http.Handler with the node-to-node handshake.
type Server struct {
	cfg    ServerConfig
	bucket *peer.Bucket
	mu     sync.Mutex
	pend   map[string]pendingNonce
	order  []string
}

type pendingNonce struct {
	node  string
	nonce string
}

// NewServer builds the server side. It refuses a configuration without a
// household, a node key, a pin source, a whois or a next handler.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Household == "" {
		return nil, errors.New("nodelink: server needs a household")
	}
	if len(cfg.Key) != ed25519.PrivateKeySize {
		return nil, errors.New("nodelink: server needs a node key")
	}
	if cfg.Node == "" {
		return nil, errors.New("nodelink: server needs a node id")
	}
	if cfg.Pins == nil {
		return nil, errors.New("nodelink: server needs a pin source")
	}
	if cfg.Whois == nil {
		return nil, errors.New("nodelink: server needs a whois")
	}
	if cfg.Next == nil {
		return nil, errors.New("nodelink: server needs a next handler")
	}
	b := cfg.Bucket
	if b == nil {
		b = peer.NewBucket(64, 128, nil)
	}
	return &Server{cfg: cfg, bucket: b, pend: map[string]pendingNonce{}}, nil
}

// ServeHTTP runs the handshake and then the wrapped handler.
//
// The order of the checks is the order of their cost: the per-peer token
// bucket first (R4), then the whois identity, then the pin, then the
// signature. Forwarded headers are ignored: the caller is identified by the
// connection's remote address alone.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key := peerKey(r)
	if !s.bucket.Allow(key) {
		writeError(w, http.StatusTooManyRequests, ErrBucket)
		return
	}
	identity, err := s.cfg.Whois.Lookup(r.Context(), r.RemoteAddr)
	if err != nil || identity == "" {
		writeError(w, http.StatusForbidden, ErrWhoisMismatch)
		return
	}
	claimed := r.Header.Get(HeaderNode)
	pin, ok := PinFor(s.cfg.Pins(), claimed)
	if !ok {
		writeError(w, http.StatusForbidden, ErrNoPin)
		return
	}
	if pin.TailnetID == "" || pin.TailnetID != identity {
		writeError(w, http.StatusForbidden, ErrWhoisMismatch)
		return
	}
	proof := r.Header.Get(HeaderProof)
	if proof == "" {
		nonce, err := newNonce()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		s.remember(key, claimed, nonce)
		w.Header().Set(HeaderNonce, nonce)
		writeError(w, http.StatusUnauthorized, ErrChallenge)
		return
	}
	node, nonce, ok := s.take(key)
	if !ok || node != claimed {
		writeError(w, http.StatusForbidden, ErrNonceUnknown)
		return
	}
	sig, err := hex.DecodeString(proof)
	if err != nil {
		writeError(w, http.StatusForbidden, ErrBadProof)
		return
	}
	if !ed25519.Verify(pin.Key, Preimage(s.cfg.Household, claimed, []byte(nonce)), sig) {
		writeError(w, http.StatusForbidden, ErrBadProof)
		return
	}
	w.Header().Set(HeaderServerNode, s.cfg.Node)
	w.Header().Set(HeaderServerProof, hex.EncodeToString(ed25519.Sign(s.cfg.Key, Preimage(s.cfg.Household, s.cfg.Node, []byte(nonce)))))
	s.cfg.Next.ServeHTTP(w, r)
}

// remember stores an issued nonce, dropping the oldest entry when the table
// is full.
func (s *Server) remember(key, node, nonce string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, seen := s.pend[key]; !seen {
		s.order = append(s.order, key)
	}
	s.pend[key] = pendingNonce{node: node, nonce: nonce}
	for len(s.order) > maxPendingNonces {
		oldest := s.order[0]
		s.order = s.order[1:]
		delete(s.pend, oldest)
	}
}

// take spends the nonce issued for key. A spent nonce is never reused.
func (s *Server) take(key string) (string, string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pend[key]
	if !ok {
		return "", "", false
	}
	delete(s.pend, key)
	for i, k := range s.order {
		if k == key {
			s.order = append(s.order[:i], s.order[i+1:]...)
			break
		}
	}
	return p.node, p.nonce, true
}

// peerKey is the bucket key of a request: the connection's remote address.
// Forwarded headers never take part in it.
func peerKey(r *http.Request) string {
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		host = h
	}
	return host
}

func writeError(w http.ResponseWriter, code int, err error) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, err.Error()+"\n")
}

func newNonce() (string, error) {
	var nb [NonceBytes]byte
	if _, err := rand.Read(nb[:]); err != nil {
		return "", fmt.Errorf("nodelink: challenge nonce: %w", err)
	}
	return hex.EncodeToString(nb[:]), nil
}

// ClientConfig configures the client side of the link.
type ClientConfig struct {
	// Household is the household id covered by the challenge.
	Household string
	// Node is this node's enrolled node id and Key its node key.
	Node string
	Key  ed25519.PrivateKey
	// Server is the node id this client pins on the other end.
	Server string
	// Pins returns the pins of the authority log.
	Pins func() map[string]Pin
	// Transport is the base transport. When nil, http.DefaultTransport is
	// used; tests inject a loopback one.
	Transport http.RoundTripper
	// Bucket is the per-peer token bucket, spent before the handshake.
	// When nil a default bucket is used.
	Bucket *peer.Bucket
}

// RoundTripper performs the mutual challenge and pins the server it talks to.
type RoundTripper struct {
	cfg    ClientConfig
	base   http.RoundTripper
	bucket *peer.Bucket
}

// NewRoundTripper builds the client side. It refuses a configuration without
// a household, a node key, a server node id or a pin source.
func NewRoundTripper(cfg ClientConfig) (*RoundTripper, error) {
	if cfg.Household == "" {
		return nil, errors.New("nodelink: client needs a household")
	}
	if len(cfg.Key) != ed25519.PrivateKeySize {
		return nil, errors.New("nodelink: client needs a node key")
	}
	if cfg.Node == "" {
		return nil, errors.New("nodelink: client needs a node id")
	}
	if cfg.Server == "" {
		return nil, errors.New("nodelink: client needs a server node id")
	}
	if cfg.Pins == nil {
		return nil, errors.New("nodelink: client needs a pin source")
	}
	base := cfg.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	b := cfg.Bucket
	if b == nil {
		b = peer.NewBucket(64, 128, nil)
	}
	return &RoundTripper{cfg: cfg, base: base, bucket: b}, nil
}

// RoundTrip runs the challenge and checks the responder against the pin.
func (t *RoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	if !t.bucket.Allow(t.cfg.Server) {
		return nil, ErrBucket
	}
	pin, ok := PinFor(t.cfg.Pins(), t.cfg.Server)
	if !ok {
		return nil, ErrNoPin
	}
	first := r.Clone(r.Context())
	first.Header = cloneHeader(r.Header)
	first.Header.Set(HeaderNode, t.cfg.Node)
	resp, err := t.base.RoundTrip(first)
	if err != nil {
		return nil, err
	}
	nonce := resp.Header.Get(HeaderNonce)
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if nonce == "" {
		return nil, fmt.Errorf("%w: the responder issued no challenge", ErrChallenge)
	}
	second := r.Clone(r.Context())
	second.Header = cloneHeader(r.Header)
	second.Header.Set(HeaderNode, t.cfg.Node)
	second.Header.Set(HeaderNonce, nonce)
	second.Header.Set(HeaderProof, hex.EncodeToString(ed25519.Sign(t.cfg.Key, Preimage(t.cfg.Household, t.cfg.Node, []byte(nonce)))))
	resp, err = t.base.RoundTrip(second)
	if err != nil {
		return nil, err
	}
	if resp.Header.Get(HeaderServerNode) != t.cfg.Server {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return nil, ErrServerMismatch
	}
	sig, err := hex.DecodeString(resp.Header.Get(HeaderServerProof))
	if err != nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return nil, ErrBadProof
	}
	if !ed25519.Verify(pin.Key, Preimage(t.cfg.Household, t.cfg.Server, []byte(nonce)), sig) {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return nil, ErrBadProof
	}
	return resp, nil
}

func cloneHeader(h http.Header) http.Header {
	out := make(http.Header, len(h)+4)
	for k, v := range h {
		out[k] = append([]string(nil), v...)
	}
	return out
}

var _ = strings.TrimSpace
