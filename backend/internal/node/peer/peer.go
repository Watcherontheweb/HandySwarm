package peer

import (
	"context"
	"errors"
	"net/http"
)

// ErrUnknownPeer is returned when the signing listener cannot identify the caller.
var ErrUnknownPeer = errors.New("unknown peer")

// Peer is the identified caller of the signing listener.
type Peer struct {
	// NodeID names the caller. On the signing listener it is the fold's device id once whois has resolved the
	// tailnet id through the device's binding (G2-54); on an enrolment route it is the raw tailnet id.
	NodeID string
	// Tailnet is the tailnet stable node id the connection came from, when the resolver knows it.
	Tailnet string
	Tags    []string
}

// Whois resolves a remote address to a peer. Implementations must use only the
// address supplied by the HTTP server; forwarded headers are never passed here.
type Whois interface {
	Lookup(ctx context.Context, remoteAddr string) (Peer, error)
}

// Identify resolves the caller from r.RemoteAddr only. X-Forwarded-For,
// Forwarded, X-Real-IP and every other header are ignored.
func Identify(ctx context.Context, r *http.Request, w Whois) (Peer, error) {
	if r == nil || w == nil {
		return Peer{}, ErrUnknownPeer
	}
	remoteAddr := r.RemoteAddr
	if remoteAddr == "" {
		return Peer{}, ErrUnknownPeer
	}
	p, err := w.Lookup(ctx, remoteAddr)
	if err != nil {
		return Peer{}, ErrUnknownPeer
	}
	if p.NodeID == "" {
		return Peer{}, ErrUnknownPeer
	}
	return p, nil
}

type contextKey struct{}

type unboundKey struct{}

// AllowUnbound marks a request context as one a caller with no device binding may use: the routes that serve a
// device which is not enrolled yet. A resolver that refuses unbound callers lets them through, as their raw
// tailnet id, when it sees this mark.
func AllowUnbound(ctx context.Context) context.Context {
	return context.WithValue(ctx, unboundKey{}, true)
}

// UnboundAllowed reports whether ctx carries the AllowUnbound mark.
func UnboundAllowed(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	ok, _ := ctx.Value(unboundKey{}).(bool)
	return ok
}

// PeerFrom returns the peer placed in the request context by Require.
func PeerFrom(ctx context.Context) Peer {
	if ctx == nil {
		return Peer{}
	}
	p, _ := ctx.Value(contextKey{}).(Peer)
	return p
}

// Require identifies the caller, applies flood control, and then runs next.
// A failed identity gives 403. An empty bucket gives 429 with Retry-After: 1.
func Require(w Whois, b *Bucket, next http.Handler) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		p, err := Identify(r.Context(), r, w)
		if err != nil {
			http.Error(rw, "forbidden", http.StatusForbidden)
			return
		}
		if b != nil && !b.Allow(p.NodeID) {
			rw.Header().Set("Retry-After", "1")
			http.Error(rw, "rate limited", http.StatusTooManyRequests)
			return
		}
		ctx := context.WithValue(r.Context(), contextKey{}, p)
		next.ServeHTTP(rw, r.WithContext(ctx))
	})
}
