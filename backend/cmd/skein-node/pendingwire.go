// G4-20: the node's pending service and approval route wiring. registerPending mounts
// the pending list over the node's real fold state and sign-in registry, the prepare
// route over the committer-backed preparer, and the decide route with a passkey-assertion
// adapter and the same preparer.
//
// No timers, sleeps or wall-clock reads live in this file (CONTRACT R5). No error
// string carries a secret, a code or a plaintext body (CONTRACT 6).
package main

import (
	"errors"
	"net/http"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/wauthn"
)

// nodePending is the node's PendingService over its real state: the committer's live
// fold state, the sign-in registry for principal, tier and proof of possession.
type nodePending struct {
	state   func() *fold.State
	signIns *session.SignIns
}

func (n *nodePending) PendingState() *fold.State {
	if n.state == nil {
		return nil
	}
	return n.state()
}

// PendingNotices returns the notices routed to principal. The node routes no pending
// notices yet: the projection writes notice rows on commit and the GUI reads them over
// the notice endpoints. Until the pending family reads those rows, this answers an
// empty list (G4-19).
func (n *nodePending) PendingNotices(_ string) []api.PendingNotice {
	return []api.PendingNotice{}
}

func (n *nodePending) PendingPrincipal(sessionID string) (string, bool) {
	if n.signIns == nil {
		return "", false
	}
	return n.signIns.SessionPrincipal(sessionID)
}

func (n *nodePending) SessionTier(sessionID string) (string, bool) {
	if n.signIns == nil {
		return "", false
	}
	return n.signIns.SessionTier(sessionID)
}

func (n *nodePending) VerifyPoP(sessionID, nonce, method, target string, sig []byte) error {
	if n.signIns == nil {
		return session.ErrSessionUnknown
	}
	return n.signIns.VerifyPoP(sessionID, nonce, method, target, sig)
}

// decideVerifier adapts the node's passkey verifier to the decide route's
// DecideAssertionVerifier: it checks the credential's owner, its status and the
// user-verification flag. The committer verifies the signature over the entry hash.
type decideVerifier struct {
	state func() *fold.State
}

func (v *decideVerifier) VerifyDecision(principal, credentialID string, challenge []byte, in api.DecideAssertionInput) error {
	st := v.state()
	if st == nil {
		return errors.New("skein-node: no fold state to verify a decision against")
	}
	c := st.Credentials[credentialID]
	if c == nil || c.Principal != principal {
		return errors.New("skein-node: the credential does not belong to this principal")
	}
	if c.Status != fold.CredActive {
		return errors.New("skein-node: the credential is not active")
	}
	ad, err := wauthn.ParseAuthData(in.AuthenticatorData)
	if err != nil {
		return errors.New("skein-node: the authenticator data is not valid")
	}
	if !wauthn.UserVerified(ad) {
		return errors.New("skein-node: the user-verification flag is not set")
	}
	// The signature itself is checked once, by the committer's verifier, over
	// the entry-sign challenge of the prepared entry's hash when the entry is
	// committed; nothing is written if it fails.
	return nil
}

// newDecideVerifier builds the decide route's assertion verifier. It is a variable so a
// test can stand a fake in front of the production adapter.
var newDecideVerifier = func(state func() *fold.State) api.DecideAssertionVerifier {
	return &decideVerifier{state: state}
}

// registerPending mounts the pending list, the prepare route and the decide route on the
// node's API. It is the one call serve.go adds next to registerTurn.
func registerPending(p *nodeProc) error {
	if p == nil || p.api == nil {
		return errors.New("skein-node: no node API to mount the pending routes on")
	}
	var state func() *fold.State
	if p.committer != nil {
		state = p.committer.State
	}
	svc := &nodePending{state: state, signIns: p.signIns}
	api.RegisterPending(p.api, svc)
	// G4-20: the production preparer is the committer-backed one. It builds the
	// unsigned approval entry, hands its entry hash to the prepare route as the
	// challenge, attaches the human's passkey assertion and commits the entry.
	preparer := api.NewLogDecider(state, p.committer, p.log)
	api.RegisterPrepare(p.api, api.PrepareConfig{
		Service:   svc,
		Builder:   preparer,
		Committer: p.committer,
	})
	api.RegisterDecide(p.api, api.DecideConfig{
		Service:  svc,
		Verifier: newDecideVerifier(state),
		Preparer: preparer,
	})
	// The registrations above only store the handlers; the socket server dispatches a family only once it is
	// mounted. Without this the three routes answered 404 in the running node (found by the G4-24 exit test).
	return api.Mount(p.api, "/v1/pending", pendingRoutes(p.api))
}

// pendingRoutes sends each /v1/pending route to its handler: the list, the prepare route and the decide route.
func pendingRoutes(s *api.Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/pending/list":
			api.PendingHandler(s).ServeHTTP(w, r)
		case "/v1/pending/prepare":
			api.PrepareHandler(s).ServeHTTP(w, r)
		case "/v1/pending/decide":
			api.DecideHandler(s).ServeHTTP(w, r)
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	})
}
