// G5-14: the node's standing approvals wiring. registerStanding mounts the
// list, revoke-prepare and revoke-decide routes over the node's real fold state
// and committer, reusing the shared prepared-entry table and the shared
// assertion verifier of the pending routes.
//
// No timers, sleeps or wall-clock reads live in this file outside the injected
// default clock constructor (CONTRACT R5). No error string carries a secret, a
// code or a plaintext body (CONTRACT 6).
package main

import (
	"encoding/json"
	"errors"
	"net/http"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
)

// nodeStandingLister reads the live tool grants the caller may see from the
// node's fold state. It reads no clock: expiry filtering is left to the caller's
// confirmed time, and the route passes zero so only revoked grants are dropped.
type nodeStandingLister struct {
	state func() *fold.State
}

func (l *nodeStandingLister) StandingGrants(principal string) ([]api.StandingGrantItem, error) {
	st := l.state()
	if st == nil {
		return nil, errors.New("skein-node: no fold state to list standing grants against")
	}
	items := api.StandingGrants(st, principal, 0)
	used := nodeGrantUse.snapshot()
	for i := range items {
		if n := used[items[i].ID]; n > 0 {
			items[i].CallsLeft -= n
			if items[i].CallsLeft < 0 {
				items[i].CallsLeft = 0
			}
		}
	}
	return items, nil
}

// nodeStandingRevokeBuilder builds the unsigned grant.revoke entry of a grant.
// It fills the entry times from the node's own clock; the API route reads no
// clock.
type nodeStandingRevokeBuilder struct {
	state func() *fold.State
	clock func() int64
}

func (b *nodeStandingRevokeBuilder) BuildStandingRevokeEntry(principal, grantID string) (api.StandingRevokePrepared, error) {
	st := b.state()
	if st == nil {
		return api.StandingRevokePrepared{}, errors.New("skein-node: no fold state to build a revoke against")
	}
	credID, ok := nodeToolGrantCredential(st, principal)
	if !ok {
		return api.StandingRevokePrepared{}, errors.New("skein-node: the revoker holds no active credential")
	}
	body := fold.GrantRevokeBody{ID: grantID}
	bodyJSON, err := json.Marshal(body)
	if err != nil {
		return api.StandingRevokePrepared{}, errors.New("skein-node: the revoke body is not valid")
	}
	e := entry.Entry{
		Kind:   fold.KindGrantRevoke,
		Signer: entry.Signer{Kind: entry.SignerCredential, ID: credID},
		Body:   bodyJSON,
	}
	hash, err := entry.Hash(e)
	if err != nil {
		return api.StandingRevokePrepared{}, errors.New("skein-node: the revoke entry hash failed")
	}
	return api.StandingRevokePrepared{Entry: e, Hash: hash, Credential: credID}, nil
}

// registerStanding mounts the standing routes on the node's API at their own
// full paths. It is the one call serve.go adds beside registerToolGrant.
func registerStanding(p *nodeProc) error {
	if p == nil || p.api == nil {
		return errors.New("skein-node: no node API to mount the standing routes on")
	}
	var state func() *fold.State
	if p.committer != nil {
		state = p.committer.State
	}
	svc := &nodePending{state: state, signIns: p.signIns}
	lister := &nodeStandingLister{state: state}
	builder := &nodeStandingRevokeBuilder{state: state, clock: defaultToolGrantClock()}
	api.RegisterStanding(p.api, api.StandingConfig{
		Service:   svc,
		Lister:    lister,
		Builder:   builder,
		Verifier:  newDecideVerifier(state),
		Committer: p.committer,
	})
	routes := standingRoutesWithLister(p.api, lister)
	if err := api.Mount(p.api, api.StandingListPath, routes); err != nil {
		return err
	}
	if err := api.Mount(p.api, api.StandingRevokePath, routes); err != nil {
		return err
	}
	if err := api.Mount(p.api, api.StandingDecidePath, routes); err != nil {
		return err
	}
	wireChatPermissions(p)
	return mountStandingManage(p)
}

// standingRoutes sends each standing route to its handler. Read-only list
// requests from the authenticated in-process GUI bridge are served for the
// verified human principal; revoke/decide remain strictly passkey-signed.
func standingRoutes(s *api.Server) http.Handler {
	return standingRoutesWithLister(s, nil)
}

func standingRoutesWithLister(s *api.Server, lister api.StandingLister) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == api.StandingListPath && r.Method == http.MethodPost {
			if principal, ok := guiBridgePrincipal(r); ok && lister != nil {
				items, err := lister.StandingGrants(principal)
				if err != nil {
					writeGUIBridgeErr(w, http.StatusServiceUnavailable, "unavailable")
					return
				}
				if items == nil {
					items = []api.StandingGrantItem{}
				}
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(http.StatusOK)
				_ = json.NewEncoder(w).Encode(api.StandingListAnswer{Grants: items})
				return
			}
		}
		switch r.URL.Path {
		case api.StandingListPath, api.StandingRevokePath, api.StandingDecidePath:
			api.StandingHandler(s).ServeHTTP(w, r)
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	})
}
