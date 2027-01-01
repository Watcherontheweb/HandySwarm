// G5-07: the node's tool-grant route wiring. registerToolGrant mounts the
// prepare and decide routes of the tool-grant family over the node's real fold
// state, sign-in registry and committer, reusing the shared prepared-entry
// table and the shared assertion verifier of the pending routes.
//
// No timers, sleeps or wall-clock reads live in this file outside the injected
// default clock constructor (CONTRACT R5). No error string carries a secret, a
// code or a plaintext body (CONTRACT 6).
package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/canon"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/grant"
	"skeinworks/shim/internal/node/keystore"
	"skeinworks/shim/internal/node/toolpolicy"
)

// nodeToolGrantBuilder builds the unsigned grant.issue entry of a tool-grant
// proposal. It fills the entry times from the node's own clock; the API route
// reads no clock.
type nodeToolGrantBuilder struct {
	state func() *fold.State
	clock func() int64
	// envelopes is the node log: it fills household, signer sequence and
	// parents so the entry folds (G5-30).
	envelopes toolGrantEnvelopes
	// nodeKey countersigns the client record grant.issue needs (plan 3.4,
	// default D128): the device is this node, and the fold accepts it only
	// when this node is registered as the approver's personal device.
	nodeKey      ed25519.PrivateKey
	isLocalOwner func(string) bool
}

// toolGrantEnvelopes is the part of the node log the builder needs.
type toolGrantEnvelopes interface {
	NextEnvelope(entry.Signer) (authlog.Envelope, error)
}

func (b *nodeToolGrantBuilder) BuildToolGrantEntry(req api.ToolGrantEntryRequest) (api.ToolGrantPrepared, error) {
	st := b.state()
	if st == nil {
		return api.ToolGrantPrepared{}, errors.New("skein-node: no fold state to build a tool grant against")
	}
	credID, ok := nodeToolGrantCredential(st, req.Approver)
	if !ok {
		if localOnlyActive && len(b.nodeKey) == ed25519.PrivateKeySize {
			nodeKeyHex := hex.EncodeToString(b.nodeKey.Public().(ed25519.PublicKey))
			if st.InitialOwnerCredentialAllowed(nodeKeyHex) && b.isLocalOwner != nil && b.isLocalOwner(req.Approver) {
				return api.ToolGrantPrepared{}, api.ErrToolGrantNeedsActivation
			}
		}
		return api.ToolGrantPrepared{}, api.ErrToolGrantNoCredential
	}
	if b.isLocalOwner != nil && len(b.nodeKey) == ed25519.PrivateKeySize {
		nodeHex := keystore.NodeID(b.nodeKey.Public().(ed25519.PublicKey))
		if d := st.Devices[nodeHex]; d == nil || d.Tier != "personal" || d.Principal != req.Approver {
			return api.ToolGrantPrepared{}, api.ErrToolGrantNoPersonalDevice
		}
	}
	if b.envelopes == nil {
		return api.ToolGrantPrepared{}, errors.New("skein-node: no node log to build a tool grant on")
	}
	now := b.clock()
	// A once grant lives for the plan's cap (15 minutes); a time grant for its
	// minutes, already capped by the route. A grant never outlives the cap
	// here: standing grants are G5-14's and stay off.
	minutes := int64(api.ToolGrantMaxMinutes)
	if req.Option == toolpolicy.OptionTime && req.Minutes > 0 && int64(req.Minutes) < minutes {
		minutes = int64(req.Minutes)
	}
	expires := now + minutes*60*1000
	var sc grant.Scope
	if err := json.Unmarshal(req.Scope, &sc); err != nil || sc.ToolCall == nil {
		return api.ToolGrantPrepared{}, errors.New("skein-node: the tool grant scope is not valid")
	}
	sc.ExpiresAtMs = expires
	scope, err := sc.Canonical()
	if err != nil {
		return api.ToolGrantPrepared{}, errors.New("skein-node: the tool grant scope is not valid")
	}
	body := fold.GrantIssueBody{
		ID: "grant-" + req.Proposal.ID + "-" + strconv.FormatInt(now, 10),
		// A grant acts for a person: the approver. The scope names the agent.
		ActingFor:   req.Approver,
		Scope:       scope,
		ExpiresAtMs: expires,
		ClaimedMs:   now,
	}
	bodyJSON, err := canon.Marshal(body)
	if err != nil {
		return api.ToolGrantPrepared{}, errors.New("skein-node: the tool grant body is not valid")
	}
	signer := entry.Signer{Kind: entry.SignerCredential, ID: credID}
	env, err := b.envelopes.NextEnvelope(signer)
	if err != nil {
		return api.ToolGrantPrepared{}, errors.New("skein-node: the node log gave no envelope")
	}
	parents := env.Parents
	if parents == nil {
		parents = []string{}
	}
	e := entry.Entry{V: 1, Kind: fold.KindGrantIssue, Household: env.Household, Signer: signer, SignerSeq: env.SignerSeq,
		PrevSignerHash: env.PrevSignerHash, Parents: parents, Body: bodyJSON}
	if len(b.nodeKey) != ed25519.PrivateKeySize {
		return api.ToolGrantPrepared{}, errors.New("skein-node: no node key to countersign the tool grant")
	}
	node := keystore.NodeID(b.nodeKey.Public().(ed25519.PublicKey))
	if err := fold.SignClientRecord(&e, fold.ClientRecord{ClientNode: node, Tier: "personal", Principal: req.Approver}, b.nodeKey); err != nil {
		return api.ToolGrantPrepared{}, errors.New("skein-node: the client record could not be signed")
	}
	hash, err := entry.Hash(e)
	if err != nil {
		return api.ToolGrantPrepared{}, errors.New("skein-node: the tool grant entry hash failed")
	}
	return api.ToolGrantPrepared{Entry: e, Hash: hash, Credential: credID}, nil
}

func nodeToolGrantCredential(st *fold.State, principal string) (string, bool) {
	for id, c := range st.Credentials {
		if c != nil && c.Principal == principal && c.Status == fold.CredActive {
			return id, true
		}
	}
	return "", false
}

// defaultToolGrantClock is the injected default clock constructor: the node's
// own wall clock in Unix milliseconds. It is the only place in this file that
// reads the clock, and only the production wiring reaches it.
func defaultToolGrantClock() func() int64 {
	return func() int64 { return time.Now().UnixMilli() }
}

// registerToolGrant mounts the tool-grant prepare and decide routes on the
// node's API at their own full paths. It is the one call serve.go adds beside
// registerPending.
func registerToolGrant(p *nodeProc, proposals api.ToolGrantProposals) error {
	if p == nil || p.api == nil {
		return errors.New("skein-node: no node API to mount the tool-grant routes on")
	}
	var state func() *fold.State
	if p.committer != nil {
		state = p.committer.State
	}
	svc := &nodePending{state: state, signIns: p.signIns}
	builder := &nodeToolGrantBuilder{state: state, clock: defaultToolGrantClock()}
	if p.log != nil {
		builder.envelopes = p.log
	}
	builder.nodeKey = p.nodeKey
	if p.guiDBPath != "" {
		dbp := p.guiDBPath
		builder.isLocalOwner = func(principal string) bool { return principal != "" && localGUIOwnerID(dbp) == principal }
	}
	api.RegisterToolGrant(p.api, api.ToolGrantConfig{
		Service:   svc,
		Proposals: proposals,
		Builder:   builder,
		Verifier:  newDecideVerifier(state),
		Committer: p.committer,
	})
	if err := api.Mount(p.api, api.ToolGrantPreparePath, toolGrantRoutes(p.api)); err != nil {
		return err
	}
	return api.Mount(p.api, api.ToolGrantDecidePath, toolGrantRoutes(p.api))
}

// toolGrantRoutes sends each tool-grant route to its handler.
func toolGrantRoutes(s *api.Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case api.ToolGrantPreparePath, api.ToolGrantDecidePath:
			api.ToolGrantHandler(s).ServeHTTP(w, r)
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	})
}
