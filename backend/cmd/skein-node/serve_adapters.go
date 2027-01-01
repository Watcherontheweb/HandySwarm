package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/peer"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/signing"
)

// foldClients is session.ClientRegistry and session.TierRegistry over the live fold: a client node is registered
// when the fold holds a live device for it with an owning principal (G2-22); its tier is the device tier.
type foldClients struct{ state func() *fold.State }

func (f foldClients) device(clientNode string) *fold.Device {
	st := f.state()
	if st == nil || clientNode == "" {
		return nil
	}
	d := st.Devices[clientNode]
	if d == nil || d.Principal == "" || (d.Status != "" && d.Status != "active") {
		return nil
	}
	return d
}

func (f foldClients) Client(clientID string) (session.ClientRecord, bool) {
	d := f.device(clientID)
	if d == nil {
		return session.ClientRecord{}, false
	}
	return session.ClientRecord{ClientID: clientID, Principal: d.Principal, Registered: true, MinorUsed: d.Tag == fold.TagMinorUsed}, true
}

func (f foldClients) DeviceTier(clientNode string) (string, bool) {
	d := f.device(clientNode)
	if d == nil || d.Tier == "" {
		return "", false
	}
	return d.Tier, true
}

// foldWhois is peer.Whois over the live fold (G2-54). The inner whois answers with a tailnet stable node id; the
// device record binds that id at enrolment, and this resolves it to the device's fold id, which is what every
// session and registry lookup downstream keys on. An id no active device is bound to is refused. A request on an
// enrolment route (peer.AllowUnbound) is the one exception: its caller may be a device that is not enrolled yet,
// so it is identified as the raw tailnet id, whether or not a binding exists, and keeps that identity for the
// whole ceremony.
type foldWhois struct {
	inner peer.Whois
	state func() *fold.State
}

var _ peer.Whois = foldWhois{}

func (w foldWhois) Lookup(ctx context.Context, remoteAddr string) (peer.Peer, error) {
	if w.inner == nil {
		return peer.Peer{}, peer.ErrUnknownPeer
	}
	p, err := w.inner.Lookup(ctx, remoteAddr)
	if err != nil || p.NodeID == "" {
		return peer.Peer{}, peer.ErrUnknownPeer
	}
	tailnet := p.NodeID
	if peer.UnboundAllowed(ctx) {
		return peer.Peer{NodeID: tailnet, Tailnet: tailnet, Tags: p.Tags}, nil
	}
	var st *fold.State
	if w.state != nil {
		st = w.state()
	}
	if localOnlyActive && tailnet == "local-client" {
		return peer.Peer{NodeID: "local-client", Tailnet: tailnet, Tags: p.Tags}, nil
	}
	d, ok := st.DeviceByTailnet(tailnet)
	if !ok {
		return peer.Peer{}, peer.ErrUnknownPeer
	}
	return peer.Peer{NodeID: d.ID, Tailnet: tailnet, Tags: p.Tags}, nil
}

// enrolmentRoutes marks the requests of the routes that serve devices not enrolled yet (sheet recovery and the
// public static assets its page loads) so foldWhois lets an unbound caller reach them. The mark is set from the
// request path alone, the same path the signing router matches on, and only for these two prefixes.
func enrolmentRoutes(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if p := r.URL.Path; strings.HasPrefix(p, "/recover/") || strings.HasPrefix(p, "/static/") {
			r = r.WithContext(peer.AllowUnbound(r.Context()))
		}
		next.ServeHTTP(rw, r)
	})
}

// foldRevocations is session.FoldRevocations over the live fold.
type foldRevocations struct{ state func() *fold.State }

func (f foldRevocations) SessionRevoked(principal, sessionID string, certPos uint64) bool {
	st := f.state()
	// No fold to ask means no proof the session is live: fail closed.
	return st == nil || fold.SessionRevoked(st, principal, sessionID, certPos)
}

// pageSignIns is G2-46's signing.SignInService over session.SignIns.
type pageSignIns struct{ s *session.SignIns }

var errPageSignIn = errors.New("skein-node: sign-in refused")

func (p pageSignIns) ExchangeSignIn(nonce, clientNode, tab string) (string, error) {
	return p.s.ExchangeSignIn(nonce, clientNode, tab)
}

func (p pageSignIns) ViewSignIn(pageCredential, clientNode, tab string) (signing.SignInView, error) {
	v, err := p.s.ViewPageSignIn(pageCredential, clientNode, tab)
	if err != nil {
		return signing.SignInView{}, errPageSignIn
	}
	return signing.SignInView{RequestID: v.RequestID, Cert: v.CertBytes, Challenge: v.Challenge, GUIOrigin: v.GUIOrigin, Tier: v.Tier,
		Summary: []signing.SignInField{{Label: "Signed in as", Value: v.Cert.Principal}, {Label: "This device", Value: v.Cert.ClientNode},
			{Label: "Device tier", Value: v.Cert.DeviceTier}}}, nil
}

func (p pageSignIns) FinishSignIn(pageCredential, clientNode, tab string, cert, assertion []byte) error {
	return p.s.FinishSignIn(pageCredential, clientNode, tab, cert, assertion)
}

func (p pageSignIns) CancelSignIn(pageCredential, clientNode, tab string) error {
	return p.s.CancelPageSignIn(pageCredential, clientNode, tab)
}

// revokingCommitter is the process's one commit path: it commits through the log committer and then hands a
// committed session.revoke or session.revoke_all to the revocation bridge, so the live sessions it names end at once.
// A bridge error does not undo the commit (the entry is in the log); it is returned so the caller sees it.
type revokingCommitter struct {
	inner interface {
		Commit(e entry.Entry) (string, uint64, error)
		State() *fold.State
	}
	bridge *session.Bridge
	// noter is told the position the next certificate lands at after every commit (G2-47R).
	noter interface{ NoteFoldPos(pos uint64) }
	// mu spans the commit and the bridge, so revocations reach the registry in the order they were committed.
	mu sync.Mutex
}

func (c *revokingCommitter) State() *fold.State { return c.inner.State() }

func (c *revokingCommitter) Commit(e entry.Entry) (string, uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	hash, pos, err := c.inner.Commit(e)
	if err != nil {
		return hash, pos, err
	}
	if c.noter != nil {
		c.noter.NoteFoldPos(pos + 1)
	}
	if c.bridge == nil {
		return hash, pos, err
	}
	ev := session.RevokeEvent{Pos: pos, Kind: e.Kind}
	switch e.Kind {
	case fold.KindSessionRevoke:
		var b fold.SessionRevokeBody
		if json.Unmarshal(e.Body, &b) != nil {
			return hash, pos, nil
		}
		ev.SessionID = b.SessionID
	case fold.KindSessionRevokeAll:
		var b fold.SessionRevokeAllBody
		if json.Unmarshal(e.Body, &b) != nil {
			return hash, pos, nil
		}
		ev.Principal = b.Principal
	default:
		return hash, pos, nil
	}
	if berr := c.bridge.Apply([]session.RevokeEvent{ev}); berr != nil {
		return hash, pos, fmt.Errorf("committed, but the live sessions were not ended: %w", berr)
	}
	return hash, pos, nil
}
