package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"skeinworks/shim/internal/node/egressproxy"
)

// egressWiring holds the node's optional loopback egress proxy listener.
// It enforces loopback-only binding, real Ed25519 admin key verification,
// safe egress dialing (no private/loopback/CGNAT targets), bounded response
// reads, and the default inbound injection screener.
type egressWiring struct {
	mgr *egressproxy.Manager
	px  *egressproxy.Proxy
	ln  net.Listener
	srv *http.Server

	mu     sync.RWMutex
	admins map[string]ed25519.PublicKey
}

func (e *egressWiring) Addr() string {
	if e == nil || e.ln == nil {
		return ""
	}
	return e.ln.Addr().String()
}

func (e *egressWiring) Manager() *egressproxy.Manager {
	if e == nil {
		return nil
	}
	return e.mgr
}

// SetAdminKey registers an admin Ed25519 public key for egress grants and
// unlisted-domain approvals.
func (e *egressWiring) SetAdminKey(principalID string, pub ed25519.PublicKey) {
	if e == nil || principalID == "" || len(pub) != ed25519.PublicKeySize {
		return
	}
	e.mu.Lock()
	if e.admins == nil {
		e.admins = map[string]ed25519.PublicKey{}
	}
	e.admins[principalID] = append(ed25519.PublicKey(nil), pub...)
	e.mu.Unlock()
}

func (e *egressWiring) lookupAdmin(principalID string) (ed25519.PublicKey, bool) {
	e.mu.RLock()
	pub, ok := e.admins[principalID]
	e.mu.RUnlock()
	if !ok {
		return nil, false
	}
	return pub, true
}

func (e *egressWiring) Close() {
	if e == nil {
		return
	}
	if e.srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = e.srv.Shutdown(ctx)
		cancel()
	}
	if e.ln != nil {
		_ = e.ln.Close()
	}
}

// registerEgressProxy starts the loopback-only egress proxy when o.egressListen
// is configured. Non-loopback bind addresses are refused.
func registerEgressProxy(p *nodeProc, o serveOpts) error {
	if o.egressListen == "" {
		return nil
	}
	if err := egressproxy.CheckLoopback(o.egressListen); err != nil {
		return err
	}
	w := &egressWiring{
		mgr:    egressproxy.NewManager(),
		admins: map[string]ed25519.PublicKey{},
	}
	w.mgr.SetAdminKeys(w.lookupAdmin)
	px, err := egressproxy.NewProxy(w.mgr, egressproxy.Config{})
	if err != nil {
		return err
	}
	ln, err := px.Listen(o.egressListen)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           px,
		ReadHeaderTimeout: 10 * time.Second,
	}
	w.px = px
	w.ln = ln
	w.srv = srv
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return
		}
	}()
	p.egress = w
	return nil
}
