//go:build tsnet

// This file binds Driver to tailscale.com/tsnet. It is NOT part of the default build, the module is not in
// vendor, and it has never been compiled: it was written against the library's documented API without a
// compiler or network. Whoever first builds it with -tags tsnet (after adding the module) must expect to fix
// small compile errors and must run the real-tailnet checks by hand.
package embedded

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"tailscale.com/tsnet"
)

// RealDriverBuilt says whether this binary contains the tailnet library binding.
const RealDriverBuilt = true

const identityFile = "skein-node-id"

type tsnetDriver struct {
	mu  sync.Mutex
	dir string
	srv *tsnet.Server
}

// NewRealDriver returns the tsnet-backed driver for the tailnet state directory, so Identity works before Start.
func NewRealDriver(stateDir string) (Driver, error) { return &tsnetDriver{dir: stateDir}, nil }

func (d *tsnetDriver) Start(ctx context.Context, cfg DriverConfig) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.srv != nil {
		return errors.New("embedded: already started")
	}
	s := &tsnet.Server{Dir: cfg.StateDir, Hostname: cfg.Hostname, AuthKey: cfg.AuthKey, Ephemeral: false}
	st, err := s.Up(ctx)
	s.AuthKey = ""
	if err != nil {
		s.Close()
		return err
	}
	lc, err := s.LocalClient()
	if err != nil {
		s.Close()
		return err
	}
	// Wait until the node's certificate can be served: fetching it provisions it.
	if len(st.CertDomains) == 0 {
		s.Close()
		return errors.New("embedded: the tailnet has no HTTPS certificate domain (is HTTPS enabled?)")
	}
	if _, _, err := lc.CertPair(ctx, st.CertDomains[0]); err != nil {
		s.Close()
		return err
	}
	id := string(st.Self.ID)
	if id == "" {
		s.Close()
		return errors.New("embedded: the node reports no identity")
	}
	if err := os.WriteFile(filepath.Join(cfg.StateDir, identityFile), []byte(id), 0o600); err != nil {
		s.Close()
		return err
	}
	d.dir = cfg.StateDir
	d.srv = s
	return nil
}

// Identity reads the identity the driver wrote after the node first came up.
func (d *tsnetDriver) Identity() (string, bool) {
	d.mu.Lock()
	dir := d.dir
	d.mu.Unlock()
	if dir == "" {
		return "", false
	}
	b, err := os.ReadFile(filepath.Join(dir, identityFile))
	id := strings.TrimSpace(string(b))
	return id, err == nil && id != ""
}

func (d *tsnetDriver) WhoIs(ctx context.Context, remoteAddr string) (string, []string, error) {
	d.mu.Lock()
	s := d.srv
	d.mu.Unlock()
	if s == nil {
		return "", nil, errors.New("embedded: not started")
	}
	lc, err := s.LocalClient()
	if err != nil {
		return "", nil, err
	}
	who, err := lc.WhoIs(ctx, remoteAddr)
	if err != nil {
		return "", nil, err
	}
	if who == nil || who.Node == nil {
		return "", nil, errors.New("embedded: no node for that address")
	}
	return string(who.Node.StableID), append([]string(nil), who.Node.Tags...), nil
}

func (d *tsnetDriver) ListenTLS(network, addr string) (net.Listener, error) {
	d.mu.Lock()
	s := d.srv
	d.mu.Unlock()
	if s == nil {
		return nil, errors.New("embedded: not started")
	}
	return s.ListenTLS(network, addr)
}

func (d *tsnetDriver) Close() error {
	d.mu.Lock()
	s := d.srv
	d.srv = nil
	d.mu.Unlock()
	if s == nil {
		return nil
	}
	return s.Close()
}
