//go:build devnode

package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"

	"skeinworks/shim/internal/node/embedded"
)

// devnodeIdentityFile marks a loopback fake node as joined (tests write it).
const devnodeIdentityFile = "devnode-identity"

// devnodeClient is the tailnet node every loopback caller is, in the devnode build.
var devnodeClient = "devnode-client"

// loopDriver is the devnode build's loopback stand-in for the tailnet node: plain TCP on 127.0.0.1, every loopback
// caller is devnodeClient. Never in a release build.
type loopDriver struct{ dir string }

var localOnlyActive bool

func newServeDriver(tailnetDir string) (embedded.Driver, error) {
	localOnlyActive = true
	return &loopDriver{dir: tailnetDir}, nil
}

// Start resumes the loopback node; on a first join (an auth key was given) it writes the development identity.
func (d *loopDriver) Start(_ context.Context, cfg embedded.DriverConfig) error {
	if _, ok := d.Identity(); ok {
		return nil
	}
	if cfg.AuthKey == "" {
		return errors.New("devnode: no identity")
	}
	if err := os.MkdirAll(d.dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(d.dir, devnodeIdentityFile), []byte("devnode-node"), 0o600)
}

func (d *loopDriver) Identity() (string, bool) {
	b, err := os.ReadFile(filepath.Join(d.dir, devnodeIdentityFile))
	if err != nil || strings.TrimSpace(string(b)) == "" {
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

func (d *loopDriver) WhoIs(_ context.Context, remoteAddr string) (string, []string, error) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil || (host != "127.0.0.1" && host != "::1") {
		return "", nil, errors.New("devnode: not a loopback caller")
	}
	return devnodeClient, nil, nil
}

// ListenTLS listens on loopback only, on addr's port (":0" picks one), in plain HTTP.
func (d *loopDriver) ListenTLS(network, addr string) (net.Listener, error) {
	_, port, err := net.SplitHostPort(addr)
	if err != nil || port == "443" {
		port = "0"
	}
	return net.Listen(network, net.JoinHostPort("127.0.0.1", port))
}

func (d *loopDriver) Close() error { return nil }
