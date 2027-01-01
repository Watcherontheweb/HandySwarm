//go:build !devnode

package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"

	"skeinworks/shim/internal/node/embedded"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/signing"
)

// localIdentityFile marks a node that runs in local-only mode.
const localIdentityFile = "local-identity"

// devnodeIdentityName is the marker written by local-mode (devnode) builds.
const devnodeIdentityName = "devnode-identity"

// realIdentityName is written by the embedded tailnet node after it joins.
const realIdentityName = "skein-node-id"

func hasIdentityFile(dir, name string) bool {
	b, err := os.ReadFile(filepath.Join(dir, name))
	return err == nil && strings.TrimSpace(string(b)) != ""
}

// newServeDriver uses the real tailnet node only when this state folder has
// already joined a tailnet. Otherwise a tsnet build runs in local-only mode
// on loopback, so a fresh machine and an existing local-mode folder both start.
func newServeDriver(tailnetDir string) (embedded.Driver, error) {
	if !embedded.RealDriverBuilt {
		return embedded.NewRealDriver(tailnetDir)
	}
	if hasIdentityFile(tailnetDir, realIdentityName) {
		return embedded.NewRealDriver(tailnetDir)
	}
	localOnlyActive = true
	session.DevLocalhostOrigins = true
	signing.DevLocalhostOrigins = true
	return &localDriver{dir: tailnetDir}, nil
}

var localOnlyActive bool

type localDriver struct{ dir string }

func (d *localDriver) Start(_ context.Context, cfg embedded.DriverConfig) error {
	if _, ok := d.Identity(); ok {
		return nil
	}
	if err := os.MkdirAll(d.dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(d.dir, localIdentityFile), []byte("local-only"), 0o600)
}

func (d *localDriver) Identity() (string, bool) {
	if hasIdentityFile(d.dir, localIdentityFile) {
		return "local-only", true
	}
	if hasIdentityFile(d.dir, devnodeIdentityName) {
		return "local-only", true
	}
	return "", false
}

func (d *localDriver) WhoIs(_ context.Context, remoteAddr string) (string, []string, error) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil || (host != "127.0.0.1" && host != "::1") {
		return "", nil, errors.New("local-only: not a loopback caller")
	}
	return "local-client", nil, nil
}

func (d *localDriver) ListenTLS(network, addr string) (net.Listener, error) {
	_, port, err := net.SplitHostPort(addr)
	if err != nil || port == "443" {
		port = "0"
	}
	return net.Listen(network, net.JoinHostPort("127.0.0.1", port))
}

func (d *localDriver) Close() error { return nil }
