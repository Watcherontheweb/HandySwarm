// Package embedded is the adapter between the node and an embedded tailnet node. The node proves who is
// calling (peer.Whois), listens for the signing page (a TLS listener on the tailnet) and joins once (a
// single-use auth key). Everything the tailnet library does sits behind the small Driver interface, so the
// default build needs no tailnet module at all and every test runs against a fake that never leaves loopback.
//
// The library binding is real_tsnet.go behind the tsnet build tag. It is not part of the default build.
package embedded

import (
	"context"
	"errors"
	"net"
)

var (
	// ErrNoEmbeddedNode is what the default build's real driver returns.
	ErrNoEmbeddedNode = errors.New("the embedded tailnet node is not built into this binary")
	// ErrUnsafeState means the tailnet state directory is a symlink, not a directory, readable by others, or
	// owned by someone else.
	ErrUnsafeState = errors.New("embedded: unsafe tailnet state directory")
	// ErrNoAuthKey means no auth key was given when one was needed.
	ErrNoAuthKey = errors.New("embedded: no auth key given")
	// ErrNoIdentity means Start was called on a node that has never joined.
	ErrNoIdentity = errors.New("embedded: this node has not joined a tailnet yet")
	// ErrNotStarted means the node was used before it was started.
	ErrNotStarted = errors.New("embedded: the node is not started")
)

// AuthKeyText is what the terminal says when it asks for the auth key. It names the properties the key must
// have; it never contains a key.
const AuthKeyText = "Paste a tailnet auth key. It must be single-use, non-ephemeral, pre-approved and tagged."

// DriverConfig is what a driver needs to start. AuthKey is empty when the node has joined before.
type DriverConfig struct {
	StateDir string
	Hostname string
	AuthKey  string
}

// Driver is the tailnet library, seen from the node.
type Driver interface {
	// Start brings the node up and returns only after it has joined and its certificate is being served. With
	// an empty AuthKey it resumes from StateDir.
	Start(ctx context.Context, cfg DriverConfig) error
	// Identity reports the node's stable identity if StateDir already holds one. It works before Start.
	Identity() (id string, ok bool)
	// WhoIs says which tailnet node and tags own a remote address, as the server saw it.
	WhoIs(ctx context.Context, remoteAddr string) (nodeID string, tags []string, err error)
	// ListenTLS listens on the tailnet with the node's own certificate.
	ListenTLS(network, addr string) (net.Listener, error)
	// Close stops the node.
	Close() error
}
