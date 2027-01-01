package embedded

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
)

// NodeConfig is what NewNode needs.
type NodeConfig struct {
	StateDir string // the node's state directory; the tailnet state lives in <StateDir>/tailnet
	Hostname string // the generic name to join as; empty lets the driver choose
	Driver   Driver
	Logger   func(string) // optional; never receives a key
}

// Node joins and runs the embedded tailnet node. It matches initflow.Embedded.
type Node struct {
	mu      sync.Mutex
	d       Driver
	cfg     DriverConfig
	logf    func(string)
	started bool
	closed  bool
}

// NewNode checks the state directory and returns a Node. It starts nothing.
func NewNode(c NodeConfig) (*Node, error) {
	if c.Driver == nil {
		return nil, errors.New("embedded: no driver")
	}
	dir, err := EnsureStateDir(c.StateDir)
	if err != nil {
		return nil, err
	}
	logf := c.Logger
	if logf == nil {
		logf = func(string) {}
	}
	return &Node{d: c.Driver, cfg: DriverConfig{StateDir: dir, Hostname: c.Hostname}, logf: logf}, nil
}

// Identity reports the node's identity if it has joined before.
func (n *Node) Identity() ([]byte, bool) {
	id, ok := n.d.Identity()
	if !ok || id == "" {
		return nil, false
	}
	return []byte(id), true
}

// Up returns the node's identity. If it is already known it is returned as it is and promptAuthKey is never
// called. Otherwise promptAuthKey is called once, the driver is started with that key, and Up returns after
// the node has joined and its certificate is being served. The key lives only in memory and in the driver's
// call; it is not logged, stored, or put in an error.
func (n *Node) Up(promptAuthKey func() (string, error)) ([]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if id, ok := n.Identity(); ok {
		return id, nil
	}
	if promptAuthKey == nil {
		return nil, ErrNoAuthKey
	}
	key, err := promptAuthKey()
	if err != nil {
		return nil, err
	}
	key = strings.TrimSpace(key)
	if key == "" {
		return nil, ErrNoAuthKey
	}
	n.logf("embedded: joining the tailnet")
	n.cfg.AuthKey = key
	err = n.d.Start(context.Background(), n.cfg)
	n.cfg.AuthKey = ""
	if err != nil {
		return nil, fmt.Errorf("embedded: start: %w", redact(err, key))
	}
	n.started = true
	id, ok := n.Identity()
	if !ok {
		return nil, errors.New("embedded: the node started but reports no identity")
	}
	n.logf("embedded: joined the tailnet")
	return id, nil
}

// Start resumes a node that has joined before; it needs no key.
func (n *Node) Start(ctx context.Context) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.started {
		return nil
	}
	if _, ok := n.Identity(); !ok {
		return ErrNoIdentity
	}
	cfg := n.cfg
	cfg.AuthKey = ""
	if err := n.d.Start(ctx, cfg); err != nil {
		return fmt.Errorf("embedded: start: %w", err)
	}
	n.started = true
	return nil
}

// Listen opens the node's TLS listener on the tailnet.
func (n *Node) Listen(addr string) (net.Listener, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.started {
		return nil, ErrNotStarted
	}
	return n.d.ListenTLS("tcp", addr)
}

// Close stops the driver. It is safe to call more than once.
func (n *Node) Close() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return nil
	}
	n.closed = true
	return n.d.Close()
}

// redact returns err with every copy of key blanked out, keeping the rest of the message.
func redact(err error, key string) error {
	if err == nil || key == "" || !strings.Contains(err.Error(), key) {
		return err
	}
	return errors.New(strings.ReplaceAll(err.Error(), key, "[auth key]"))
}
