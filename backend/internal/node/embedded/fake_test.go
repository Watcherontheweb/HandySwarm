package embedded

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// fakePeer is what the fake reports for an address.
type fakePeer struct {
	node string
	tags []string
}

// fakeDriver is a Driver with no network beyond loopback: it joins at once, keeps its identity in memory, writes only
// that identity to its state directory, and answers whois from a table keyed by the host part of the address.
type fakeDriver struct {
	mu       sync.Mutex
	known    bool
	identity string
	started  bool
	closed   int
	startErr error
	whoisErr error
	table    map[string]fakePeer // host -> peer
	starts   []DriverConfig
	asked    []string // every address WhoIs was asked about, as given
	lns      []net.Listener
}

func newFakeDriver() *fakeDriver {
	return &fakeDriver{identity: "node-signing-1", table: map[string]fakePeer{}}
}

func (f *fakeDriver) Start(ctx context.Context, cfg DriverConfig) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts = append(f.starts, cfg)
	if f.startErr != nil {
		return f.startErr
	}
	if !f.known && cfg.AuthKey == "" {
		return errors.New("fake: no auth key and no stored identity")
	}
	f.known = true
	f.started = true
	if cfg.StateDir != "" {
		// the only thing the fake persists is the identity, never the auth key
		if err := os.WriteFile(filepath.Join(cfg.StateDir, "fake-node-id"), []byte(f.identity), 0o600); err != nil {
			return err
		}
	}
	return nil
}

func (f *fakeDriver) Identity() (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.known {
		return "", false
	}
	return f.identity, true
}

func (f *fakeDriver) WhoIs(ctx context.Context, remoteAddr string) (string, []string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, remoteAddr)
	if f.whoisErr != nil {
		return "", nil, f.whoisErr
	}
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	if ap, err := netip.ParseAddr(host); err == nil {
		host = ap.String()
	}
	p, ok := f.table[host]
	if !ok {
		return "", nil, errors.New("fake: not a tailnet address")
	}
	return p.node, p.tags, nil
}

// ListenTLS gives a plain loopback listener: the fake has no certificate, and nothing leaves the machine.
func (f *fakeDriver) ListenTLS(network, addr string) (net.Listener, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.started {
		return nil, errors.New("fake: not started")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	f.lns = append(f.lns, l)
	return l, nil
}

func (f *fakeDriver) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed++
	for _, l := range f.lns {
		l.Close()
	}
	return nil
}

func (f *fakeDriver) askedCopy() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.asked...)
}

// logCapture collects Logger lines.
type logCapture struct {
	mu    sync.Mutex
	lines []string
}

func (l *logCapture) log(s string) {
	l.mu.Lock()
	l.lines = append(l.lines, s)
	l.mu.Unlock()
}

func (l *logCapture) all() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}
