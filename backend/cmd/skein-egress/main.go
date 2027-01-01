// Command skein-egress runs the standalone loopback egress proxy referenced by
// packaging/systemd/skein-egress.service. Default deny: only GET/HTTPS requests
// covered by a signed admin grant (and verified domain approval) are fetched,
// using egressproxy's hardened safe dialer, bounded reads, and default inbound
// injection screener. No timers are started.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"skeinworks/shim/internal/node/egressproxy"
)

const defaultListen = "127.0.0.1:3128"

// policyFile is the optional JSON policy loaded from --policy.
type policyFile struct {
	Listen    string            `json:"listen,omitempty"`
	AdminKeys map[string]string `json:"admin_keys,omitempty"`
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr, nil))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, started func(addr string)) int {
	fs := flag.NewFlagSet("skein-egress", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var policyPath, listenAddr string
	fs.StringVar(&policyPath, "policy", "", "path to egress policy JSON file (optional; missing starts fail-closed)")
	fs.StringVar(&listenAddr, "listen", "", "loopback listen address (default 127.0.0.1:3128)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: skein-egress [--policy <path>] [--listen <loopback-addr>]")
		return 2
	}
	admins, polListen, err := loadPolicy(policyPath)
	if err != nil {
		fmt.Fprintf(stderr, "skein-egress: %v\n", err)
		return 2
	}
	if listenAddr == "" {
		if polListen != "" {
			listenAddr = polListen
		} else {
			listenAddr = defaultListen
		}
	}
	if err := egressproxy.CheckLoopback(listenAddr); err != nil {
		fmt.Fprintf(stderr, "skein-egress: %v\n", err)
		return 2
	}
	mgr := egressproxy.NewManager()
	mgr.SetAdminKeys(func(principalID string) (ed25519.PublicKey, bool) {
		pub, ok := admins[principalID]
		return pub, ok
	})
	px, err := egressproxy.NewProxy(mgr, egressproxy.Config{})
	if err != nil {
		fmt.Fprintf(stderr, "skein-egress: %v\n", err)
		return 1
	}
	ln, err := px.Listen(listenAddr)
	if err != nil {
		fmt.Fprintf(stderr, "skein-egress: %v\n", err)
		return 1
	}
	srv := &http.Server{
		Handler:           px,
		ReadHeaderTimeout: 10 * time.Second,
	}
	if started != nil {
		started(ln.Addr().String())
	}
	fmt.Fprintf(stdout, "skein-egress: listening on %s\n", ln.Addr().String())
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()
	select {
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(sctx)
		cancel()
		return 0
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(stderr, "skein-egress: %v\n", err)
			return 1
		}
		return 0
	}
}

func loadPolicy(path string) (map[string]ed25519.PublicKey, string, error) {
	admins := map[string]ed25519.PublicKey{}
	if strings.TrimSpace(path) == "" {
		return admins, "", nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return admins, "", nil
		}
		return nil, "", err
	}
	var pf policyFile
	if err := json.Unmarshal(raw, &pf); err != nil {
		return nil, "", fmt.Errorf("malformed policy file: %w", err)
	}
	for id, enc := range pf.AdminKeys {
		pub, err := decodeEd25519Pub(enc)
		if err != nil {
			return nil, "", fmt.Errorf("admin key %q: %w", id, err)
		}
		admins[id] = pub
	}
	return admins, pf.Listen, nil
}

func decodeEd25519Pub(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	for _, fn := range []func(string) ([]byte, error){
		base64.RawURLEncoding.DecodeString,
		base64.URLEncoding.DecodeString,
		base64.StdEncoding.DecodeString,
		hex.DecodeString,
	} {
		if b, err := fn(s); err == nil && len(b) == ed25519.PublicKeySize {
			return ed25519.PublicKey(b), nil
		}
	}
	return nil, errors.New("expected 32-byte Ed25519 public key")
}
