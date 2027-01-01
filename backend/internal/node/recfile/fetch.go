package recfile

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// Fetcher retrieves a recommendation bundle (file bytes and signature bytes)
// from a URL. The node's Tor transport implements this for onion addresses;
// the same interface carries https mirrors when direct fetching is signed on.
// Implementations must respect ctx cancellation and must not block forever.
type Fetcher interface {
	Fetch(ctx context.Context, rawURL string) (file []byte, sig []byte, err error)
}

// FetchConfig describes where to fetch the recommendation file from and how
// to judge what comes back. Mirrors are tried in order; the first that
// verifies and is not older than LastIssue wins.
type FetchConfig struct {
	// Mirrors lists https or onion URLs, tried in order.
	Mirrors []string
	// RecKeys holds the ed25519 public keys allowed to sign the file.
	RecKeys map[string]ed25519.PublicKey
	// Threshold is how many signatures must verify; clamped up to MinThreshold.
	Threshold int
	// LastIssue is the newest issue already held. A mirror serving an older
	// issue is rejected so a stale mirror cannot downgrade the node.
	LastIssue uint64
	// DirectSigned allows direct https fetching. Onion mirrors always go
	// through Tor. Plain P2P is off and not implemented.
	DirectSigned bool
}

var (
	ErrNoMirrors     = errors.New("recfile: no mirrors to fetch")
	ErrNoFetcher     = errors.New("recfile: no fetcher")
	ErrNoVerified    = errors.New("recfile: no mirror served a verified file")
	ErrBadScheme     = errors.New("recfile: mirror URL is not https or onion")
	ErrDirectRefused = errors.New("recfile: direct https fetch is not signed on")
	ErrOlderIssue    = errors.New("recfile: mirror serves an older issue")
	ErrBadBody       = errors.New("recfile: mirror file is empty or too large")
)

// Fetch returns the file and signature bytes from the first mirror that
// verifies and is not older than cfg.LastIssue. Tor is the default transport;
// https mirrors are only tried when cfg.DirectSigned is true. Every refusal
// rule has its own sentinel error and negative test.
func Fetch(ctx context.Context, cfg FetchConfig, tor Fetcher) ([]byte, []byte, error) {
	if len(cfg.Mirrors) == 0 {
		return nil, nil, ErrNoMirrors
	}
	if tor == nil {
		return nil, nil, ErrNoFetcher
	}
	threshold := cfg.Threshold
	if threshold < MinThreshold {
		threshold = MinThreshold
	}
	var lastErr error
	for _, raw := range cfg.Mirrors {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
		}
		kind, ok := classifyMirror(raw)
		if !ok {
			lastErr = ErrBadScheme
			continue
		}
		if kind == mirrorHTTPS && !cfg.DirectSigned {
			lastErr = ErrDirectRefused
			continue
		}
		file, sig, err := tor.Fetch(ctx, raw)
		if err != nil {
			lastErr = err
			continue
		}
		if len(file) == 0 || len(file) > MaxBytes {
			lastErr = ErrBadBody
			continue
		}
		var sigs []Signature
		if err := json.Unmarshal(sig, &sigs); err != nil {
			lastErr = fmt.Errorf("recfile: mirror signature payload is malformed: %w", err)
			continue
		}
		f, err := Verify(file, sigs, cfg.RecKeys, threshold)
		if err != nil {
			lastErr = err
			continue
		}
		if f.Issue < cfg.LastIssue {
			lastErr = ErrOlderIssue
			continue
		}
		return file, sig, nil
	}
	if lastErr == nil {
		lastErr = ErrNoVerified
	}
	return nil, nil, lastErr
}

type mirrorKind int

const (
	mirrorOnion mirrorKind = iota
	mirrorHTTPS
)

// classifyMirror classifies a mirror URL. Only https and onion (or .onion
// host) URLs are accepted; anything else is refused.
func classifyMirror(raw string) (mirrorKind, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return mirrorOnion, false
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if scheme == "onion" || strings.HasSuffix(host, ".onion") {
		return mirrorOnion, true
	}
	if scheme == "https" {
		return mirrorHTTPS, true
	}
	return mirrorOnion, false
}
