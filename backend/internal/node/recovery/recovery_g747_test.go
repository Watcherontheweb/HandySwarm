package recovery_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/genesis"
	"skeinworks/shim/internal/node/recovery"
)

// g747Clock is a fixed clock: no test reads the wall clock and no test sleeps.
func g747Clock() int64 { return int64(1700000000000) }

func g747Store(t *testing.T) *recovery.TokenStore {
	t.Helper()
	s, err := recovery.NewTokenStore(genesis.DefaultPolicy(), g747Clock, rand.Reader)
	if err != nil {
		t.Fatalf("NewTokenStore: %v", err)
	}
	if s == nil {
		t.Fatal("NewTokenStore returned no store")
	}
	return s
}

// TestG3Recovery_TokenStore_IssueRedeemOnce covers the documented single-use
// rule of the recovery token: one redemption, then refusal.
func TestG3Recovery_TokenStore_IssueRedeemOnce(t *testing.T) {
	s := g747Store(t)
	token, err := s.Issue("req-1")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if token == "" {
		t.Fatal("Issue returned an empty token")
	}
	if err := s.Redeem(token, "req-1"); err != nil {
		t.Fatalf("first Redeem: %v", err)
	}
	if err := s.Redeem(token, "req-1"); err == nil {
		t.Fatal("a spent token was redeemed a second time")
	}
	if err := s.Redeem(token, "req-2"); err == nil {
		t.Fatal("a token was redeemed against a different request id")
	}
}

// TestG3Recovery_TokenStore_DistinctRequests checks that each request id gets
// its own token and that tokens are not interchangeable.
func TestG3Recovery_TokenStore_DistinctRequests(t *testing.T) {
	s := g747Store(t)
	first, err := s.Issue("req-1")
	if err != nil {
		t.Fatalf("Issue req-1: %v", err)
	}
	second, err := s.Issue("req-2")
	if err != nil {
		t.Fatalf("Issue req-2: %v", err)
	}
	if first == second {
		t.Fatal("two request ids were issued the same token")
	}
	if err := s.Redeem(first, "req-2"); err == nil {
		t.Fatal("a token was redeemed against another request id")
	}
	if err := s.Redeem(second, "req-2"); err != nil {
		t.Fatalf("Redeem req-2: %v", err)
	}
	if err := s.Redeem(first, "req-1"); err == nil {
		t.Fatal("an unredeemed token was accepted after the other was spent")
	}
}

// TestG3Recovery_CeremonyURL_RoundTrip checks the page URL carries the token
// and that TokenFromURL reads the same token back out.
func TestG3Recovery_CeremonyURL_RoundTrip(t *testing.T) {
	s := g747Store(t)
	token, err := s.Issue("req-1")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	const base = "https://node-a.example/recover"
	url, err := recovery.CeremonyURL(base, token)
	if err != nil {
		t.Fatalf("CeremonyURL: %v", err)
	}
	if !strings.HasPrefix(url, "https://node-a.example") {
		t.Fatalf("CeremonyURL did not keep the host of the base: %q", url)
	}
	back, err := recovery.TokenFromURL(url)
	if err != nil {
		t.Fatalf("TokenFromURL: %v", err)
	}
	if back != token {
		t.Fatal("the token read back from the page URL is not the issued token")
	}
}

// TestG3Recovery_CeremonyURL_BadBase is the negative case: a base that cannot
// be parsed is refused.
func TestG3Recovery_CeremonyURL_BadBase(t *testing.T) {
	s := g747Store(t)
	token, err := s.Issue("req-1")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if _, err := recovery.CeremonyURL("://not-a-url", token); err == nil {
		t.Fatal("CeremonyURL accepted a malformed base")
	}
}

// TestG3Recovery_TokenFromURL_Rejects covers the refusal paths of the URL
// reader: nothing to read, and a page URL that carries no token.
func TestG3Recovery_TokenFromURL_Rejects(t *testing.T) {
	s := g747Store(t)
	if _, err := s.Issue("req-1"); err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if _, err := recovery.TokenFromURL(""); err == nil {
		t.Fatal("TokenFromURL accepted an empty string")
	}
	if _, err := recovery.TokenFromURL("https://node-a.example/recover"); err == nil {
		t.Fatal("TokenFromURL accepted a page URL with no token")
	}
}

// TestG3Recovery_TokenFromURL_PerToken reads the token back out of a page URL
// built for each of two requests, so the reader is exercised on more than one
// ceremony address.
func TestG3Recovery_TokenFromURL_PerToken(t *testing.T) {
	s := g747Store(t)
	const base = "https://node-b.example/recover"
	for _, req := range []string{"req-1", "req-2"} {
		token, err := s.Issue(req)
		if err != nil {
			t.Fatalf("Issue %s: %v", req, err)
		}
		page, err := recovery.CeremonyURL(base, token)
		if err != nil {
			t.Fatalf("CeremonyURL %s: %v", req, err)
		}
		got, err := recovery.TokenFromURL(page)
		if err != nil {
			t.Fatalf("TokenFromURL %s: %v", req, err)
		}
		if got != token {
			t.Fatalf("TokenFromURL returned a different token for %s", req)
		}
	}
}

// TestG3Recovery_RegisterPayload covers the deterministic registration payload
// and that every field of it is bound into the bytes.
func TestG3Recovery_RegisterPayload(t *testing.T) {
	again := recovery.RegisterPayload("req-1", "node-a", "tab-1")
	first := recovery.RegisterPayload("req-1", "node-a", "tab-1")
	if len(first) == 0 {
		t.Fatal("RegisterPayload returned no bytes")
	}
	if !bytes.Equal(first, again) {
		t.Fatal("RegisterPayload is not deterministic for the same inputs")
	}
	if other := recovery.RegisterPayload("req-2", "node-a", "tab-1"); bytes.Equal(first, other) {
		t.Fatal("RegisterPayload ignores the request id")
	}
	if other := recovery.RegisterPayload("req-1", "node-b", "tab-1"); bytes.Equal(first, other) {
		t.Fatal("RegisterPayload ignores the client node")
	}
	if other := recovery.RegisterPayload("req-1", "node-a", "tab-2"); bytes.Equal(first, other) {
		t.Fatal("RegisterPayload ignores the tab")
	}
}

// TestG3Recovery_DialNode_MissingSocket is the negative case for the node
// socket: a path with no listener is refused instead of hanging.
func TestG3Recovery_DialNode_MissingSocket(t *testing.T) {
	dir := t.TempDir()
	socketPath := dir + "/absent.sock"
	client, err := recovery.DialNode(context.Background(), socketPath)
	if err == nil {
		t.Fatal("DialNode connected to a socket path with no listener")
	}
	if client != nil {
		t.Fatal("DialNode returned a client together with an error")
	}
}
