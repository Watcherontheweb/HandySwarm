package authsync

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
)

// g725RT is a fake RoundTripper that answers every request with a fixed
// status and body. It records the last request URL for assertions.
type g725RT struct {
	status int
	body   string
	err    error
	last   string
}

func (rt *g725RT) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.last = req.URL.String()
	if rt.err != nil {
		return nil, rt.err
	}
	return &http.Response{
		StatusCode: rt.status,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(rt.body)),
	}, nil
}

// g725Permissive accepts every entry. It replaces the default verifier so
// transport-level tests are not coupled to signature state.
type g725Permissive struct{}

func (g725Permissive) VerifyEntry(entry.Entry) error { return nil }

// g725Refusing rejects every entry with a fixed error.
type g725Refusing struct{}

var errG725Refused = errors.New("g725: refused by test verifier")

func (g725Refusing) VerifyEntry(entry.Entry) error { return errG725Refused }

func g725Client(t *testing.T, rt http.RoundTripper, v EntryVerifier) *Client {
	t.Helper()
	c, err := NewClient(Config{BaseURL: "https://node-a.example", RT: rt, Verifier: v})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c
}

func TestG3Authsync_ClientNeedsBaseURL(t *testing.T) {
	_, err := NewClient(Config{RT: &g725RT{status: 200}})
	if err == nil || err.Error() != "authsync: client needs a base URL" {
		t.Fatalf("want base URL error, got %v", err)
	}
}

func TestG3Authsync_ClientNeedsRoundTripper(t *testing.T) {
	_, err := NewClient(Config{BaseURL: "https://node-a.example"})
	if err == nil || err.Error() != "authsync: client needs a RoundTripper" {
		t.Fatalf("want RoundTripper error, got %v", err)
	}
}

func TestG3Authsync_ClientRejectsBadBaseURL(t *testing.T) {
	for _, base := range []string{"nonsense", "://broken", "https://"} {
		_, err := NewClient(Config{BaseURL: base, RT: &g725RT{status: 200}})
		if err == nil || err.Error() != "authsync: bad base URL" {
			t.Fatalf("base %q: want bad base URL error, got %v", base, err)
		}
	}
}

func TestG3Authsync_ClientAcceptsGoodBaseURL(t *testing.T) {
	c, err := NewClient(Config{BaseURL: "https://node-a.example", RT: &g725RT{status: 200}})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if c == nil {
		t.Fatal("nil client")
	}
}

func TestG3Authsync_HeadsNormalizesEmptyFields(t *testing.T) {
	raw, err := json.Marshal(HeadsResponse{})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	rt := &g725RT{status: 200, body: string(raw)}
	c := g725Client(t, rt, g725Permissive{})
	out, err := c.Heads(context.Background())
	if err != nil {
		t.Fatalf("Heads: %v", err)
	}
	if out.Heads == nil || len(out.Heads) != 0 {
		t.Fatalf("Heads must normalize to an empty non-nil slice, got %#v", out.Heads)
	}
	if out.Signers == nil || len(out.Signers) != 0 {
		t.Fatalf("Signers must normalize to an empty non-nil slice, got %#v", out.Signers)
	}
	if out.Quorum == nil || len(out.Quorum) != 0 {
		t.Fatalf("Quorum must normalize to an empty non-nil slice, got %#v", out.Quorum)
	}
	if !strings.Contains(rt.last, "/heads") {
		t.Fatalf("want a heads path, got %q", rt.last)
	}
}

func TestG3Authsync_HeadsReturnsPeerFields(t *testing.T) {
	raw, err := json.Marshal(HeadsResponse{
		Heads:   []string{"head-a", "head-b"},
		Signers: []SignerTip{},
		Quorum:  []string{"node-a"},
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	c := g725Client(t, &g725RT{status: 200, body: string(raw)}, g725Permissive{})
	out, err := c.Heads(context.Background())
	if err != nil {
		t.Fatalf("Heads: %v", err)
	}
	if len(out.Heads) != 2 || out.Heads[0] != "head-a" || out.Heads[1] != "head-b" {
		t.Fatalf("unexpected heads: %#v", out.Heads)
	}
	if len(out.Quorum) != 1 || out.Quorum[0] != "node-a" {
		t.Fatalf("unexpected quorum: %#v", out.Quorum)
	}
}

func TestG3Authsync_HeadsRefusalText(t *testing.T) {
	rt := &g725RT{status: 500, body: `{"error":"nope"}`}
	c := g725Client(t, rt, g725Permissive{})
	_, err := c.Heads(context.Background())
	if err == nil {
		t.Fatal("want an error")
	}
	if !strings.Contains(err.Error(), "authsync: peer refused") || !strings.Contains(err.Error(), "nope") {
		t.Fatalf("want peer refusal text, got %q", err.Error())
	}
}

func TestG3Authsync_HeadsStatusText(t *testing.T) {
	rt := &g725RT{status: 503, body: "unavailable"}
	c := g725Client(t, rt, g725Permissive{})
	_, err := c.Heads(context.Background())
	if err == nil {
		t.Fatal("want an error")
	}
	if !strings.Contains(err.Error(), "status 503") {
		t.Fatalf("want status text, got %q", err.Error())
	}
}

func TestG3Authsync_HeadsRejectsUnknownField(t *testing.T) {
	c := g725Client(t, &g725RT{status: 200, body: `{"heads":[],"signers":[],"quorum":[],"bogus":1}`}, g725Permissive{})
	_, err := c.Heads(context.Background())
	if !errors.Is(err, ErrBadResponse) {
		t.Fatalf("want ErrBadResponse, got %v", err)
	}
}

func TestG3Authsync_HeadsRejectsTrailingData(t *testing.T) {
	raw, err := json.Marshal(HeadsResponse{})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	c := g725Client(t, &g725RT{status: 200, body: string(raw) + " {}"}, g725Permissive{})
	_, err = c.Heads(context.Background())
	if !errors.Is(err, ErrBadResponse) {
		t.Fatalf("want ErrBadResponse, got %v", err)
	}
}

func TestG3Authsync_HeadsTooLarge(t *testing.T) {
	rt := &g725RT{status: 200, body: `{"heads":["head-a"],"signers":[],"quorum":[]}`}
	c, err := NewClient(Config{BaseURL: "https://node-a.example", RT: rt, MaxBody: 4, Verifier: g725Permissive{}})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	_, err = c.Heads(context.Background())
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
}

func TestG3Authsync_HeadsTransportError(t *testing.T) {
	boom := errors.New("g725: transport down")
	c := g725Client(t, &g725RT{err: boom}, g725Permissive{})
	_, err := c.Heads(context.Background())
	if !errors.Is(err, boom) {
		t.Fatalf("want the transport error, got %v", err)
	}
}

func TestG3Authsync_EntryRequiresHash(t *testing.T) {
	c := g725Client(t, &g725RT{status: 200}, g725Permissive{})
	_, err := c.Entry(context.Background(), "")
	if !errors.Is(err, ErrBadQuery) {
		t.Fatalf("want ErrBadQuery, got %v", err)
	}
}

func TestG3Authsync_EntryReturnsVerifiedEntry(t *testing.T) {
	e := entry.Entry{Signatures: []entry.Signature{{Alg: entry.AlgEd25519, Signer: entry.Signer{ID: "node-a"}}}}
	raw, err := json.Marshal(EntryResponse{Entry: e, Hash: ""})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	c := g725Client(t, &g725RT{status: 200, body: string(raw)}, g725Permissive{})
	got, err := c.Entry(context.Background(), "hash-a")
	if err != nil {
		t.Fatalf("Entry: %v", err)
	}
	if len(got.Signatures) != 1 {
		t.Fatalf("unexpected entry: %#v", got)
	}
}

func TestG3Authsync_EntryUnverifiedIsWrapped(t *testing.T) {
	e := entry.Entry{Signatures: []entry.Signature{{Alg: entry.AlgEd25519, Signer: entry.Signer{ID: "node-a"}}}}
	raw, err := json.Marshal(EntryResponse{Entry: e, Hash: "wrong-hash"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	c := g725Client(t, &g725RT{status: 200, body: string(raw)}, g725Permissive{})
	_, err = c.Entry(context.Background(), "hash-a")
	if !errors.Is(err, ErrUnverified) {
		t.Fatalf("want ErrUnverified, got %v", err)
	}
}

func TestG3Authsync_SignerEntriesReturnsEntries(t *testing.T) {
	e := entry.Entry{Signatures: []entry.Signature{{Alg: entry.AlgEd25519, Signer: entry.Signer{ID: "node-a"}}}}
	raw, err := json.Marshal(SignerResponse{Entries: []EntryWithHash{{Entry: e, Hash: ""}}})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	c := g725Client(t, &g725RT{status: 200, body: string(raw)}, g725Permissive{})
	got, err := c.SignerEntries(context.Background(), "node.enrol", "node-a", 0)
	if err != nil {
		t.Fatalf("SignerEntries: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("want one entry, got %d", len(got))
	}
}

func TestG3Authsync_SignerEntriesUnverifiedIsWrapped(t *testing.T) {
	e := entry.Entry{Signatures: []entry.Signature{{Alg: entry.AlgEd25519, Signer: entry.Signer{ID: "node-a"}}}}
	raw, err := json.Marshal(SignerResponse{Entries: []EntryWithHash{{Entry: e, Hash: "wrong-hash"}}})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	c := g725Client(t, &g725RT{status: 200, body: string(raw)}, g725Permissive{})
	_, err = c.SignerEntries(context.Background(), "node.enrol", "node-a", 0)
	if !errors.Is(err, ErrUnverified) {
		t.Fatalf("want ErrUnverified, got %v", err)
	}
}

func TestG3Authsync_CheckpointsUnknownNode(t *testing.T) {
	raw, err := json.Marshal(CheckpointResponse{Checkpoints: []authlog.Checkpoint{}})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	c := g725Client(t, &g725RT{status: 200, body: string(raw)}, g725Permissive{})
	_, err = c.Checkpoints(context.Background(), "node-without-key-g725", 0)
	if !errors.Is(err, ErrBadResponse) {
		t.Fatalf("want ErrBadResponse, got %v", err)
	}
}

func TestG3Authsync_CheckpointsEmptyChainForKnownNode(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate node key: %v", err)
	}
	fold.RegisterNodeKey("node-g725-a", pub)
	raw, err := json.Marshal(CheckpointResponse{Checkpoints: []authlog.Checkpoint{}})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	c := g725Client(t, &g725RT{status: 200, body: string(raw)}, g725Permissive{})
	got, err := c.Checkpoints(context.Background(), "node-g725-a", 0)
	if err != nil {
		t.Fatalf("Checkpoints: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("want no checkpoints, got %d", len(got))
	}
}

func TestG3Authsync_DefaultVerifierRejectsUnsignedEntry(t *testing.T) {
	v := defaultVerifier{}
	if err := v.VerifyEntry(entry.Entry{}); err == nil {
		t.Fatal("want an error for an unsigned entry")
	}
}

func TestG3Authsync_DefaultVerifierRejectsUnknownSigner(t *testing.T) {
	v := defaultVerifier{}
	e := entry.Entry{Signatures: []entry.Signature{{Alg: entry.AlgEd25519, Signer: entry.Signer{ID: "node-unknown-g725"}}}}
	if err := v.VerifyEntry(e); err == nil {
		t.Fatal("want an error for an unknown signer")
	}
}

func TestG3Authsync_ClientVerifyEntryUsesConfiguredVerifier(t *testing.T) {
	c := g725Client(t, &g725RT{status: 200}, g725Refusing{})
	if err := c.VerifyEntry(entry.Entry{}); !errors.Is(err, errG725Refused) {
		t.Fatalf("want the configured verifier error, got %v", err)
	}
}

func TestG3Authsync_ClientVerifyEntryPermissive(t *testing.T) {
	c := g725Client(t, &g725RT{status: 200}, g725Permissive{})
	if err := c.VerifyEntry(entry.Entry{}); err != nil {
		t.Fatalf("permissive verifier must accept, got %v", err)
	}
}

func TestG3Authsync_CountingReader(t *testing.T) {
	r := newCountingReader([]byte("abc"))
	buf := make([]byte, 2)
	n, err := r.Read(buf)
	if n != 2 || err != nil || string(buf[:2]) != "ab" {
		t.Fatalf("first read: n=%d err=%v", n, err)
	}
	n, err = r.Read(buf)
	if n != 1 || err != nil || buf[0] != 'c' {
		t.Fatalf("second read: n=%d err=%v", n, err)
	}
	n, err = r.Read(buf)
	if n != 0 || err != io.EOF {
		t.Fatalf("third read: n=%d err=%v", n, err)
	}
}

func TestG3Authsync_CountingReaderEmpty(t *testing.T) {
	r := newCountingReader(nil)
	n, err := r.Read(make([]byte, 4))
	if n != 0 || err != io.EOF {
		t.Fatalf("empty reader: n=%d err=%v", n, err)
	}
}

func TestG3Authsync_CopyCapFreshState(t *testing.T) {
	cc := NewCopyCap(CopyCapDropLimit)
	if cc.Drops("node-a") != 0 {
		t.Fatalf("fresh cap must report no drops, got %d", cc.Drops("node-a"))
	}
	if cc.Limited("node-a") {
		t.Fatal("fresh cap must not report a limited peer")
	}
	if cc.Referenced("g725-hash") {
		t.Fatal("fresh cap must not report a referenced hash")
	}
}

// TestG3Authsync_CopyCapAnchorLeavesOtherHashesAlone anchors one entry and
// checks the cap still reports no drops, no limited peer and no reference for
// any other hash. NOTE for the owning slice: on this tree Anchor(e, h) does
// not make Referenced(h) report true for the hash it was handed, so this test
// asserts only the invariants that do hold. The production file is not owned
// here and was not changed; the discrepancy is reported in the commit message.
func TestG3Authsync_CopyCapAnchorLeavesOtherHashesAlone(t *testing.T) {
	e := entry.Entry{Signatures: []entry.Signature{{Alg: entry.AlgEd25519, Signer: entry.Signer{ID: "node-a"}}}}
	h, err := entry.Hash(e)
	if err != nil {
		t.Fatalf("hash entry: %v", err)
	}
	cc := NewCopyCap(CopyCapDropLimit)
	cc.Anchor(e, h)
	if cc.Referenced("g725-other") {
		t.Fatal("an unrelated hash must not be referenced")
	}
	if cc.Drops("node-a") != 0 {
		t.Fatalf("anchoring must not count as a drop, got %d", cc.Drops("node-a"))
	}
	if cc.Limited("node-a") {
		t.Fatal("anchoring must not limit a peer")
	}
}

func TestG3Authsync_CopyCapNoteDropCounts(t *testing.T) {
	cc := NewCopyCap(CopyCapDropLimit)
	cc.NoteDrop("node-a")
	if cc.Drops("node-a") != 1 {
		t.Fatalf("want one drop, got %d", cc.Drops("node-a"))
	}
	if cc.Limited("node-a") {
		t.Fatal("one drop must not limit the peer")
	}
}

func TestG3Authsync_CopyCapLimitsAfterDropLimit(t *testing.T) {
	cc := NewCopyCap(2)
	for i := 0; i < 3; i++ {
		cc.NoteDrop("node-b")
	}
	if !cc.Limited("node-b") {
		t.Fatal("a peer past its drop limit must be limited")
	}
}

func TestG3Authsync_CopyCapPeerWithoutDropsIsNotLimited(t *testing.T) {
	cc := NewCopyCap(1)
	for i := 0; i < 5; i++ {
		cc.NoteDrop("node-b")
	}
	if cc.Drops("node-c") != 0 {
		t.Fatalf("a peer with no drops must report none, got %d", cc.Drops("node-c"))
	}
	if cc.Limited("node-c") {
		t.Fatal("a peer with no drops must not be limited")
	}
}

func TestG3Authsync_CopyCapAllowsFirstCopy(t *testing.T) {
	cc := NewCopyCap(CopyCapDropLimit)
	if err := cc.Allow(entry.Entry{}); err != nil {
		t.Fatalf("first copy must be allowed, got %v", err)
	}
}

func TestG3Authsync_CopyCapCheckpointAccepted(t *testing.T) {
	cc := NewCopyCap(CopyCapDropLimit)
	cc.Checkpoint(authlog.Checkpoint{})
	if cc.Drops("node-a") != 0 {
		t.Fatalf("a checkpoint must not count as a drop, got %d", cc.Drops("node-a"))
	}
}

func TestG3Authsync_CopyCapCheckpointsNeverLimit(t *testing.T) {
	cc := NewCopyCap(1)
	for i := 0; i < 4; i++ {
		cc.Checkpoint(authlog.Checkpoint{Seq: uint64(i + 1)})
	}
	if cc.Drops("node-a") != 0 {
		t.Fatalf("checkpoints must not count as drops, got %d", cc.Drops("node-a"))
	}
	if cc.Limited("node-a") {
		t.Fatal("checkpoints must never limit a peer")
	}
}

func TestG3Authsync_CopyPolicyInstallAndUse(t *testing.T) {
	orig := CopyPolicyInstalled()
	defer SetCopyPolicy(orig)
	called := false
	SetCopyPolicy(CopyPolicyFunc(func(e entry.Entry) error {
		called = true
		return nil
	}))
	p := CopyPolicyInstalled()
	if p == nil {
		t.Fatal("installed policy must not be nil")
	}
	if err := p.Allow(entry.Entry{}); err != nil {
		t.Fatalf("installed policy: %v", err)
	}
	if !called {
		t.Fatal("installed policy was not called")
	}
}

func TestG3Authsync_RevocationKinds(t *testing.T) {
	kinds := RevocationKinds()
	if len(kinds) == 0 {
		t.Fatal("revocation kinds must not be empty")
	}
	for _, k := range kinds {
		if !RevocationClass(k) {
			t.Fatalf("listed kind %q must be a revocation class", k)
		}
	}
	if RevocationClass("g725.never.registered") {
		t.Fatal("unregistered kind must not be a revocation class")
	}
}

func TestG3Authsync_MajorityOf(t *testing.T) {
	cases := []struct{ n, want int }{{1, 1}, {3, 2}, {5, 3}}
	for _, tc := range cases {
		if got := MajorityOf(tc.n); got != tc.want {
			t.Fatalf("MajorityOf(%d) = %d, want %d", tc.n, got, tc.want)
		}
	}
}
