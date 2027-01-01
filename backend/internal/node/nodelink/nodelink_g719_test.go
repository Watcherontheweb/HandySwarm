package nodelink

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/peer"
)

// g719Whois is a synthetic tailnet identity resolver keyed by remote address.
type g719Whois struct {
	identities map[string]string
	err        error
}

func (w g719Whois) Lookup(_ context.Context, remoteAddr string) (string, error) {
	if w.err != nil {
		return "", w.err
	}
	id, ok := w.identities[remoteAddr]
	if !ok {
		return "", errors.New("whois: unknown peer")
	}
	return id, nil
}

// g719Listener wraps a real loopback listener for Serve tests.
type g719Listener struct {
	ln  net.Listener
	err error
}

func (l g719Listener) Listen(string) (net.Listener, error) { return l.ln, l.err }

// g719Transport is a scripted two-leg handshake transport for client tests.
type g719Transport struct {
	t          *testing.T
	household  string
	server     string
	serverPub  ed25519.PublicKey
	serverPriv ed25519.PrivateKey
	clientPub  ed25519.PublicKey
	otherPriv  ed25519.PrivateKey
	nonce      string

	noChallenge bool
	wrongServer bool
	badHex      bool
	wrongSig    bool
	firstErr    error
	secondErr   error
	calls       int
}

func (tr *g719Transport) RoundTrip(r *http.Request) (*http.Response, error) {
	tr.calls++
	if tr.calls == 1 {
		if tr.firstErr != nil {
			return nil, tr.firstErr
		}
		h := http.Header{}
		if !tr.noChallenge {
			h.Set(HeaderNonce, tr.nonce)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("")),
			Header:     h,
		}, nil
	}
	if tr.secondErr != nil {
		return nil, tr.secondErr
	}
	// Verify the caller's proof the way a real server would.
	proof := r.Header.Get(HeaderProof)
	sig, err := hex.DecodeString(proof)
	if err != nil || !ed25519.Verify(tr.clientPub, Preimage(tr.household, r.Header.Get(HeaderNode), []byte(tr.nonce)), sig) {
		tr.t.Errorf("g719: transport did not receive a valid caller proof")
	}
	h := http.Header{}
	if tr.wrongServer {
		h.Set(HeaderServerNode, "node-c")
	} else {
		h.Set(HeaderServerNode, tr.server)
	}
	switch {
	case tr.badHex:
		h.Set(HeaderServerProof, "zz")
	case tr.wrongSig:
		h.Set(HeaderServerProof, hex.EncodeToString(ed25519.Sign(tr.otherPriv, Preimage(tr.household, tr.server, []byte(tr.nonce)))))
	default:
		h.Set(HeaderServerProof, hex.EncodeToString(ed25519.Sign(tr.serverPriv, Preimage(tr.household, tr.server, []byte(tr.nonce)))))
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader("ok")),
		Header:     h,
	}, nil
}

func g719Keys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("g719: generate key: %v", err)
	}
	return pub, priv
}

func TestG3Nodelink_Preimage(t *testing.T) {
	nonce := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	got := Preimage("household-1", "node-a", nonce)
	want := []byte("skein-nodelink-v1:household-1\nnode-a\n" + hex.EncodeToString(nonce))
	if string(got) != string(want) {
		t.Fatalf("g719: Preimage = %q, want %q", got, want)
	}
	// Deterministic and input-sensitive.
	if string(Preimage("household-1", "node-a", nonce)) != string(got) {
		t.Fatal("g719: Preimage is not deterministic")
	}
	if string(Preimage("household-2", "node-a", nonce)) == string(got) {
		t.Fatal("g719: Preimage ignores the household")
	}
	if string(Preimage("household-1", "node-b", nonce)) == string(got) {
		t.Fatal("g719: Preimage ignores the node")
	}
	other := append([]byte(nil), nonce...)
	other[0] = 9
	if string(Preimage("household-1", "node-a", other)) == string(got) {
		t.Fatal("g719: Preimage ignores the nonce")
	}
}

func TestG3Nodelink_NewServerRefusals(t *testing.T) {
	pub, priv := g719Keys(t)
	base := ServerConfig{
		Household: "household-1",
		Node:      "node-a",
		Key:       priv,
		Pins:      func() map[string]Pin { return nil },
		Whois:     g719Whois{},
		Next:      http.NotFoundHandler(),
	}
	cases := []struct {
		name string
		mut  func(*ServerConfig)
		want string
	}{
		{"no household", func(c *ServerConfig) { c.Household = "" }, "nodelink: server needs a household"},
		{"no node key", func(c *ServerConfig) { c.Key = nil }, "nodelink: server needs a node key"},
		{"short node key", func(c *ServerConfig) { c.Key = ed25519.PrivateKey(make([]byte, 8)) }, "nodelink: server needs a node key"},
		{"no node id", func(c *ServerConfig) { c.Node = "" }, "nodelink: server needs a node id"},
		{"no pin source", func(c *ServerConfig) { c.Pins = nil }, "nodelink: server needs a pin source"},
		{"no whois", func(c *ServerConfig) { c.Whois = nil }, "nodelink: server needs a whois"},
		{"no next handler", func(c *ServerConfig) { c.Next = nil }, "nodelink: server needs a next handler"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			tc.mut(&cfg)
			s, err := NewServer(cfg)
			if s != nil {
				t.Fatalf("g719: NewServer returned a server for %s", tc.name)
			}
			if err == nil || err.Error() != tc.want {
				t.Fatalf("g719: NewServer error = %v, want %q", err, tc.want)
			}
		})
	}
	_ = pub
	if _, err := NewServer(base); err != nil {
		t.Fatalf("g719: NewServer with a valid config: %v", err)
	}
}

func TestG3Nodelink_NewRoundTripperRefusals(t *testing.T) {
	_, priv := g719Keys(t)
	base := ClientConfig{
		Household: "household-1",
		Node:      "node-b",
		Key:       priv,
		Server:    "node-a",
		Pins:      func() map[string]Pin { return nil },
	}
	cases := []struct {
		name string
		mut  func(*ClientConfig)
		want string
	}{
		{"no household", func(c *ClientConfig) { c.Household = "" }, "nodelink: client needs a household"},
		{"no node key", func(c *ClientConfig) { c.Key = nil }, "nodelink: client needs a node key"},
		{"short node key", func(c *ClientConfig) { c.Key = ed25519.PrivateKey(make([]byte, 8)) }, "nodelink: client needs a node key"},
		{"no node id", func(c *ClientConfig) { c.Node = "" }, "nodelink: client needs a node id"},
		{"no server node id", func(c *ClientConfig) { c.Server = "" }, "nodelink: client needs a server node id"},
		{"no pin source", func(c *ClientConfig) { c.Pins = nil }, "nodelink: client needs a pin source"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			tc.mut(&cfg)
			rt, err := NewRoundTripper(cfg)
			if rt != nil {
				t.Fatalf("g719: NewRoundTripper returned a transport for %s", tc.name)
			}
			if err == nil || err.Error() != tc.want {
				t.Fatalf("g719: NewRoundTripper error = %v, want %q", err, tc.want)
			}
		})
	}
	if _, err := NewRoundTripper(base); err != nil {
		t.Fatalf("g719: NewRoundTripper with a valid config: %v", err)
	}
}

func TestG3Nodelink_Serve(t *testing.T) {
	t.Run("nil listener", func(t *testing.T) {
		ln, err := Serve(nil, "127.0.0.1:0", http.NotFoundHandler())
		if ln != nil || err == nil || err.Error() != "nodelink: nil listener" {
			t.Fatalf("g719: Serve(nil) = %v, %v", ln, err)
		}
	})
	t.Run("listener error", func(t *testing.T) {
		boom := errors.New("g719: listen failed")
		ln, err := Serve(g719Listener{err: boom}, "127.0.0.1:0", http.NotFoundHandler())
		if ln != nil || !errors.Is(err, boom) {
			t.Fatalf("g719: Serve with a failing listener = %v, %v", ln, err)
		}
	})
	t.Run("listener returns no listener", func(t *testing.T) {
		ln, err := Serve(g719Listener{}, "127.0.0.1:0", http.NotFoundHandler())
		if ln != nil || err == nil || err.Error() != "nodelink: listener returned no listener" {
			t.Fatalf("g719: Serve with a nil listener = %v, %v", ln, err)
		}
	})
	t.Run("serves the handler", func(t *testing.T) {
		real, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("g719: listen: %v", err)
		}
		served := make(chan struct{})
		ln, err := Serve(g719Listener{ln: real}, real.Addr().String(), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			close(served)
			_, _ = io.WriteString(w, "ok")
		}))
		if err != nil {
			t.Fatalf("g719: Serve: %v", err)
		}
		defer ln.Close()
		resp, err := http.Get("http://" + ln.Addr().String() + "/")
		if err != nil {
			t.Fatalf("g719: get: %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || string(body) != "ok" {
			t.Fatalf("g719: response = %d %q", resp.StatusCode, body)
		}
		<-served
	})
}

// TestG3Nodelink_ServerHandshake walks the server side of the mutual
// challenge. Every case gets its own remote address: the server spends the
// nonce it looks up before it checks the signature, so a case that reuses an
// address would be refused for the wrong reason.
func TestG3Nodelink_ServerHandshake(t *testing.T) {
	pubA, privA := g719Keys(t) // server node-a
	pubB, privB := g719Keys(t) // caller node-b
	pubC, privC := g719Keys(t) // caller node-c, sharing node-b's tailnet identity
	const household = "household-1"
	pins := map[string]Pin{
		"node-b": {TailnetID: "node-b.example", Key: pubB},
		"node-c": {TailnetID: "node-b.example", Key: pubC},
	}
	whois := g719Whois{identities: map[string]string{
		"192.0.2.10:5000": "node-b.example",
		"192.0.2.11:5000": "node-b.example",
		"192.0.2.12:5000": "node-b.example",
		"192.0.2.13:5000": "node-b.example",
		"192.0.2.14:5000": "node-b.example",
		"192.0.2.15:5000": "node-b.example",
		"192.0.2.16:5000": "node-b.example",
		"192.0.2.17:5000": "node-c.example",
	}}
	nextHits := 0
	srv, err := NewServer(ServerConfig{
		Household: household,
		Node:      "node-a",
		Key:       privA,
		Pins:      func() map[string]Pin { return pins },
		Whois:     whois,
		Next: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			nextHits++
			w.WriteHeader(http.StatusOK)
		}),
	})
	if err != nil {
		t.Fatalf("g719: NewServer: %v", err)
	}

	do := func(addr string, mutate func(*http.Request)) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "https://node-a.example/link", nil)
		r.RemoteAddr = addr
		if mutate != nil {
			mutate(r)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, r)
		return rec
	}
	// issue asks for a challenge from addr and returns the nonce it issued.
	issue := func(addr string) string {
		rec := do(addr, func(r *http.Request) {
			r.Header.Set(HeaderNode, "node-b")
		})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("g719: challenge for %s = %d %q", addr, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), ErrChallenge.Error()) {
			t.Fatalf("g719: challenge body = %q, want it to contain %q", rec.Body.String(), ErrChallenge.Error())
		}
		nonce := rec.Header().Get(HeaderNonce)
		if len(nonce) != NonceBytes*2 {
			t.Fatalf("g719: nonce = %q, want %d hex chars", nonce, NonceBytes*2)
		}
		return nonce
	}
	sign := func(priv ed25519.PrivateKey, node, nonce string) string {
		return hex.EncodeToString(ed25519.Sign(priv, Preimage(household, node, []byte(nonce))))
	}

	// A proof over a nonce this peer was never issued is refused.
	other := issue("192.0.2.11:5000")
	rec := do("192.0.2.10:5000", func(r *http.Request) {
		r.Header.Set(HeaderNode, "node-b")
		r.Header.Set(HeaderProof, sign(privB, "node-b", other))
	})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), ErrNonceUnknown.Error()) {
		t.Fatalf("g719: unknown nonce = %d %q", rec.Code, rec.Body.String())
	}

	// A proof over the wrong nonce is refused, and the nonce is spent.
	nonce := issue("192.0.2.11:5000")
	rec = do("192.0.2.11:5000", func(r *http.Request) {
		r.Header.Set(HeaderNode, "node-b")
		r.Header.Set(HeaderProof, sign(privB, "node-b", "00000000000000000000000000000000"))
	})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), ErrBadProof.Error()) {
		t.Fatalf("g719: wrong nonce = %d %q", rec.Code, rec.Body.String())
	}
	rec = do("192.0.2.11:5000", func(r *http.Request) {
		r.Header.Set(HeaderNode, "node-b")
		r.Header.Set(HeaderProof, sign(privB, "node-b", nonce))
	})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), ErrNonceUnknown.Error()) {
		t.Fatalf("g719: nonce spent by the failed proof = %d %q", rec.Code, rec.Body.String())
	}

	// A malformed proof is refused.
	nonce = issue("192.0.2.12:5000")
	rec = do("192.0.2.12:5000", func(r *http.Request) {
		r.Header.Set(HeaderNode, "node-b")
		r.Header.Set(HeaderProof, "zz")
	})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), ErrBadProof.Error()) {
		t.Fatalf("g719: bad hex = %d %q", rec.Code, rec.Body.String())
	}

	// A proof signed by the wrong node key is refused.
	nonce = issue("192.0.2.12:5000")
	rec = do("192.0.2.12:5000", func(r *http.Request) {
		r.Header.Set(HeaderNode, "node-b")
		r.Header.Set(HeaderProof, sign(privA, "node-b", nonce))
	})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), ErrBadProof.Error()) {
		t.Fatalf("g719: wrong signer = %d %q", rec.Code, rec.Body.String())
	}

	// A valid proof is accepted and the server signs its own challenge back.
	nonce = issue("192.0.2.13:5000")
	rec = do("192.0.2.13:5000", func(r *http.Request) {
		r.Header.Set(HeaderNode, "node-b")
		r.Header.Set(HeaderProof, sign(privB, "node-b", nonce))
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("g719: accepted proof = %d %q", rec.Code, rec.Body.String())
	}
	if nextHits != 1 {
		t.Fatalf("g719: next handler hits = %d, want 1", nextHits)
	}
	if got := rec.Header().Get(HeaderServerNode); got != "node-a" {
		t.Fatalf("g719: server node header = %q, want node-a", got)
	}
	sig, err := hex.DecodeString(rec.Header().Get(HeaderServerProof))
	if err != nil {
		t.Fatalf("g719: server proof hex: %v", err)
	}
	if !ed25519.Verify(pubA, Preimage(household, "node-a", []byte(nonce)), sig) {
		t.Fatal("g719: server proof does not verify")
	}

	// The spent nonce is never reused.
	rec = do("192.0.2.13:5000", func(r *http.Request) {
		r.Header.Set(HeaderNode, "node-b")
		r.Header.Set(HeaderProof, sign(privB, "node-b", nonce))
	})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), ErrNonceUnknown.Error()) {
		t.Fatalf("g719: replayed proof = %d %q", rec.Code, rec.Body.String())
	}
	if nextHits != 1 {
		t.Fatalf("g719: next handler hits = %d, want 1 after the replay", nextHits)
	}

	// A peer that challenges as one node and answers as another is refused:
	// the pending nonce is bound to the node id that asked for it.
	nonce = issue("192.0.2.14:5000")
	rec = do("192.0.2.14:5000", func(r *http.Request) {
		r.Header.Set(HeaderNode, "node-c")
		r.Header.Set(HeaderProof, sign(privC, "node-c", nonce))
	})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), ErrNonceUnknown.Error()) {
		t.Fatalf("g719: swapped node id = %d %q", rec.Code, rec.Body.String())
	}

	// A tailnet identity that is not the pinned one is refused.
	rec = do("192.0.2.17:5000", func(r *http.Request) {
		r.Header.Set(HeaderNode, "node-b")
	})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), ErrWhoisMismatch.Error()) {
		t.Fatalf("g719: whois mismatch = %d %q", rec.Code, rec.Body.String())
	}

	// A whois failure is refused.
	srv2, err := NewServer(ServerConfig{
		Household: household,
		Node:      "node-a",
		Key:       privA,
		Pins:      func() map[string]Pin { return pins },
		Whois:     g719Whois{err: errors.New("g719: whois down")},
		Next:      http.NotFoundHandler(),
	})
	if err != nil {
		t.Fatalf("g719: NewServer: %v", err)
	}
	r := httptest.NewRequest(http.MethodGet, "https://node-a.example/link", nil)
	r.RemoteAddr = "192.0.2.10:5000"
	rec = httptest.NewRecorder()
	srv2.ServeHTTP(rec, r)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), ErrWhoisMismatch.Error()) {
		t.Fatalf("g719: whois error = %d %q", rec.Code, rec.Body.String())
	}

	// An unpinned node id is refused, including an empty one.
	for _, claimed := range []string{"node-z", ""} {
		rec = do("192.0.2.15:5000", func(r *http.Request) {
			r.Header.Set(HeaderNode, claimed)
		})
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), ErrNoPin.Error()) {
			t.Fatalf("g719: claimed %q = %d %q", claimed, rec.Code, rec.Body.String())
		}
	}
}

// TestG3Nodelink_ServerPinWithoutTailnetID covers a pin that carries no
// tailnet identity: the handshake refuses it even when the whois answer
// matches the claimed node id.
func TestG3Nodelink_ServerPinWithoutTailnetID(t *testing.T) {
	_, privA := g719Keys(t)
	pubB, _ := g719Keys(t)
	pins := map[string]Pin{
		"node-b": {TailnetID: "", Key: pubB},
	}
	srv, err := NewServer(ServerConfig{
		Household: "household-1",
		Node:      "node-a",
		Key:       privA,
		Pins:      func() map[string]Pin { return pins },
		Whois: g719Whois{identities: map[string]string{
			"192.0.2.10:5000": "node-b.example",
		}},
		Next: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			t.Error("g719: the next handler ran for a pin without a tailnet id")
		}),
	})
	if err != nil {
		t.Fatalf("g719: NewServer: %v", err)
	}
	r := httptest.NewRequest(http.MethodGet, "https://node-a.example/link", nil)
	r.RemoteAddr = "192.0.2.10:5000"
	r.Header.Set(HeaderNode, "node-b")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, r)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), ErrWhoisMismatch.Error()) {
		t.Fatalf("g719: pin without a tailnet id = %d %q", rec.Code, rec.Body.String())
	}
}

func TestG3Nodelink_ServerBucket(t *testing.T) {
	_, privA := g719Keys(t)
	srv, err := NewServer(ServerConfig{
		Household: "household-1",
		Node:      "node-a",
		Key:       privA,
		Pins:      func() map[string]Pin { return nil },
		Whois:     g719Whois{},
		Bucket:    peer.NewBucket(1, 1, func() int64 { return 0 }),
		Next:      http.NotFoundHandler(),
	})
	if err != nil {
		t.Fatalf("g719: NewServer: %v", err)
	}
	r := httptest.NewRequest(http.MethodGet, "https://node-a.example/link", nil)
	r.RemoteAddr = "192.0.2.10:5000"
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, r)
	if rec.Code == http.StatusTooManyRequests {
		t.Fatalf("g719: first request was rate limited: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, r)
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), ErrBucket.Error()) {
		t.Fatalf("g719: second request = %d %q, want 429 with %q", rec.Code, rec.Body.String(), ErrBucket.Error())
	}
}

func TestG3Nodelink_RoundTripper(t *testing.T) {
	pubA, privA := g719Keys(t) // server node-a
	pubB, privB := g719Keys(t) // client node-b
	_, otherPriv := g719Keys(t)
	const household = "household-1"
	nonce := "0102030405060708090a0b0c0d0e0f10"
	pins := func() map[string]Pin {
		return map[string]Pin{"node-a": {TailnetID: "node-a.example", Key: pubA}}
	}

	newRT := func(tr *g719Transport, bucket *peer.Bucket) *RoundTripper {
		rt, err := NewRoundTripper(ClientConfig{
			Household: household,
			Node:      "node-b",
			Key:       privB,
			Server:    "node-a",
			Pins:      pins,
			Transport: tr,
			Bucket:    bucket,
		})
		if err != nil {
			t.Fatalf("g719: NewRoundTripper: %v", err)
		}
		return rt
	}
	newTransport := func() *g719Transport {
		return &g719Transport{
			t: t, household: household, server: "node-a",
			serverPub: pubA, serverPriv: privA, clientPub: pubB, otherPriv: otherPriv,
			nonce: nonce,
		}
	}

	t.Run("mutual challenge succeeds", func(t *testing.T) {
		tr := newTransport()
		rt := newRT(tr, nil)
		r := httptest.NewRequest(http.MethodGet, "https://node-a.example/sync", nil)
		resp, err := rt.RoundTrip(r)
		if err != nil {
			t.Fatalf("g719: RoundTrip: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("g719: status = %d, want 200", resp.StatusCode)
		}
		if tr.calls != 2 {
			t.Fatalf("g719: transport calls = %d, want 2", tr.calls)
		}
		// The caller's request headers are never mutated.
		if r.Header.Get(HeaderNode) != "" || r.Header.Get(HeaderProof) != "" || r.Header.Get(HeaderNonce) != "" {
			t.Fatal("g719: RoundTrip mutated the caller's headers")
		}
	})

	t.Run("responder issues no challenge", func(t *testing.T) {
		tr := newTransport()
		tr.noChallenge = true
		rt := newRT(tr, nil)
		_, err := rt.RoundTrip(httptest.NewRequest(http.MethodGet, "https://node-a.example/sync", nil))
		if !errors.Is(err, ErrChallenge) {
			t.Fatalf("g719: err = %v, want ErrChallenge", err)
		}
		if !strings.Contains(err.Error(), "the responder issued no challenge") {
			t.Fatalf("g719: err = %v, want the documented reason", err)
		}
	})

	t.Run("responder is not the pinned node", func(t *testing.T) {
		tr := newTransport()
		tr.wrongServer = true
		rt := newRT(tr, nil)
		_, err := rt.RoundTrip(httptest.NewRequest(http.MethodGet, "https://node-a.example/sync", nil))
		if !errors.Is(err, ErrServerMismatch) {
			t.Fatalf("g719: err = %v, want ErrServerMismatch", err)
		}
	})

	t.Run("server proof is malformed", func(t *testing.T) {
		tr := newTransport()
		tr.badHex = true
		rt := newRT(tr, nil)
		_, err := rt.RoundTrip(httptest.NewRequest(http.MethodGet, "https://node-a.example/sync", nil))
		if !errors.Is(err, ErrBadProof) {
			t.Fatalf("g719: err = %v, want ErrBadProof", err)
		}
	})

	t.Run("server proof does not verify", func(t *testing.T) {
		tr := newTransport()
		tr.wrongSig = true
		rt := newRT(tr, nil)
		_, err := rt.RoundTrip(httptest.NewRequest(http.MethodGet, "https://node-a.example/sync", nil))
		if !errors.Is(err, ErrBadProof) {
			t.Fatalf("g719: err = %v, want ErrBadProof", err)
		}
	})

	t.Run("first leg transport error", func(t *testing.T) {
		tr := newTransport()
		boom := errors.New("g719: first leg failed")
		tr.firstErr = boom
		rt := newRT(tr, nil)
		_, err := rt.RoundTrip(httptest.NewRequest(http.MethodGet, "https://node-a.example/sync", nil))
		if !errors.Is(err, boom) {
			t.Fatalf("g719: err = %v, want the transport error", err)
		}
	})

	t.Run("second leg transport error", func(t *testing.T) {
		tr := newTransport()
		boom := errors.New("g719: second leg failed")
		tr.secondErr = boom
		rt := newRT(tr, nil)
		_, err := rt.RoundTrip(httptest.NewRequest(http.MethodGet, "https://node-a.example/sync", nil))
		if !errors.Is(err, boom) {
			t.Fatalf("g719: err = %v, want the transport error", err)
		}
	})

	t.Run("server has no pin", func(t *testing.T) {
		tr := newTransport()
		rt, err := NewRoundTripper(ClientConfig{
			Household: household,
			Node:      "node-b",
			Key:       privB,
			Server:    "node-a",
			Pins:      func() map[string]Pin { return nil },
			Transport: tr,
		})
		if err != nil {
			t.Fatalf("g719: NewRoundTripper: %v", err)
		}
		_, err = rt.RoundTrip(httptest.NewRequest(http.MethodGet, "https://node-a.example/sync", nil))
		if !errors.Is(err, ErrNoPin) {
			t.Fatalf("g719: err = %v, want ErrNoPin", err)
		}
		if tr.calls != 0 {
			t.Fatalf("g719: transport calls = %d, want 0", tr.calls)
		}
	})

	t.Run("client bucket is spent first", func(t *testing.T) {
		tr := newTransport()
		// A bucket of one token on a frozen clock: the first handshake spends
		// it, the next one is refused before the transport is touched.
		rt := newRT(tr, peer.NewBucket(1, 1, func() int64 { return 0 }))
		if _, err := rt.RoundTrip(httptest.NewRequest(http.MethodGet, "https://node-a.example/sync", nil)); err != nil {
			t.Fatalf("g719: first RoundTrip: %v", err)
		}
		if tr.calls != 2 {
			t.Fatalf("g719: transport calls = %d, want 2", tr.calls)
		}
		_, err := rt.RoundTrip(httptest.NewRequest(http.MethodGet, "https://node-a.example/sync", nil))
		if !errors.Is(err, ErrBucket) {
			t.Fatalf("g719: err = %v, want ErrBucket", err)
		}
		if tr.calls != 2 {
			t.Fatalf("g719: transport calls = %d, want 2: the bucket is spent before the handshake", tr.calls)
		}
	})
}

func TestG3Nodelink_PinFor(t *testing.T) {
	pub, _ := g719Keys(t)
	pins := map[string]Pin{
		"node-a": {TailnetID: "node-a.example", Key: pub},
	}
	p, ok := PinFor(pins, "node-a")
	if !ok {
		t.Fatal("g719: PinFor missed a pinned node")
	}
	if p.TailnetID != "node-a.example" || !p.Key.Equal(pub) {
		t.Fatalf("g719: PinFor returned %+v", p)
	}
	if _, ok := PinFor(pins, "node-z"); ok {
		t.Fatal("g719: PinFor found an unpinned node")
	}
	if _, ok := PinFor(nil, "node-a"); ok {
		t.Fatal("g719: PinFor found a node in a nil map")
	}
}

func TestG3Nodelink_PinsEmptyState(t *testing.T) {
	pins := Pins(fold.NewState())
	if _, ok := PinFor(pins, "node-a"); ok {
		t.Fatal("g719: an empty state pinned node-a")
	}
}
